import base64
import time

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import text

from app.config import settings
from app.db import rls
from app.services import azure_identity, server_settings_checks
from app.services.auth import entra_oidc
from app.services.crypto import secrets as crypto_secrets
from app.services.crypto.wrapped_key import WrappedKeyError, use_wrapped_key
from app.services.graph import client_credentials

KEY_URL = "https://vault.example/keys/yadt-secrets"
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.fixture
def azure(monkeypatch):
    """The identity endpoint and a Key Vault key. Returns the calls made."""
    rsa_key, calls = rsa.generate_private_key(65537, 2048), []

    def get(url, *, params, headers, timeout):
        calls.append((url, params))
        assert headers == {"X-IDENTITY-HEADER": "h"}
        body = {"access_token": f"token for {params['resource']}", "expires_on": str(int(time.time()) + 3600)}
        return httpx.Response(200, json=body, request=httpx.Request("GET", url))

    def post(url, *, params, headers, json, timeout):
        calls.append((url, headers["Authorization"]))
        raw = _decode(json["value"])
        value = rsa_key.public_key().encrypt(raw, OAEP) if url.endswith("/wrapkey") else rsa_key.decrypt(raw, OAEP)
        return httpx.Response(200, json={"kid": f"{KEY_URL}/v1", "value": _encode(value)}, request=httpx.Request("POST", url))

    monkeypatch.setenv("IDENTITY_ENDPOINT", "http://identity")
    monkeypatch.setenv("IDENTITY_HEADER", "h")
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(settings, "azure_client_id", "identity-id")
    signing_key = rls._signing_key()
    azure_identity._cache.clear()
    yield calls
    azure_identity._cache.clear()
    crypto_secrets._fernet.cache_clear()
    # Back to the key the test database knows (see conftest).
    rls._signing_key.cache_clear()
    original, settings.fernet_key = settings.fernet_key, None
    from tests.conftest import RLS_FERNET_KEY

    settings.fernet_key = RLS_FERNET_KEY
    assert rls._signing_key() == signing_key
    settings.fernet_key = original


async def test_the_key_is_made_once_and_only_stored_wrapped(api, azure, monkeypatch):
    _, owner_factory = api
    old = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "fernet_key", old)
    monkeypatch.setattr(settings, "azure_key_vault_key_url", KEY_URL)
    async with owner_factory() as db:
        connection = await db.connection()
        # The app never makes one itself.
        await connection.run_sync(use_wrapped_key)
        assert settings.fernet_key == old

        await connection.run_sync(lambda c: use_wrapped_key(c, create=True))
        new, second = settings.fernet_key.split(",")
        assert second == old
        row = (await db.execute(text("SELECT key_id, wrapped FROM wrapped_keys"))).one()
        assert row.key_id == f"{KEY_URL}/v1"
        assert new not in row.wrapped
        assert (f"{KEY_URL}/v1/unwrapkey", "Bearer token for https://vault.azure.net") in azure

        # Another process, without FERNET_KEY.
        monkeypatch.setattr(settings, "fernet_key", None)
        await connection.run_sync(use_wrapped_key)
        assert settings.fernet_key == new

        with pytest.raises(WrappedKeyError, match="AZURE_KEY_VAULT_KEY_URL is missing"):
            monkeypatch.setattr(settings, "azure_key_vault_key_url", None)
            await connection.run_sync(use_wrapped_key)
        # An address in the database that isn't ours gets no token.
        monkeypatch.setattr(settings, "azure_key_vault_key_url", KEY_URL)
        await db.execute(text("UPDATE wrapped_keys SET key_id = 'https://vault.example.evil/keys/x/1'"))
        calls = len(azure)
        with pytest.raises(WrappedKeyError, match="another key"):
            await connection.run_sync(use_wrapped_key)
        assert len(azure) == calls
        await db.rollback()


async def test_the_app_cannot_change_the_wrapped_key(app_sessionmaker):
    async with app_sessionmaker() as db:
        assert (await db.execute(text("SELECT count(*) FROM wrapped_keys"))).scalar_one() == 0
        with pytest.raises(Exception, match="permission denied"):
            await db.execute(text("INSERT INTO wrapped_keys (key_id, wrapped) VALUES ('a', 'b')"))


async def test_microsoft_apps_use_the_identity_instead_of_a_secret(azure, monkeypatch):
    assert azure_identity.client_proof("s3cret") == {"client_secret": "s3cret"}
    monkeypatch.setattr(settings, "entra_federated_credential", True)
    proof = azure_identity.client_proof(None)
    assert proof["client_assertion"] == "token for api://AzureADTokenExchange"
    assert azure[-1][1]["client_id"] == "identity-id"

    # The mailbox app: MSAL asks for a fresh one each time it needs it.
    given = {}
    monkeypatch.setattr(client_credentials.msal, "ConfidentialClientApplication", lambda **kwargs: given.update(kwargs))
    monkeypatch.setattr(client_credentials, "_apps", {})
    client_credentials._get_app("tenant")
    assert given["client_credential"]["client_assertion"]() == proof["client_assertion"]

    # Sign-in and the Test button.
    posted = []

    class Client:
        def __init__(self, **_kwargs): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *_exc): ...
        async def post(self, url, *, data):
            posted.append(data)
            return httpx.Response(200, json={"access_token": "t"}, request=httpx.Request("POST", url))

    monkeypatch.setattr(entra_oidc.httpx, "AsyncClient", Client)
    monkeypatch.setattr(server_settings_checks, "client_factory", Client)
    await entra_oidc.exchange_code_for_tokens(code="c", code_verifier="v", redirect_uri="r")
    await server_settings_checks._microsoft_app("tenant", "app", None)
    for data in posted:
        assert data["client_assertion"] == proof["client_assertion"]
        assert "client_secret" not in data


def test_without_azure_it_says_so(monkeypatch):
    monkeypatch.delenv("IDENTITY_ENDPOINT", raising=False)
    azure_identity._cache.clear()
    with pytest.raises(azure_identity.ManagedIdentityError, match="only exists on Azure"):
        azure_identity.token("x")
