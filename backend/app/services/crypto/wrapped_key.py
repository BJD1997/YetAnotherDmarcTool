"""AZURE_KEY_VAULT_KEY_URL: the key for stored secrets is made here, and only
kept wrapped by a Key Vault key. Each process unwraps it at startup with its
managed identity and puts it in front of FERNET_KEY, so a copy of the
database and the environment can't read the secrets.

Synchronous: it runs once, before anything else, also under Alembic."""

import base64
import logging

import httpx
from cryptography.fernet import Fernet
from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.config import settings
from app.db import rls
from app.services import azure_identity
from app.services.crypto import secrets

logger = logging.getLogger("alembic.wrapped_key")
_VAULT = "https://vault.azure.net"
_API_VERSION = "7.4"
_ALGORITHM = "RSA-OAEP-256"


class WrappedKeyError(RuntimeError):
    pass


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _call(url: str, value: bytes) -> dict:
    try:
        response = httpx.post(
            url,
            params={"api-version": _API_VERSION},
            headers={"Authorization": f"Bearer {azure_identity.token(_VAULT)}"},
            json={"alg": _ALGORITHM, "value": _b64(value)},
            timeout=20,
        )
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError) as exc:
        code = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        raise WrappedKeyError(f"Key Vault refused or couldn't be reached ({code}): {url}") from exc


def _wrap(key: str) -> tuple[str, str]:
    body = _call(f"{_key_url()}/wrapkey", key.encode())
    return body["kid"], body["value"]


def _unwrap(key_id: str, wrapped: str) -> str:
    # The address comes from the database: never send a token anywhere else.
    if not key_id.startswith(f"{_key_url()}/"):
        raise WrappedKeyError("the stored key was wrapped by another key than AZURE_KEY_VAULT_KEY_URL")
    padded = wrapped + "=" * (-len(wrapped) % 4)
    value = _call(f"{key_id}/unwrapkey", base64.urlsafe_b64decode(padded))["value"]
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()


def _key_url() -> str:
    return (settings.azure_key_vault_key_url or "").rstrip("/")


def use_wrapped_key(connection: Connection, *, create: bool = False) -> None:
    """`create`: only the migrate step makes the key, when there is none."""
    if connection.execute(text("SELECT to_regclass('public.wrapped_keys')")).scalar_one() is None:
        return
    row = connection.execute(text("SELECT key_id, wrapped FROM wrapped_keys")).one_or_none()
    if row is None and not (create and _key_url()):
        return
    if not _key_url():
        raise WrappedKeyError(
            "AZURE_KEY_VAULT_KEY_URL is missing: this server's secrets are encrypted with a key that only that "
            "Key Vault key can unwrap"
        )
    if row is None:
        key = Fernet.generate_key().decode()
        key_id, wrapped = _wrap(key)
        # Before anything is encrypted with it.
        if _unwrap(key_id, wrapped) != key:
            raise WrappedKeyError("Key Vault didn't give back the key it wrapped")
        connection.execute(text("INSERT INTO wrapped_keys (key_id, wrapped) VALUES (:i, :w)"), {"i": key_id, "w": wrapped})
        logger.info("made a new key for stored secrets, wrapped by Key Vault")
    else:
        key = _unwrap(row.key_id, row.wrapped)
    older = [k for k in secrets.fernet_keys() if k != key]
    settings.fernet_key = ",".join([key, *older])
    secrets._fernet.cache_clear()
    rls._signing_key.cache_clear()
