import httpx
import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import func, select, text

from app.config import settings
from app.db.rls import set_org_context
from app.models.enums import AuthMethod, UserRole
from app.models.organization import Organization
from app.models.server_setting import ServerSetting, ServerSettingChange
from app.models.user import User
from app.services import server_settings, server_settings_checks
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, previous_code, seed_org_and_user, seed_platform_admin_with_totp

BASE = "/api/admin/server-settings"
PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
async def _clean(monkeypatch, api):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    _, owner_factory = api
    async with owner_factory() as db:
        await db.execute(text("TRUNCATE server_settings, server_setting_changes"))
        await db.commit()
    yield
    server_settings.apply({})
    crypto_secrets._fernet.cache_clear()


async def _signed_in(client, owner_factory) -> str:
    admin, secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email, "password": PASSWORD})
    previous = previous_code(secret)
    response = await client.post("/api/admin/verify-otp", json={"code": previous})
    assert response.status_code == 204
    return secret


async def _unlock(client, secret):
    return await client.post("/api/admin/confirm", json={"password": PASSWORD, "code": pyotp.TOTP(secret).now()})


def _field(body, key):
    return next(f for s in body["sections"] for f in s["fields"] if f["key"] == key)


async def test_nothing_without_an_admin(api):
    client, owner_factory = api
    _, user = await seed_org_and_user(owner_factory)
    for path, method in ((BASE, "get"), (f"{BASE}/cloudflare/test", "post")):
        assert (await getattr(client, method)(path)).status_code == 401
    await login_as(client, owner_factory, user)
    assert (await client.get(BASE)).status_code == 401
    assert (await client.put(f"{BASE}/cloudflare", json={"values": {}})).status_code == 401


async def test_saving_needs_password_and_code_again(api):
    client, owner_factory = api
    secret = await _signed_in(client, owner_factory)
    change = {"values": {"security_contact_email": "security@example.com"}}
    assert (await client.put(f"{BASE}/instance", json=change)).status_code == 403

    wrong = await client.post("/api/admin/confirm", json={"password": "nope", "code": pyotp.TOTP(secret).now()})
    assert wrong.status_code == 400
    assert (await client.put(f"{BASE}/instance", json=change)).status_code == 403

    assert (await _unlock(client, secret)).status_code == 204
    response = await client.put(f"{BASE}/instance", json=change)
    assert response.status_code == 200
    assert settings.security_contact_email == "security@example.com"
    # The same code doesn't work twice.
    assert (await _unlock(client, secret)).status_code == 400


async def test_the_window_closes(api):
    client, owner_factory = api
    secret = await _signed_in(client, owner_factory)
    await _unlock(client, secret)
    async with owner_factory() as db:
        await db.execute(text("UPDATE platform_admin_sessions SET elevated_until = now() - interval '1 second'"))
        await db.commit()
    assert (await client.put(f"{BASE}/instance", json={"values": {}})).status_code == 403


async def test_a_secret_is_encrypted_and_never_sent_back(api):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    values = {"cloudflare_zone_id": "a" * 32, "cloudflare_api_token": "very-secret-token"}
    saved = await client.put(f"{BASE}/cloudflare", json={"values": values})
    assert settings.cloudflare_api_token == "very-secret-token"
    for response in (saved, await client.get(BASE)):
        assert "very-secret-token" not in response.text
        token = _field(response.json(), "cloudflare_api_token")
        assert (token["is_set"], token["value"], token["source"]) == (True, None, "saved")
    async with owner_factory() as db:
        raw = (await db.execute(text("SELECT value FROM server_settings WHERE key = 'cloudflare_api_token'"))).scalar_one()
        assert "very-secret-token" not in raw
        actions = (await db.execute(select(ServerSettingChange.key, ServerSettingChange.action))).all()
    assert set(actions) == {("cloudflare_zone_id", "set"), ("cloudflare_api_token", "set")}

    cleared = await client.put(f"{BASE}/cloudflare", json={"values": {"cloudflare_api_token": None}})
    assert _field(cleared.json(), "cloudflare_api_token")["is_set"] is False
    assert settings.cloudflare_api_token is None


async def test_the_environment_wins(api, monkeypatch):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    monkeypatch.setattr(server_settings, "_FROM_ENV", frozenset({"cloudflare_zone_id"}))
    monkeypatch.setattr(settings, "cloudflare_zone_id", "from-env")
    response = await client.put(f"{BASE}/cloudflare", json={"values": {"cloudflare_zone_id": "b" * 32}})
    assert response.status_code == 409
    assert _field((await client.get(BASE)).json(), "cloudflare_zone_id")["source"] == "environment"
    server_settings.apply({"cloudflare_zone_id": '"' + "b" * 32 + '"'})
    assert settings.cloudflare_zone_id == "from-env"


async def test_locked_is_read_only(api, monkeypatch):
    client, owner_factory = api
    secret = await _signed_in(client, owner_factory)
    await _unlock(client, secret)
    monkeypatch.setattr(settings, "server_settings_locked", True)
    assert (await client.get(BASE)).json()["locked"] is True
    assert (await client.put(f"{BASE}/instance", json={"values": {"mask_sign_in_ips": True}})).status_code == 403


@pytest.mark.parametrize(
    "section, key, value",
    [
        ("instance", "fernet_key", "x"),
        ("instance", "cloudflare_api_token", "x"),
        ("instance", "security_contact_email", "not an address"),
        ("instance", "security_contact_email", "a@example.com\nContact: evil"),
        ("instance", "mask_sign_in_ips", "maybe"),
        ("report_mailbox", "hosted_reports_imap_port", 70000),
        ("report_mailbox", "hosted_reports_source", "pop3"),
        ("report_mailbox", "hosted_reports_tenant_id", "../common"),
        ("report_mailbox", "hosted_reports_mailbox_address", "reports+abc@example.com"),
        ("report_mailbox", "hosted_reports_address_domain", "example.com"),
        ("google", "google_mail_service_account_json", '{"type": "authorized_user"}'),
        (
            "google",
            "google_mail_service_account_json",
            '{"type": "service_account", "client_email": "a", "client_id": "1", "private_key": "k",'
            ' "token_uri": "http://169.254.169.254/"}',
        ),
    ],
)
async def test_wrong_values_are_refused(api, section, key, value):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    assert (await client.put(f"{BASE}/{section}", json={"values": {key: value}})).status_code == 422
    async with owner_factory() as db:
        assert (await db.execute(select(func.count()).select_from(ServerSetting))).scalar_one() == 0


async def test_sso_operator_admins_cannot_change_settings(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, entra=True, role=UserRole.org_admin)
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).is_operator = True
        (await db.get(User, user.id)).auth_method = AuthMethod.entra
        await db.commit()
    await login_as(client, owner_factory, user)
    assert (await client.get(BASE)).json()["unlock_with"] == {"password": False, "passkey": False}
    assert (await client.post("/api/admin/confirm", json={"password": "x", "code": "123456"})).status_code == 409


async def test_an_organization_cannot_read_the_table(api, app_sessionmaker):
    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    await _unlock(client, await _signed_in(client, owner_factory))
    await client.put(f"{BASE}/instance", json={"values": {"mask_sign_in_ips": True}})
    async with app_sessionmaker() as db:
        await set_org_context(db, org.id)
        await db.execute(text("SELECT set_config('app.is_platform_admin', 'true', true)"))
        assert (await db.execute(select(func.count()).select_from(ServerSetting))).scalar_one() == 0
        assert (await db.execute(select(func.count()).select_from(ServerSettingChange))).scalar_one() == 0


async def test_another_process_picks_up_the_change(api, app_sessionmaker):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    await client.put(f"{BASE}/instance", json={"values": {"update_check_enabled": False}})
    server_settings.apply({})
    assert settings.update_check_enabled is True
    async with app_sessionmaker() as db:
        await server_settings.load(db)
    assert settings.update_check_enabled is False


@pytest.mark.parametrize(
    "status_code, body, ok",
    [(200, {"success": True}, True), (403, {"errors": [{"code": 10000, "message": "Authentication error"}]}, False)],
)
async def test_cloudflare_test_button(api, monkeypatch, status_code, body, ok):
    client, owner_factory = api
    await _signed_in(client, owner_factory)
    monkeypatch.setattr(settings, "cloudflare_zone_id", "a" * 32)
    monkeypatch.setattr(settings, "cloudflare_api_token", "token")
    transport = httpx.MockTransport(lambda _request: httpx.Response(status_code, json=body))
    monkeypatch.setattr(server_settings_checks, "client_factory", lambda: httpx.AsyncClient(transport=transport))
    result = (await client.post(f"{BASE}/cloudflare/test")).json()["results"][0]
    assert result["ok"] is ok
    if not ok:
        assert "Authentication error (HTTP 403, code 10000)" in result["message"]


async def test_wizard_done_is_remembered(api):
    client, owner_factory = api
    await _signed_in(client, owner_factory)
    assert (await client.get(BASE)).json()["wizard_done"] is False
    assert (await client.post(f"{BASE}/wizard-done")).status_code == 204
    assert (await client.get(BASE)).json()["wizard_done"] is True


IMAP = {
    "hosted_reports_imap_host": "imap.example.com", "hosted_reports_imap_username": "reports",
    "hosted_reports_imap_password": "first",
}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("hosted_reports_imap_host", "imap.other.example"), ("hosted_reports_imap_host", None),
        ("hosted_reports_imap_port", 1993), ("hosted_reports_imap_username", "other"),
    ],
)
async def test_the_saved_imap_password_is_not_sent_elsewhere(api, key, value):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    url = f"{BASE}/report_mailbox"
    assert (await client.put(url, json={"values": IMAP})).status_code == 200
    before = getattr(settings, key)

    refused = await client.put(url, json={"values": {key: value}})
    assert refused.status_code == 422
    assert "Enter the password again" in refused.json()["detail"]
    assert getattr(settings, key) == before

    # The same value, and other fields, don't need it.
    assert (await client.put(url, json={"values": {key: before, "hosted_reports_imap_folder": "Reports"}})).status_code == 200
    assert (await client.put(url, json={"values": {key: value, "hosted_reports_imap_password": "second"}})).status_code == 200
    assert settings.hosted_reports_imap_password == "second"


async def test_removing_the_imap_password_allows_another_server(api):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    url = f"{BASE}/report_mailbox"
    await client.put(url, json={"values": IMAP})
    change = {"hosted_reports_imap_host": "imap.other.example", "hosted_reports_imap_password": None}
    assert (await client.put(url, json={"values": change})).status_code == 200
    assert settings.hosted_reports_imap_password is None


async def test_an_imap_password_from_the_environment_stays_with_its_server(api, monkeypatch):
    client, owner_factory = api
    await _unlock(client, await _signed_in(client, owner_factory))
    monkeypatch.setattr(server_settings, "_FROM_ENV", frozenset({"hosted_reports_imap_password"}))
    monkeypatch.setattr(settings, "hosted_reports_imap_password", "from-env")
    response = await client.put(f"{BASE}/report_mailbox", json={"values": {"hosted_reports_imap_host": "imap.other.example"}})
    assert response.status_code == 422
    assert "environment" in response.json()["detail"]
    assert settings.hosted_reports_imap_host is None



async def test_outgoing_addresses_need_an_admin(api, monkeypatch):
    client, _factory = api
    assert (await client.post(f"{BASE}/outbound-addresses")).status_code == 401
