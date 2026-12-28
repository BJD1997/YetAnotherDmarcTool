import time
from urllib.parse import parse_qs, urlsplit

import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text

from app.config import settings
from app.models.enums import UserRole
from app.models.organization import Organization
from app.models.platform_admin import PlatformAdmin
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, seed_org_and_user, seed_platform_admin_with_totp
from tests.webauthn_device import Device

PASSWORD = "correct horse battery staple"
SETTINGS = "/api/admin/server-settings"


@pytest.fixture(autouse=True)
async def _setup(monkeypatch, api):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    monkeypatch.setattr(settings, "public_base_url", "http://localhost:8000")
    crypto_secrets._fernet.cache_clear()
    _, owner_factory = api
    async with owner_factory() as db:
        await db.execute(text("DELETE FROM platform_admins"))
        await db.commit()
    yield
    crypto_secrets._fernet.cache_clear()


async def _signed_in(client, owner_factory):
    admin, secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email.upper(), "password": PASSWORD})
    code = pyotp.TOTP(secret).at(time.time() - 30)
    assert (await client.post("/api/admin/verify-otp", json={"code": code})).status_code == 204
    return admin, secret


async def _confirm(client, secret):
    return await client.post("/api/admin/confirm", json={"password": PASSWORD, "code": pyotp.TOTP(secret).now()})


async def _add_passkey(client, device):
    options = await client.post("/api/admin/passkeys/register-options", json={"current_password": PASSWORD})
    body = {"name": "Laptop", "credential": device.create(options.json())}
    assert (await client.post("/api/admin/passkeys/register", json=body)).status_code == 201


async def _confirm_with(client, device):
    options = await client.post("/api/admin/confirm/passkey/options")
    if options.status_code != 200:
        return options
    return await client.post("/api/admin/confirm/passkey", json={"credential": device.get(options.json())})


async def _save(client):
    return await client.put(f"{SETTINGS}/instance", json={"values": {}})


def _token(link):
    assert urlsplit(link).path == "/admin/set-password"
    return parse_qs(urlsplit(link).query)["token"][0]


async def _follow(client, link, password="a password of my own"):
    client.cookies.clear()
    response = await client.post("/api/admin/set-password", json={"token": _token(link), "new_password": password})
    if response.status_code != 200:
        return response
    assert response.json() == {"needs_enrollment": True}
    secret = (await client.post("/api/admin/enroll-otp")).json()["secret"]
    return await client.post("/api/admin/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()})


async def test_confirm_with_a_passkey(api):
    client, owner_factory = api
    await _signed_in(client, owner_factory)
    assert (await _confirm_with(client, Device())).status_code == 409
    device = Device()
    await _add_passkey(client, device)
    assert (await client.get(SETTINGS)).json()["unlock_with"] == {"password": True, "passkey": True}
    assert (await _save(client)).status_code == 403
    assert (await _confirm_with(client, Device())).status_code == 400
    assert (await _save(client)).status_code == 403
    assert (await _confirm_with(client, device)).status_code == 204
    assert (await _save(client)).status_code == 200

    assert (await client.post("/api/admin/confirm/end")).status_code == 204
    assert (await _save(client)).status_code == 403


async def test_a_sign_in_challenge_does_not_confirm(api):
    client, owner_factory = api
    await _signed_in(client, owner_factory)
    device = Device()
    await _add_passkey(client, device)
    options = (await client.post("/api/admin/passkey/options")).json()
    response = await client.post("/api/admin/confirm/passkey", json={"credential": device.get(options)})
    assert response.status_code == 400
    assert (await _save(client)).status_code == 403


async def test_another_admins_passkey_does_not_confirm(api):
    client, owner_factory = api
    await _signed_in(client, owner_factory)
    theirs = Device()
    await _add_passkey(client, theirs)
    client.cookies.clear()
    await _signed_in(client, owner_factory)
    await _add_passkey(client, Device())
    assert (await _confirm_with(client, theirs)).status_code == 400


async def test_a_required_passkey_is_the_only_way(api, monkeypatch):
    client, owner_factory = api
    _, secret = await _signed_in(client, owner_factory)
    device = Device()
    await _add_passkey(client, device)
    monkeypatch.setattr(settings, "require_admin_passkey", True)
    assert (await client.get(SETTINGS)).json()["unlock_with"] == {"password": False, "passkey": True}
    assert (await _confirm(client, secret)).status_code == 409
    assert (await _confirm_with(client, device)).status_code == 204


async def test_the_window_moves_along_for_an_hour(api):
    client, owner_factory = api
    _, secret = await _signed_in(client, owner_factory)
    await _confirm(client, secret)

    async def minutes_left_after_saving(started_ago, left):
        async with owner_factory() as db:
            await db.execute(text(
                f"UPDATE platform_admin_sessions SET elevated_since = now() - interval '{started_ago} minutes', "
                f"elevated_until = now() + interval '{left} minutes'"
            ))
            await db.commit()
        assert (await _save(client)).status_code == 200
        async with owner_factory() as db:
            query = "SELECT max(extract(epoch FROM elevated_until - now())) / 60 FROM platform_admin_sessions"
            return float((await db.execute(text(query))).scalar_one())

    assert 14 < await minutes_left_after_saving(20, 1) <= 15
    assert 4 < await minutes_left_after_saving(55, 1) <= 5


async def test_add_an_admin(api):
    client, owner_factory = api
    admin, secret = await _signed_in(client, owner_factory)
    body = {"email": "New.Admin@test.example"}
    assert (await client.post("/api/admin/accounts", json=body)).status_code == 403
    await _confirm(client, secret)
    added = await client.post("/api/admin/accounts", json=body)
    assert added.status_code == 201
    assert (await client.post("/api/admin/accounts", json={"email": "new.admin@test.example"})).status_code == 409
    listed = (await client.get("/api/admin/accounts")).json()["accounts"]
    assert [(a["email"], a["is_you"], a["ready"]) for a in listed] == [
        (admin.email, True, True), ("new.admin@test.example", False, False),
    ]

    link = added.json()["setup_link"]
    client.cookies.clear()
    short = await client.post("/api/admin/set-password", json={"token": _token(link), "new_password": "short"})
    assert short.status_code == 400
    assert (await _follow(client, link)).status_code == 200
    assert (await client.get("/api/admin/me")).json()["email"] == "new.admin@test.example"
    assert (await _follow(client, link)).status_code == 400


async def test_reset_starts_over(api):
    client, owner_factory = api
    other, other_secret = await _signed_in(client, owner_factory)
    await _add_passkey(client, Device())
    other_cookies = dict(client.cookies)
    client.cookies.clear()
    _, secret = await _signed_in(client, owner_factory)
    await _confirm(client, secret)
    first = (await client.post(f"/api/admin/accounts/{other.id}/reset")).json()["setup_link"]
    link = (await client.post(f"/api/admin/accounts/{other.id}/reset")).json()["setup_link"]

    client.cookies.clear()
    client.cookies.update(other_cookies)
    assert (await client.get("/api/admin/me")).status_code == 401
    client.cookies.clear()
    assert (await client.post("/api/admin/login", json={"email": other.email, "password": PASSWORD})).status_code == 401
    assert (await _follow(client, first)).status_code == 400
    assert (await _follow(client, link)).status_code == 200
    assert (await client.get("/api/admin/passkeys")).json()["passkeys"] == []


async def test_remove(api):
    client, owner_factory = api
    other, _ = await _signed_in(client, owner_factory)
    client.cookies.clear()
    admin, secret = await _signed_in(client, owner_factory)
    assert (await client.delete(f"/api/admin/accounts/{other.id}")).status_code == 403
    await _confirm(client, secret)
    for action in (client.delete(f"/api/admin/accounts/{admin.id}"), client.post(f"/api/admin/accounts/{admin.id}/reset")):
        assert (await action).status_code == 409
    assert (await client.delete(f"/api/admin/accounts/{other.id}")).status_code == 204
    async with owner_factory() as db:
        assert (await db.execute(select(PlatformAdmin.email))).scalars().all() == [admin.email]
        log = "SELECT failure_reason, actor_email FROM sign_in_events WHERE attempted_email = :e AND result = 'account_change'"
        assert (await db.execute(text(log), {"e": other.email})).all() == [("admin_removed", admin.email)]


async def test_the_last_working_admin_stays(api):
    client, owner_factory = api
    admin, _ = await seed_platform_admin_with_totp(owner_factory)
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).is_operator = True
        db.add(PlatformAdmin(email="not-set-up@test.example", password_hash="x"))
        await db.commit()
    await login_as(client, owner_factory, user)
    async with owner_factory() as db:
        await db.execute(text("UPDATE user_sessions SET elevated_until = now() + interval '5 minutes'"))
        await db.commit()
    response = await client.delete(f"/api/admin/accounts/{admin.id}")
    assert (response.status_code, "last platform admin" in response.text) == (409, True)


async def test_nothing_without_an_admin(api):
    client, _ = api
    account = "/api/admin/accounts/00000000-0000-0000-0000-000000000000"
    for method, path in (
        ("GET", "/api/admin/accounts"), ("POST", "/api/admin/accounts"), ("POST", f"{account}/reset"), ("DELETE", account),
        ("POST", "/api/admin/confirm"), ("POST", "/api/admin/confirm/passkey/options"), ("POST", "/api/admin/confirm/end"),
    ):
        assert (await client.request(method, path, json={"email": "a@test.example"})).status_code in (401, 422), path
