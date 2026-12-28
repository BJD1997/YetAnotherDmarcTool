import time

import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import func, select, text

from app.config import settings
from app.models.enums import AuthMethod, UserStatus
from app.models.organization import Organization
from app.models.passkey import Passkey
from app.models.user import User
from app.services.auth.password import hash_password
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, seed_org_and_user, seed_platform_admin_with_totp
from tests.webauthn_device import Device

PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _fernet_key(monkeypatch):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    monkeypatch.setattr(settings, "public_base_url", "http://localhost:8000")
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def _local_user(owner_factory):
    org, user = await seed_org_and_user(owner_factory)
    user.email = f"{user.id}@test.example"
    secret = pyotp.random_base32()
    async with owner_factory() as db:
        row = await db.get(User, user.id)
        row.email = user.email
        row.auth_method = AuthMethod.local
        row.password_hash = hash_password(PASSWORD)
        row.otp_secret = secret
        row.otp_enrolled_at = func.now()
        await db.commit()
    return org, user, secret


async def _add(client, device, base="/api/auth", password=PASSWORD):
    options = await client.post(f"{base}/passkeys/register-options", json={"current_password": password})
    if options.status_code != 200:
        return options
    return await client.post(f"{base}/passkeys/register", json={"name": "Laptop", "credential": device.create(options.json())})


async def _sign_in(client, device, base="/api/auth"):
    options = (await client.post(f"{base}/passkey/options")).json()
    return await client.post(f"{base}/passkey/verify", json={"credential": device.get(options)})


async def _password_sign_in(client, user, code):
    response = await client.post("/api/auth/local-login", json={"email": user.email, "password": PASSWORD})
    assert response.status_code == 200
    return await client.post("/api/auth/verify-otp", json={"code": code})


async def test_add_a_passkey_and_sign_in_with_it(api):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    device = Device()
    assert (await _add(client, device)).status_code == 201
    client.cookies.clear()
    assert (await client.get("/api/auth/me")).status_code == 401

    assert (await _sign_in(client, device)).status_code == 204
    me = (await client.get("/api/auth/me")).json()
    assert (me["id"], me["needs_passkey"]) == (str(user.id), False)
    listed = (await client.get("/api/auth/passkeys")).json()
    assert [p["name"] for p in listed["passkeys"]] == ["Laptop"]
    assert listed["passkeys"][0]["last_used_at"]


async def test_adding_and_removing_need_the_password(api):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    assert (await _add(client, Device(), password="wrong")).status_code == 400
    passkey = (await _add(client, Device())).json()
    path = f"/api/auth/passkeys/{passkey['id']}/remove"
    assert (await client.post(path, json={"current_password": "wrong"})).status_code == 400
    assert (await client.post(path, json={"current_password": PASSWORD})).status_code == 204
    assert (await client.get("/api/auth/passkeys")).json()["passkeys"] == []


@pytest.mark.parametrize(
    "device",
    [Device(origin="https://evil.example"), Device(rp_id="evil.example"), Device(verifies_user=False)],
    ids=["other-origin", "other-site", "no-pin-or-fingerprint"],
)
async def test_wrong_answers_are_refused(api, device):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    assert (await _add(client, device)).status_code == 400

    # Registered properly, then answering wrongly at sign-in.
    good = Device()
    good.key, good.credential_id = device.key, device.credential_id
    assert (await _add(client, good)).status_code == 201
    client.cookies.clear()
    device.count = 50
    assert (await _sign_in(client, device)).status_code == 401


async def test_an_answer_works_once(api):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    device = Device()
    await _add(client, device)
    client.cookies.clear()
    options = await client.post("/api/auth/passkey/options")
    cookie = client.cookies["yadt_passkey"]
    answer = {"credential": device.get(options.json())}
    assert (await client.post("/api/auth/passkey/verify", json=answer)).status_code == 204
    client.cookies.clear()
    client.cookies.set("yadt_passkey", cookie)
    assert (await client.post("/api/auth/passkey/verify", json=answer)).status_code == 400
    # A copied authenticator is behind on its counter.
    client.cookies.clear()
    device.count = 0
    assert (await _sign_in(client, device)).status_code == 401


async def test_another_accounts_passkey_cannot_be_managed(api):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    _, other, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, other)
    theirs = (await _add(client, Device())).json()["id"]
    await login_as(client, owner_factory, user)
    response = await client.post(f"/api/auth/passkeys/{theirs}/remove", json={"current_password": PASSWORD})
    assert response.status_code == 404


async def test_disabled_and_provider_accounts_are_refused(api):
    client, owner_factory = api
    org, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    device = Device()
    await _add(client, device)
    client.cookies.clear()
    async with owner_factory() as db:
        (await db.get(User, user.id)).status = UserStatus.disabled
        await db.commit()
    assert (await _sign_in(client, device)).status_code == 401
    async with owner_factory() as db:
        (await db.get(User, user.id)).status = UserStatus.active
        (await db.get(Organization, org.id)).google_workspace_domain = "example.com"
        await db.commit()
    assert (await _sign_in(client, device)).status_code == 401


async def test_required_passkey(api):
    client, owner_factory = api
    org, user, secret = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    current = (await client.get("/api/organizations/current")).json()
    saved = await client.patch("/api/organizations/current", json={"name": current["name"], "require_passkey": True})
    assert saved.json()["require_passkey"] is True

    # Without one: nothing but adding it.
    assert (await client.get("/api/domains")).status_code == 403
    assert (await client.post("/api/auth/change-password", json={"current_password": PASSWORD, "new_password": "x" * 14})).status_code == 403
    assert (await client.get("/api/auth/me")).json()["needs_passkey"] is True
    device = Device()
    assert (await _add(client, device)).status_code == 201
    assert (await client.get("/api/domains")).status_code == 200

    # With one: a code no longer signs in, a recovery code does.
    client.cookies.clear()
    refused = await _password_sign_in(client, user, pyotp.TOTP(secret).now())
    assert refused.status_code == 401
    assert "passkey" in refused.json()["detail"]
    async with owner_factory() as db:
        from app.models.user_recovery_code import UserRecoveryCode
        from app.services.auth.totp import hash_recovery_code_for_lookup

        db.add(UserRecoveryCode(user_id=user.id, code_hash=hash_recovery_code_for_lookup("aaaa-bbbb"), created_at=func.now()))
        await db.commit()
    assert (await _password_sign_in(client, user, "aaaa-bbbb")).status_code == 204


async def test_an_mfa_reset_clears_passkeys(api):
    client, owner_factory = api
    _, user, _ = await _local_user(owner_factory)
    await login_as(client, owner_factory, user)
    await _add(client, Device())
    async with owner_factory() as db:
        from app.services.auth.account_reset import clear_mfa

        await clear_mfa(db, await db.get(User, user.id))
        await db.commit()
        assert (await db.execute(select(func.count()).select_from(Passkey).where(Passkey.user_id == user.id))).scalar_one() == 0


async def test_platform_admin_passkeys(api, monkeypatch):
    client, owner_factory = api
    admin, secret = await seed_platform_admin_with_totp(owner_factory)

    async def with_code(code):
        await client.post("/api/admin/login", json={"email": admin.email, "password": PASSWORD})
        return await client.post("/api/admin/verify-otp", json={"code": code})

    assert (await with_code(pyotp.TOTP(secret).at(time.time() - 30))).status_code == 204
    monkeypatch.setattr(settings, "require_admin_passkey", True)
    assert (await client.get("/api/admin/organizations")).status_code == 403
    assert (await client.get("/api/admin/me")).json()["needs_passkey"] is True
    device = Device()
    assert (await _add(client, device, base="/api/admin")).status_code == 201
    assert (await client.get("/api/admin/organizations")).status_code == 200

    client.cookies.clear()
    # Not at the dashboard's sign-in, and a code isn't enough.
    assert (await _sign_in(client, device)).status_code == 401
    client.cookies.clear()
    assert (await with_code(pyotp.TOTP(secret).now())).status_code == 401
    client.cookies.clear()
    assert (await _sign_in(client, device, base="/api/admin")).status_code == 204
    assert (await client.get("/api/admin/organizations")).status_code == 200


@pytest.mark.parametrize("url", ["http://dmarc.example.com", "https://192.0.2.10"])
async def test_not_offered_where_browsers_refuse(api, monkeypatch, url):
    client, owner_factory = api
    monkeypatch.setattr(settings, "public_base_url", url)
    _, user, _ = await _local_user(owner_factory)
    assert (await client.get("/api/auth/config")).json()["passkeys_enabled"] is False
    assert (await client.post("/api/auth/passkey/options")).status_code == 409
    await login_as(client, owner_factory, user)
    response = await client.patch("/api/organizations/current", json={"name": "Org", "require_passkey": True})
    assert response.status_code == 409
    # Turned on earlier: it doesn't lock anyone out.
    async with owner_factory() as db:
        await db.execute(text("UPDATE organizations SET require_passkey = true"))
        await db.commit()
    assert (await client.get("/api/domains")).status_code == 200
