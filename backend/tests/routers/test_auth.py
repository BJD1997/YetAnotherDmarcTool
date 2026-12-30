from datetime import datetime, timedelta

from app.services.auth import passkeys
from tests.conftest import login_as, login_as_platform_admin, seed_org_and_user


async def test_auth_config_sso_disabled(api):
    client, _owner_factory = api
    response = await client.get("/api/auth/config")
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body.pop("new_install"), bool)
    assert body == {
        "entra_sso_enabled": False, "google_sso_enabled": False, "company_sign_in_enabled": False,
        "passkeys_enabled": passkeys.available(),
    }


async def test_login_redirect_404_when_sso_disabled(api):
    client, _owner_factory = api
    response = await client.get("/api/auth/login", follow_redirects=False)
    assert response.status_code == 404


async def test_me_requires_auth(api):
    client, _owner_factory = api
    response = await client.get("/api/auth/me")
    assert response.status_code == 401


async def test_me_returns_current_user(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    response = await client.get("/api/auth/me")

    assert response.status_code == 200
    body = response.json()
    assert body["email"] == user.email
    assert body["organization_id"] == str(org.id)


async def test_logout_clears_session(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    logout_response = await client.post("/api/auth/logout")
    assert logout_response.status_code == 204

    me_response = await client.get("/api/auth/me")
    assert me_response.status_code == 401


from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from cryptography.fernet import Fernet

from app.config import settings
from app.models.enums import UserRole, UserStatus
from app.models.user import User
from app.services.auth.password import hash_password
from app.services.crypto import secrets as crypto_secrets


def _next_code(secret: str) -> str:
    """The next 30-second step's code: codes are single-use, and the current
    one was already spent confirming enrollment."""
    return pyotp.TOTP(secret).at(datetime.now() + timedelta(seconds=30))


@pytest.fixture(autouse=True)
def _fernet_key_for_totp_encryption(monkeypatch):
    """User.otp_secret is transparently encrypted at rest (see
    app/services/auth/totp_secret.py) and fails closed without a FERNET_KEY —
    same requirement production has. The enroll-otp/confirm flow below writes
    that column for real, so it needs one; same monkeypatch pattern as
    tests/services/test_totp_secret.py's `fernet_key` fixture, just autouse
    here since most tests in this module exercise that path."""
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def _seed_local_user_with_password(owner_factory, org, *, password: str = "correct horse battery staple"):
    async with owner_factory() as db:
        user = User(
            organization_id=org.id,
            email="local-login-test@example.com",
            role=UserRole.member,
            status=UserStatus.active,
            auth_method="local",
            password_hash=hash_password(password),
        )
        db.add(user)
        await db.flush()
        await db.refresh(user)
        await db.commit()
        return user


async def test_local_login_invalid_credentials_wrong_password(api):
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)

    response = await client.post(
        "/api/auth/local-login", json={"email": local_user.email, "password": "wrong password entirely"}
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Wrong email or password."


async def test_local_login_unknown_email(api):
    client, owner_factory = api
    _org, _user = await seed_org_and_user(owner_factory)

    response = await client.post(
        "/api/auth/local-login", json={"email": "nobody-here@example.com", "password": "whatever"}
    )

    assert response.status_code == 401
    # Same text as a wrong password, so the page doesn't reveal which emails exist.
    assert response.json()["detail"] == "Wrong email or password."


async def test_local_login_needs_enrollment_when_no_totp(api):
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)

    response = await client.post(
        "/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"}
    )

    assert response.status_code == 200
    assert response.json() == {"needs_enrollment": True}
    assert "dmarc_mfa_pending" in response.cookies or any(
        "mfa_pending" in c for c in response.cookies
    )


async def test_full_local_login_enroll_and_verify_flow(api):
    """Exercises the whole chain: local-login -> enroll-otp -> enroll-otp/confirm
    -> logout -> local-login again -> verify-otp, proving a real session is
    reachable end to end and that a second login correctly demands the code
    from the now-enrolled secret."""
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)

    login_response = await client.post(
        "/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"}
    )
    assert login_response.status_code == 200
    assert login_response.json()["needs_enrollment"] is True

    enroll_response = await client.post("/api/auth/enroll-otp")
    assert enroll_response.status_code == 200
    secret = enroll_response.json()["secret"]

    confirm_response = await client.post(
        "/api/auth/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()}
    )
    assert confirm_response.status_code == 200
    assert len(confirm_response.json()["recovery_codes"]) == 10

    me_response = await client.get("/api/auth/me")
    assert me_response.status_code == 200
    assert me_response.json()["email"] == local_user.email

    await client.post("/api/auth/logout")

    second_login = await client.post(
        "/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"}
    )
    assert second_login.status_code == 200
    assert second_login.json()["needs_enrollment"] is False

    verify_response = await client.post("/api/auth/verify-otp", json={"code": _next_code(secret)})
    assert verify_response.status_code == 204

    final_me = await client.get("/api/auth/me")
    assert final_me.status_code == 200


async def test_enrolled_user_cannot_reenroll_with_attacker_chosen_secret(api):
    """Regression: an attacker holding only the password must not be able to
    swap in their own TOTP secret via the enrollment endpoints and get a
    session — that would make MFA worthless against a stolen password."""
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)
    password = "correct horse battery staple"
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": password})
    real_secret = (await client.post("/api/auth/enroll-otp")).json()["secret"]
    await client.post("/api/auth/enroll-otp/confirm", json={"secret": real_secret, "code": pyotp.TOTP(real_secret).now()})
    await client.post("/api/auth/logout")

    # Attacker: correct password, but no access to the real authenticator.
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": password})
    attacker_secret = pyotp.random_base32()

    assert (await client.post("/api/auth/enroll-otp")).status_code == 409
    hijack = await client.post(
        "/api/auth/enroll-otp/confirm", json={"secret": attacker_secret, "code": pyotp.TOTP(attacker_secret).now()}
    )
    assert hijack.status_code == 409
    assert (await client.get("/api/auth/me")).status_code == 401

    # The real second factor is untouched and still works.
    assert (await client.post("/api/auth/verify-otp", json={"code": _next_code(real_secret)})).status_code == 204


async def test_verify_otp_rejects_wrong_code(api):
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"})
    secret = (await client.post("/api/auth/enroll-otp")).json()["secret"]
    await client.post("/api/auth/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()})
    await client.post("/api/auth/logout")
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"})

    response = await client.post("/api/auth/verify-otp", json={"code": "000000"})

    assert response.status_code == 401


async def test_verify_otp_accepts_recovery_code_once(api):
    """A recovery code is a full TOTP bypass — the security-relevant branch
    here is that it actually works once and is burned after use, not just
    that a wrong code is rejected (see test_verify_otp_rejects_wrong_code)."""
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    local_user = await _seed_local_user_with_password(owner_factory, org)
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"})
    secret = (await client.post("/api/auth/enroll-otp")).json()["secret"]
    confirm_response = await client.post(
        "/api/auth/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()}
    )
    recovery_code = confirm_response.json()["recovery_codes"][0]
    await client.post("/api/auth/logout")
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"})

    first_use = await client.post("/api/auth/verify-otp", json={"code": recovery_code})
    assert first_use.status_code == 204

    await client.post("/api/auth/logout")
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"})
    second_use = await client.post("/api/auth/verify-otp", json={"code": recovery_code})
    assert second_use.status_code == 401


async def test_verify_otp_no_pending_challenge(api):
    client, _owner_factory = api
    response = await client.post("/api/auth/verify-otp", json={"code": "123456"})
    assert response.status_code == 401


async def test_local_login_demo_read_only_skips_mfa(api):
    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False, is_demo_read_only=True)
    local_user = await _seed_local_user_with_password(owner_factory, org)

    response = await client.post(
        "/api/auth/local-login", json={"email": local_user.email, "password": "correct horse battery staple"}
    )

    assert response.status_code == 204

    me_response = await client.get("/api/auth/me")
    assert me_response.status_code == 200


async def test_set_password_success_and_replay_rejected(api):
    """Exercises the real set-password flow end to end: a platform admin
    provisions a local user (POST /api/admin/organizations/{org_id}/users,
    already covered from the admin side by test_create_local_user_for_org in
    test_platform_admin.py), the returned setup_link's token is redeemed
    against /api/auth/set-password, and a second redemption of the same
    token is rejected (the `used_at is not None` branch)."""
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Local Auth Org"})).json()["id"]

    create_response = await client.post(
        f"/api/admin/organizations/{org_id}/users", json={"email": "new-local-user@example.com"}
    )
    assert create_response.status_code == 201
    setup_link = create_response.json()["setup_link"]
    token = parse_qs(urlparse(setup_link).query)["token"][0]

    first_use = await client.post(
        "/api/auth/set-password", json={"token": token, "new_password": "a brand new password entirely"}
    )
    assert first_use.status_code == 200
    assert first_use.json() == {"needs_enrollment": True}
    assert "dmarc_mfa_pending" in first_use.cookies or any("mfa_pending" in c for c in first_use.cookies)

    second_use = await client.post(
        "/api/auth/set-password", json={"token": token, "new_password": "a different password entirely"}
    )
    assert second_use.status_code == 400


async def _mock_entra_success(monkeypatch, *, tenant_id: str, object_id: str, email: str, name: str = "Test User"):
    async def _fake_exchange(**kwargs):
        return {"id_token": "fake-id-token", "access_token": "fake-access-token"}

    async def _fake_validate(id_token):
        return {"tid": tenant_id, "oid": object_id, "preferred_username": email, "name": name, "nonce": "test-nonce"}

    monkeypatch.setattr("app.routers.auth.entra_oidc.exchange_code_for_tokens", _fake_exchange)
    monkeypatch.setattr("app.routers.auth.entra_oidc.validate_id_token", _fake_validate)
    monkeypatch.setattr("app.routers.auth.settings.entra_sso_client_id", "client-id")


async def _sign_in_with_microsoft(client, monkeypatch, *, tenant_id: str, object_id: str, email: str) -> str:
    await _mock_entra_success(monkeypatch, tenant_id=tenant_id, object_id=object_id, email=email)
    client.cookies.clear()
    client.cookies.set("oauth_state", "matching-state")
    client.cookies.set("oauth_verifier", "some-verifier")
    client.cookies.set("oauth_nonce", "test-nonce")
    response = await client.get(
        "/api/auth/callback", params={"code": "auth-code", "state": "matching-state"}, follow_redirects=False
    )
    assert response.status_code == 302 and "dmarc_session" in response.cookies
    return (await client.get("/api/auth/me")).json()["role"]


async def _fresh_entra_org(owner_factory, expected_admin_email: str | None) -> str:
    import uuid

    from app.models.enums import OrganizationStatus
    from app.models.organization import Organization

    tenant_id = str(uuid.uuid4())
    async with owner_factory() as db:
        db.add(Organization(
            name="Fresh Org", entra_tenant_id=tenant_id, status=OrganizationStatus.active,
            expected_admin_email=expected_admin_email,
        ))
        await db.commit()
    return tenant_id


async def test_without_an_expected_admin_the_first_sign_in_is_a_member(api, monkeypatch):
    client, owner_factory = api
    tenant_id = await _fresh_entra_org(owner_factory, None)

    assert await _sign_in_with_microsoft(client, monkeypatch, tenant_id=tenant_id, object_id="o1", email="first@example.com") == "member"


async def test_only_the_expected_admin_becomes_org_admin_whatever_the_order(api, monkeypatch):
    client, owner_factory = api
    tenant_id = await _fresh_entra_org(owner_factory, "boss@example.com")

    assert await _sign_in_with_microsoft(client, monkeypatch, tenant_id=tenant_id, object_id="o1", email="intern@example.com") == "member"
    assert await _sign_in_with_microsoft(client, monkeypatch, tenant_id=tenant_id, object_id="o2", email="Boss@Example.com") == "org_admin"


async def test_callback_creates_returning_org_user_as_member(api, monkeypatch):
    client, owner_factory = api
    org, _existing_user = await seed_org_and_user(owner_factory, entra=True)
    tenant_id = str(org.entra_tenant_id)
    await _mock_entra_success(monkeypatch, tenant_id=tenant_id, object_id="new-object-id", email="newperson@example.com")

    client.cookies.set("oauth_state", "matching-state")
    client.cookies.set("oauth_verifier", "some-verifier")
    client.cookies.set("oauth_nonce", "test-nonce")

    response = await client.get(
        "/api/auth/callback",
        params={"code": "auth-code", "state": "matching-state"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert response.headers["location"] == "/"
    assert "dmarc_session" in response.cookies

    me_response = await client.get("/api/auth/me")
    assert me_response.status_code == 200
    assert me_response.json()["role"] == "member"


async def test_callback_organization_not_provisioned(api, monkeypatch):
    client, _owner_factory = api
    await _mock_entra_success(monkeypatch, tenant_id="00000000-0000-0000-0000-000000000000", object_id="oid", email="a@example.com")
    client.cookies.set("oauth_state", "matching-state")
    client.cookies.set("oauth_verifier", "verifier")
    client.cookies.set("oauth_nonce", "test-nonce")

    response = await client.get(
        "/api/auth/callback",
        params={"code": "auth-code", "state": "matching-state"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert "organization_not_provisioned" in response.headers["location"]


async def test_callback_404_when_sso_disabled(api, monkeypatch):
    client, _owner_factory = api
    called = []

    async def _exchange(**kwargs):
        called.append(kwargs)
        return {}

    monkeypatch.setattr("app.routers.auth.entra_oidc.exchange_code_for_tokens", _exchange)
    client.cookies.set("oauth_state", "matching-state")
    client.cookies.set("oauth_verifier", "verifier")
    client.cookies.set("oauth_nonce", "test-nonce")

    response = await client.get(
        "/api/auth/callback", params={"code": "auth-code", "state": "matching-state"}, follow_redirects=False
    )

    assert response.status_code == 404
    assert called == []


async def test_callback_invalid_state(api, monkeypatch):
    client, _owner_factory = api
    monkeypatch.setattr("app.routers.auth.settings.entra_sso_client_id", "client-id")
    client.cookies.set("oauth_state", "cookie-state")
    client.cookies.set("oauth_verifier", "verifier")

    response = await client.get(
        "/api/auth/callback",
        params={"code": "auth-code", "state": "different-state"},
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert "invalid_state" in response.headers["location"]


async def test_callback_entra_error_param(api, monkeypatch):
    client, _owner_factory = api
    monkeypatch.setattr("app.routers.auth.settings.entra_sso_client_id", "client-id")
    # Without this browser's sign-in state the error isn't acted on.
    response = await client.get("/api/auth/callback", params={"error": "access_denied"}, follow_redirects=False)
    assert response.headers["location"] == "/login?error=invalid_state"

    client.cookies.set("oauth_state", "matching-state")
    response = await client.get(
        "/api/auth/callback", params={"error": "access_denied", "state": "matching-state"}, follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/login?error=access_denied"


async def test_sign_in_lookup_reads_across_orgs_only_for_that_lookup(api, app_sessionmaker):
    from sqlalchemy import text

    from app.models.user import User
    from app.routers.auth import _lookup_across_orgs

    _client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    other_org, _other_user = await seed_org_and_user(owner_factory, entra=True)
    async with app_sessionmaker() as db:
        found = await _lookup_across_orgs(db, lambda: db.get(User, user.id))
        found_id = found.id if found else None
        admin_flag = (await db.execute(text("SELECT current_setting('app.is_platform_admin', true)"))).scalar_one()
        org_ctx = (await db.execute(text("SELECT current_setting('app.current_org_id', true)"))).scalar_one()
        visible = (await db.execute(text("SELECT count(*) FROM users WHERE organization_id = :o"), {"o": other_org.id})).scalar_one()
        await db.rollback()

    assert found_id == user.id
    assert admin_flag == "false"
    assert org_ctx == str(org.id)
    assert visible == 0


async def test_callback_refuses_an_id_token_from_another_sign_in(api, monkeypatch):
    client, _owner_factory = api
    await _mock_entra_success(monkeypatch, tenant_id="00000000-0000-0000-0000-000000000000", object_id="oid", email="a@example.com")
    client.cookies.set("oauth_state", "matching-state")
    client.cookies.set("oauth_verifier", "verifier")
    client.cookies.set("oauth_nonce", "a-different-nonce")

    response = await client.get(
        "/api/auth/callback", params={"code": "auth-code", "state": "matching-state"}, follow_redirects=False
    )

    assert response.status_code == 302
    assert "dmarc_session" not in response.cookies
    assert "organization_not_provisioned" not in response.headers["location"]


async def test_login_sends_a_nonce(api, monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    from app.config import settings

    client, _owner_factory = api
    monkeypatch.setattr(settings, "entra_sso_client_id", "client-id")

    response = await client.get("/api/auth/login", follow_redirects=False)

    nonce = parse_qs(urlsplit(response.headers["location"]).query)["nonce"][0]
    assert nonce and response.cookies["oauth_nonce"] == nonce


async def test_enrollment_refuses_a_secret_the_server_didnt_hand_out(api):
    client, _owner_factory = api

    for weak in ("AAAA", "a" * 32, "JBSWY3DPEHPK3PXP"):
        response = await client.post("/api/auth/enroll-otp/confirm", json={"secret": weak, "code": "123456"})
        assert response.status_code == 422, weak


async def test_microsoft_login_passes_the_email_hint(api, monkeypatch):
    client, _owner_factory = api
    monkeypatch.setattr("app.routers.auth.settings.entra_sso_client_id", "client-id")
    response = await client.get("/api/auth/login", params={"login_hint": "jan@acme.example"}, follow_redirects=False)
    assert response.status_code == 302 and "login_hint=jan%40acme.example" in response.headers["location"]


async def test_a_browser_that_signed_in_before_has_its_own_password_counter(api):
    import httpx

    from app.services.auth.rate_limit import password_account_limiter

    client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory, entra=False)
    password = "correct horse battery staple"
    local_user = await _seed_local_user_with_password(owner_factory, org, password=password)
    await client.post("/api/auth/local-login", json={"email": local_user.email, "password": password})
    await client.post("/api/auth/enroll-otp")
    secret = pyotp.random_base32()
    confirmed = await client.post("/api/auth/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()})
    assert confirmed.status_code == 200
    await client.post("/api/auth/logout")

    # Someone fills the account's shared counter with wrong passwords.
    for _ in range(password_account_limiter.max_events):
        await password_account_limiter.check(local_user.email)

    async with httpx.AsyncClient(
        transport=client._transport, base_url=client.base_url, headers=client.headers
    ) as new_browser:
        refused = await new_browser.post("/api/auth/local-login", json={"email": local_user.email, "password": password})
    known = await client.post("/api/auth/local-login", json={"email": local_user.email, "password": password})

    assert refused.status_code == 429
    assert known.status_code == 200
