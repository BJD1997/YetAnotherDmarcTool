"""What ends an account's access, and the one-time parts of sign-in: disable,
break-glass moves, provider changes from the admin console, single-use codes
and links, the expected admin, and unverified provider emails."""

import asyncio
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.config import settings
from app.models.domain import Domain
from app.models.enums import AuthMethod, DomainVerificationStatus, UserRole, UserStatus
from app.models.mfa_pending_challenge import MfaPendingChallenge
from app.models.organization import Organization
from app.models.password_setup_token import PasswordSetupToken
from app.models.session import UserSession
from app.models.user import DISABLED_BY_ADMIN, DISABLED_BY_SWITCH, User
from app.services.auth import account_reset, session_manager
from app.services.auth.password import hash_password
from app.services.auth.sign_in_flow import complete_sign_in
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, login_as_platform_admin, seed_org_and_user

PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _fernet_key(monkeypatch):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def _local_user(owner_factory, org, email="teammate@test.example", *, enrolled=True, break_glass=False):
    secret = pyotp.random_base32()
    async with owner_factory() as db:
        user = User(
            organization_id=org.id, email=email, role=UserRole.org_admin if break_glass else UserRole.member,
            status=UserStatus.active, auth_method=AuthMethod.local, password_hash=hash_password(PASSWORD),
            otp_secret=secret if enrolled else None,
            otp_enrolled_at=datetime.now(timezone.utc) if enrolled else None,
            is_break_glass=break_glass,
        )
        db.add(user)
        await db.flush()
        await db.refresh(user)
        await db.commit()
    return user, secret


async def _session(owner_factory, user):
    async with owner_factory() as db:
        await session_manager.create_user_session(
            db, user_id=user.id, organization_id=user.organization_id, ip_address="10.0.0.2", user_agent="other"
        )
        await db.commit()


async def _access_left(owner_factory, user) -> tuple[int, int, int]:
    """Active sessions, pending logins, unused setup links."""
    async with owner_factory() as db:
        sessions = (await db.execute(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)))).scalars().all()
        pending = (await db.execute(select(MfaPendingChallenge).where(MfaPendingChallenge.user_id == user.id))).scalars().all()
        links = (await db.execute(select(PasswordSetupToken).where(PasswordSetupToken.user_id == user.id, PasswordSetupToken.used_at.is_(None)))).scalars().all()
    return len(sessions), len(pending), len(links)


async def _give_full_access(client, owner_factory, user):
    """A session, a half-finished login and an unused setup link."""
    await _session(owner_factory, user)
    async with owner_factory() as db:
        await account_reset.issue_password_setup_link(db, await db.get(User, user.id))
        await db.commit()
    client.cookies.clear()
    assert (await client.post("/api/auth/local-login", json={"email": user.email, "password": PASSWORD})).status_code == 200
    client.cookies.clear()
    assert await _access_left(owner_factory, user) == (1, 1, 1)


async def _reload(owner_factory, model, row_id):
    async with owner_factory() as db:
        return await db.get(model, row_id)


async def test_disabling_a_user_ends_all_their_access(api):
    client, owner_factory = api
    org, admin = await seed_org_and_user(owner_factory)
    user, _ = await _local_user(owner_factory, org)
    await _give_full_access(client, owner_factory, user)

    await login_as(client, owner_factory, admin)
    assert (await client.patch(f"/api/users/{user.id}", json={"status": "disabled"})).status_code == 200

    assert await _access_left(owner_factory, user) == (0, 0, 0)
    assert (await _reload(owner_factory, User, user.id)).disabled_reason == DISABLED_BY_ADMIN


async def test_a_setup_link_does_not_sign_in_a_local_account_once_there_is_a_provider(api):
    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory, entra=True)
    user, _ = await _local_user(owner_factory, org)
    async with owner_factory() as db:
        link = await account_reset.issue_password_setup_link(db, await db.get(User, user.id))
        await db.commit()
    token = parse_qs(urlparse(link).query)["token"][0]

    client.cookies.clear()
    response = await client.post("/api/auth/set-password", json={"token": token, "new_password": "a long enough password"})
    assert response.status_code == 409


async def test_a_provider_set_in_the_admin_console_disables_other_local_accounts(api):
    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory, break_glass=True)
    teammate, _ = await _local_user(owner_factory, org)
    await _give_full_access(client, owner_factory, teammate)

    await login_as_platform_admin(client, owner_factory)
    response = await client.patch(f"/api/admin/organizations/{org.id}", json={"entra_tenant_id": str(uuid.uuid4())})
    assert response.status_code == 200

    after = await _reload(owner_factory, User, teammate.id)
    assert (after.status, after.disabled_reason) == (UserStatus.disabled, DISABLED_BY_SWITCH)
    assert await _access_left(owner_factory, teammate) == (0, 0, 0)


async def test_moving_break_glass_signs_out_and_disables_the_previous_account(api):
    client, owner_factory = api
    org, previous = await seed_org_and_user(owner_factory, break_glass=True)
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).entra_tenant_id = uuid.uuid4()
        await db.commit()
    successor, _ = await _local_user(owner_factory, org, "next@test.example")
    await _session(owner_factory, previous)

    await login_as_platform_admin(client, owner_factory)
    response = await client.post(f"/api/admin/organizations/{org.id}/users/{successor.id}/make-break-glass")
    assert response.status_code == 200

    after = await _reload(owner_factory, User, previous.id)
    assert (after.is_break_glass, after.status) == (False, UserStatus.disabled)
    assert await _access_left(owner_factory, previous) == (0, 0, 0)


async def test_a_code_works_once_even_in_parallel(api):
    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    user, secret = await _local_user(owner_factory, org)
    client.cookies.clear()
    assert (await client.post("/api/auth/local-login", json={"email": user.email, "password": PASSWORD})).status_code == 200

    code = pyotp.TOTP(secret).now()
    results = await asyncio.gather(
        client.post("/api/auth/verify-otp", json={"code": code}),
        client.post("/api/auth/verify-otp", json={"code": code}),
    )
    assert sorted(r.status_code for r in results) == [204, 401]


async def _domain(owner_factory, org, name="test.example"):
    async with owner_factory() as db:
        db.add(Domain(organization_id=org.id, name=name, verification_status=DomainVerificationStatus.verified))
        await db.commit()


async def _provider_sign_in(owner_factory, org, subject, email, *, email_verified=True):
    async with owner_factory() as db:
        return await complete_sign_in(
            db, org=await db.get(Organization, org.id), method=AuthMethod.oidc, subject=subject, email=email,
            display_name=None, ip_address="127.0.0.1", user_agent="pytest", email_verified=email_verified,
        )


async def _users(owner_factory, org):
    async with owner_factory() as db:
        return (await db.execute(select(User).where(User.organization_id == org.id))).scalars().all()


async def test_the_expected_admin_email_grants_org_admin_once(api):
    _client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).expected_admin_email = "boss@test.example"
        await db.commit()

    assert (await _provider_sign_in(owner_factory, org, "s1", "boss@test.example")).error is None
    assert (await _reload(owner_factory, Organization, org.id)).expected_admin_email is None

    # A second account with the same address (another subject) is a member.
    await _provider_sign_in(owner_factory, org, "s2", "boss@test.example")
    roles = sorted(u.role.value for u in await _users(owner_factory, org) if u.email == "boss@test.example")
    assert roles == ["member", "org_admin"]


async def test_an_unverified_provider_email_takes_nothing_over(api):
    _client, owner_factory = api
    org, admin = await seed_org_and_user(owner_factory, entra=True)
    await _domain(owner_factory, org)
    async with owner_factory() as db:
        (await db.get(User, admin.id)).entra_object_id = "oid-1"
        (await db.get(Organization, org.id)).expected_admin_email = "boss@test.example"
        await db.commit()

    await _provider_sign_in(owner_factory, org, "s1", "admin@test.example", email_verified=False)
    await _provider_sign_in(owner_factory, org, "s2", "boss@test.example", email_verified=False)

    users = await _users(owner_factory, org)
    assert next(u for u in users if u.id == admin.id).auth_method == AuthMethod.entra
    assert {u.email: u.role for u in users if u.id != admin.id} == {
        "admin@test.example": UserRole.member, "boss@test.example": UserRole.member,
    }


async def test_an_account_an_admin_disabled_keeps_that_person_out_after_a_provider_switch(api):
    _client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    await _domain(owner_factory, org)
    banned, _ = await _local_user(owner_factory, org, "banned@test.example")
    switched, _ = await _local_user(owner_factory, org, "switched@test.example")
    async with owner_factory() as db:
        for user_id, reason in ((banned.id, DISABLED_BY_ADMIN), (switched.id, DISABLED_BY_SWITCH)):
            user = await db.get(User, user_id)
            user.status, user.disabled_reason = UserStatus.disabled, reason
        await db.commit()

    assert (await _provider_sign_in(owner_factory, org, "s1", "banned@test.example")).error == "user_disabled"
    assert (await _provider_sign_in(owner_factory, org, "s2", "switched@test.example")).error is None


async def test_a_teammate_email_in_another_org_gets_the_same_answer(api):
    client, owner_factory = api
    org, admin = await seed_org_and_user(owner_factory)
    other = Organization(name="Other", status=org.status)
    async with owner_factory() as db:
        db.add(other)
        await db.commit()
    await _local_user(owner_factory, other, "taken@test.example")
    await _local_user(owner_factory, org, "mine@test.example")

    await login_as(client, owner_factory, admin)
    answers = [
        await client.post("/api/users", json={"email": email, "role": "member"})
        for email in ("taken@test.example", "mine@test.example")
    ]
    assert [a.status_code for a in answers] == [409, 409]
    assert answers[0].json() == answers[1].json()
