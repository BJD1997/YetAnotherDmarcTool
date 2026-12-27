"""Sign-in fixes from the security scan: long values in the sign-in log,
rate limits on the remaining sign-in routes, local accounts on SSO orgs and
cross-site sign-in starts."""

from sqlalchemy import select

from app.models.sign_in_event import SignInEvent
from tests.conftest import seed_org_and_user


async def test_long_user_agent_is_cut_to_fit_the_sign_in_log(api):
    client, owner_factory = api
    response = await client.post(
        "/api/auth/local-login",
        json={"email": "nobody@test.example", "password": "wrong"},
        headers={"user-agent": "x" * 5000},
    )
    assert response.status_code == 401
    async with owner_factory() as db:
        event = (await db.execute(select(SignInEvent))).scalars().one()
    assert len(event.user_agent) == 512


async def test_old_sign_in_events_are_deleted(api, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from app.models.enums import AuthMethod, SignInResult
    from app.services.auth.sign_in_log import record_sign_in_event
    from app.services.retention import forensic_purge

    _client, owner_factory = api
    monkeypatch.setattr(forensic_purge, "async_session_factory", owner_factory)
    async with owner_factory() as db:
        for days in (400, 10):
            await record_sign_in_event(
                db, result=SignInResult.failure, auth_method=AuthMethod.local, ip_address=None, user_agent=None,
                attempted_email=f"{days}@test.example",
                created_at=datetime.now(timezone.utc) - timedelta(days=days),
            )
        await db.commit()

    await forensic_purge.run_retention_purge()

    async with owner_factory() as db:
        emails = (await db.execute(select(SignInEvent.attempted_email))).scalars().all()
    assert emails == ["10@test.example"]


async def test_auth_callback_is_rate_limited(api):
    client, _ = api
    codes = [(await client.get("/api/auth/callback?error=x")).status_code for _ in range(70)]
    assert 429 in codes


async def test_set_password_is_rate_limited(api):
    client, _ = api
    codes = [
        (await client.post("/api/auth/set-password", json={"token": "x", "new_password": "y" * 12})).status_code
        for _ in range(12)
    ]
    assert codes[-1] == 429


async def test_cross_site_oidc_start_goes_to_the_sign_in_page_first(api):
    client, _ = api
    response = await client.get(
        "/api/auth/oidc/start?org=acme", headers={"sec-fetch-site": "cross-site"}, follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/login/acme"


async def test_oidc_start_from_a_script_goes_to_the_sign_in_page(api):
    client, _ = api
    response = await client.get(
        "/api/auth/oidc/start?org=acme",
        headers={"sec-fetch-site": "same-origin", "sec-fetch-mode": "cors"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/login/acme"


async def _local_member(owner_factory, org, status):
    from app.models.enums import AuthMethod, UserRole
    from app.models.user import User
    from app.services.auth.password import hash_password

    async with owner_factory() as db:
        user = User(
            organization_id=org.id, email="old-local@test.example", role=UserRole.member, status=status,
            auth_method=AuthMethod.local, password_hash=hash_password("correct horse battery staple"),
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
    return user


async def test_local_accounts_stay_off_once_the_org_has_a_provider(api):
    from app.models.enums import UserStatus
    from tests.conftest import login_as

    client, owner_factory = api
    org, admin = await seed_org_and_user(owner_factory, entra=True)
    member = await _local_member(owner_factory, org, UserStatus.disabled)
    await login_as(client, owner_factory, admin)

    response = await client.patch(f"/api/users/{member.id}", json={"status": "active"})
    assert response.status_code == 409


async def test_local_login_refused_once_the_org_has_a_provider(api):
    from app.models.enums import UserStatus

    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory, entra=True)
    await _local_member(owner_factory, org, UserStatus.active)
    response = await client.post(
        "/api/auth/local-login", json={"email": "old-local@test.example", "password": "correct horse battery staple"}
    )
    assert response.status_code == 401
