import uuid
from datetime import datetime, timedelta, timezone

import pyotp
import pytest
from cryptography.fernet import Fernet

from app.config import settings
from app.models.enums import UserRole
from app.models.organization import Organization
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, login_as_platform_admin, seed_org_and_user, seed_platform_admin_with_totp


@pytest.fixture(autouse=True)
def _fernet_key_for_totp_encryption(monkeypatch):
    """PlatformAdmin.otp_secret is transparently encrypted at rest (same
    EncryptedSecret column type as User.otp_secret — see
    app/services/auth/totp_secret.py) and fails closed without a FERNET_KEY —
    same requirement production has. Every test below either seeds an
    already-enrolled admin or drives the enroll-otp/confirm flow for real,
    both of which write that column; same monkeypatch pattern as
    tests/services/test_totp_secret.py's `fernet_key` fixture and
    test_auth.py's identically-named autouse fixture, just autouse here
    since nearly every test in this module exercises that path."""
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def test_admin_login_requires_credentials(api):
    client, _owner_factory = api
    response = await client.post("/api/admin/login", json={"email": "nobody@platform.example", "password": "wrong"})
    assert response.status_code == 401


async def test_admin_login_and_verify_otp_full_flow(api):
    client, owner_factory = api
    admin, secret = await seed_platform_admin_with_totp(owner_factory)

    login_response = await client.post(
        "/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"}
    )
    assert login_response.status_code == 200
    assert login_response.json() == {"needs_enrollment": False}

    verify_response = await client.post("/api/admin/verify-otp", json={"code": pyotp.TOTP(secret).now()})
    assert verify_response.status_code == 204

    me_response = await client.get("/api/admin/me")
    assert me_response.status_code == 200
    assert me_response.json()["email"] == admin.email
    assert me_response.json()["auth_type"] == "local"


async def test_enrolled_admin_cannot_reenroll_with_attacker_chosen_secret(api):
    """Regression: the platform admin spans every tenant, so a password-only
    swap of its TOTP secret via the enrollment endpoints would be a full
    cross-tenant compromise."""
    client, owner_factory = api
    admin, real_secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    attacker_secret = pyotp.random_base32()

    assert (await client.post("/api/admin/enroll-otp")).status_code == 409
    hijack = await client.post(
        "/api/admin/enroll-otp/confirm", json={"secret": attacker_secret, "code": pyotp.TOTP(attacker_secret).now()}
    )
    assert hijack.status_code == 409
    assert (await client.get("/api/admin/me")).status_code == 401

    assert (await client.post("/api/admin/verify-otp", json={"code": pyotp.TOTP(real_secret).now()})).status_code == 204


async def test_admin_verify_otp_rejects_wrong_code(api):
    client, owner_factory = api
    admin, _secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})

    response = await client.post("/api/admin/verify-otp", json={"code": "000000"})

    assert response.status_code == 401


async def test_admin_enroll_otp_flow(api):
    client, owner_factory = api

    from app.services.auth.password import hash_password
    from app.models.platform_admin import PlatformAdmin

    async with owner_factory() as db:
        # Unique per run, not a fixed literal — platform_admins carries no FK
        # to organizations (see the model's own docstring), so the `api`
        # fixture's `TRUNCATE organizations CASCADE` never clears this table;
        # a fixed email collides on a UniqueViolationError the next time
        # these tests run against the same persistent container. Every other
        # PlatformAdmin the test suite creates (login_as_platform_admin,
        # seed_platform_admin_with_totp) already avoids this the same way.
        admin = PlatformAdmin(
            email=f"fresh-admin+{uuid.uuid4()}@platform.example",
            password_hash=hash_password("correct horse battery staple"),
            is_active=True,
        )
        db.add(admin)
        await db.flush()
        await db.refresh(admin)
        await db.commit()

    login_response = await client.post(
        "/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"}
    )
    assert login_response.json() == {"needs_enrollment": True}

    enroll_response = await client.post("/api/admin/enroll-otp")
    assert enroll_response.status_code == 200
    secret = enroll_response.json()["secret"]

    confirm_response = await client.post(
        "/api/admin/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()}
    )
    assert confirm_response.status_code == 200
    assert len(confirm_response.json()["recovery_codes"]) == 10

    me_response = await client.get("/api/admin/me")
    assert me_response.status_code == 200
    assert me_response.json()["email"] == admin.email


async def test_admin_logout(api):
    client, owner_factory = api
    admin, secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    await client.post("/api/admin/verify-otp", json={"code": pyotp.TOTP(secret).now()})

    logout_response = await client.post("/api/admin/logout")
    assert logout_response.status_code == 204

    me_response = await client.get("/api/admin/me")
    assert me_response.status_code == 401


async def test_change_password_succeeds_for_local_admin(api):
    client, owner_factory = api
    admin, secret = await seed_platform_admin_with_totp(owner_factory)
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    await client.post("/api/admin/verify-otp", json={"code": pyotp.TOTP(secret).now()})

    response = await client.post(
        "/api/admin/change-password",
        json={"current_password": "correct horse battery staple", "new_password": "a brand new password entirely"},
    )

    assert response.status_code == 204


async def test_change_password_rejects_non_local_session(api):
    """change_password depends on get_current_platform_admin_local, which is
    strict to the local platform_admin_session cookie — a regular org-user
    session (here, an Entra-backed operator-org admin) has no such cookie at
    all, the same situation as any operator-org Entra admin trying to hit
    this endpoint."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin, entra=True)
    await login_as(client, owner_factory, user)

    response = await client.post(
        "/api/admin/change-password",
        json={"current_password": "whatever", "new_password": "a brand new password entirely"},
    )

    assert response.status_code == 401


async def test_admin_verify_otp_accepts_recovery_code_once(api):
    """A recovery code is a full TOTP bypass — mirrors
    test_verify_otp_accepts_recovery_code_once in test_auth.py but for the
    platform-admin router. Drives the real /login -> /enroll-otp ->
    /enroll-otp/confirm flow (same pattern as test_admin_enroll_otp_flow)
    to get a real recovery code, since seed_platform_admin_with_totp seeds
    otp_secret directly and never inserts any PlatformAdminRecoveryCode
    rows."""
    client, owner_factory = api
    from app.models.platform_admin import PlatformAdmin
    from app.services.auth.password import hash_password

    async with owner_factory() as db:
        admin = PlatformAdmin(
            email=f"recovery-admin+{uuid.uuid4()}@platform.example",
            password_hash=hash_password("correct horse battery staple"),
            is_active=True,
        )
        db.add(admin)
        await db.flush()
        await db.refresh(admin)
        await db.commit()

    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    secret = (await client.post("/api/admin/enroll-otp")).json()["secret"]
    confirm_response = await client.post(
        "/api/admin/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()}
    )
    recovery_code = confirm_response.json()["recovery_codes"][0]

    await client.post("/api/admin/logout")
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    first_use = await client.post("/api/admin/verify-otp", json={"code": recovery_code})
    assert first_use.status_code == 204

    await client.post("/api/admin/logout")
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    second_use = await client.post("/api/admin/verify-otp", json={"code": recovery_code})
    assert second_use.status_code == 401


async def test_list_organizations_requires_admin(api):
    client, _owner_factory = api
    response = await client.get("/api/admin/organizations")
    assert response.status_code == 401


async def _listed_org(client, org_id) -> dict | None:
    orgs = (await client.get("/api/admin/organizations")).json()["organizations"]
    return next((o for o in orgs if o["id"] == str(org_id)), None)


async def test_create_and_list_organization(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)

    create_response = await client.post("/api/admin/organizations", json={"name": "Acme Corp"})
    assert create_response.status_code == 201
    org_id = create_response.json()["id"]
    assert create_response.json()["domain_count"] == 0

    assert (await _listed_org(client, org_id))["name"] == "Acme Corp"


async def test_update_organization(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Old Name"})).json()["id"]

    response = await client.patch(f"/api/admin/organizations/{org_id}", json={"name": "New Name"})

    assert response.status_code == 200
    assert response.json()["name"] == "New Name"


async def test_delete_organization(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Deletable Org"})).json()["id"]

    response = await client.delete(f"/api/admin/organizations/{org_id}")

    assert response.status_code == 204
    assert await _listed_org(client, org_id) is None


async def test_delete_operator_organization_blocked(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Operator Org"})).json()["id"]

    async with owner_factory() as db:
        org = await db.get(Organization, uuid.UUID(org_id))
        org.is_operator = True
        await db.commit()

    response = await client.delete(f"/api/admin/organizations/{org_id}")

    assert response.status_code == 400


async def test_create_local_user_for_org(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Local Auth Org"})).json()["id"]

    response = await client.post(
        f"/api/admin/organizations/{org_id}/users", json={"email": "first-user@example.com"}
    )

    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "first-user@example.com"
    assert "setup_link" in body


async def test_an_entra_org_gets_one_break_glass_account_and_no_more_locals(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    entra_tenant_id = str(uuid.uuid4())
    org_id = (await client.post("/api/admin/organizations", json={"name": "Entra Org", "entra_tenant_id": entra_tenant_id})).json()["id"]

    first = await client.post(f"/api/admin/organizations/{org_id}/users", json={"email": "keys@example.com", "role": "member"})
    assert first.status_code == 201, first.text
    assert first.json()["is_break_glass"] is True and first.json()["role"] == "org_admin"

    second = await client.post(f"/api/admin/organizations/{org_id}/users", json={"email": "someone@example.com"})
    assert second.status_code == 409


async def test_creating_an_org_with_its_break_glass_account(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    created = await client.post("/api/admin/organizations", json={"name": "New Org", "break_glass_email": "keys@new.example"})
    assert created.status_code == 201, created.text
    assert created.json()["has_break_glass"] is True and "token=" in created.json()["break_glass_setup_link"]
    users = (await client.get(f"/api/admin/organizations/{created.json()['id']}/users")).json()
    assert [(u["email"], u["is_break_glass"], u["role"]) for u in users] == [("keys@new.example", True, "org_admin")]


async def test_a_local_org_keeps_adding_teammates(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Local Org", "break_glass_email": "keys@local.example"})).json()["id"]
    teammate = await client.post(f"/api/admin/organizations/{org_id}/users", json={"email": "two@local.example", "role": "member"})
    assert teammate.status_code == 201 and teammate.json()["is_break_glass"] is False


async def test_platform_admin_can_move_the_break_glass_to_another_local_account(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Local Org", "break_glass_email": "keys@local.example"})).json()["id"]
    two = (await client.post(f"/api/admin/organizations/{org_id}/users", json={"email": "two@local.example", "role": "member"})).json()

    moved = await client.post(f"/api/admin/organizations/{org_id}/users/{two['id']}/make-break-glass")
    assert moved.status_code == 200, moved.text
    users = {u["email"]: u for u in (await client.get(f"/api/admin/organizations/{org_id}/users")).json()}
    assert users["two@local.example"]["is_break_glass"] is True and users["two@local.example"]["role"] == "org_admin"
    assert users["keys@local.example"]["is_break_glass"] is False


async def test_platform_admin_removes_an_account_left_by_a_provider_switch(api):
    from app.models.enums import AuthMethod, UserRole, UserStatus
    from app.models.user import User

    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Entra Org", "entra_tenant_id": str(uuid.uuid4())})).json()["id"]
    async with owner_factory() as db:
        old = User(organization_id=uuid.UUID(org_id), email="me@entra.example", auth_method=AuthMethod.oidc,
                   external_subject="authentik-sub", role=UserRole.org_admin, status=UserStatus.active)
        current = User(organization_id=uuid.UUID(org_id), email="me@entra.example", auth_method=AuthMethod.entra,
                       entra_object_id="oid", role=UserRole.org_admin, status=UserStatus.active)
        db.add_all([old, current])
        await db.commit()

    users = {u["id"]: u["removable"] for u in (await client.get(f"/api/admin/organizations/{org_id}/users")).json()}
    assert users == {str(old.id): True, str(current.id): False}
    assert (await client.delete(f"/api/admin/organizations/{org_id}/users/{current.id}")).status_code == 409
    assert (await client.delete(f"/api/admin/organizations/{org_id}/users/{old.id}")).status_code == 204
    assert [u["id"] for u in (await client.get(f"/api/admin/organizations/{org_id}/users")).json()] == [str(current.id)]


async def test_platform_admin_can_only_change_mailbox_consent(api):
    from app.models.mailbox_connection import MailboxConnection

    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Mailbox Org"})).json()["id"]

    missing = await client.patch(f"/api/admin/organizations/{org_id}/mailbox-connection", json={"consent_status": "revoked"})
    assert missing.status_code == 404

    async with owner_factory() as db:
        db.add(MailboxConnection(organization_id=org_id, mailbox_address="reports@example.com"))
        await db.commit()

    granted = await client.patch(f"/api/admin/organizations/{org_id}/mailbox-connection", json={"consent_status": "granted"})
    assert granted.status_code == 200
    assert granted.json()["consent_status"] == "granted" and granted.json()["mailbox_address"] == "reports@example.com"

    # The address isn't the platform admin's to change.
    ignored = await client.patch(
        f"/api/admin/organizations/{org_id}/mailbox-connection", json={"consent_status": "revoked", "mailbox_address": "x@evil.example"}
    )
    assert ignored.json()["mailbox_address"] == "reports@example.com"


async def test_list_organizations_includes_aggregates(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    await client.post("/api/admin/organizations", json={"name": "Org One"})
    await client.post("/api/admin/organizations", json={"name": "Org Two"})

    response = await client.get("/api/admin/organizations")

    assert response.status_code == 200
    body = response.json()["organizations"]
    assert len(body) == 2
    for org in body:
        assert org["domain_count"] == 0
        assert org["job_error_count_7d"] == 0
        assert org["last_report_at"] is None


async def test_list_organizations_aggregates_reflect_real_data(api):
    """test_list_organizations_includes_aggregates only exercises the
    all-zero fallback path (fresh orgs, nothing related seeded yet). This
    covers the actual GROUP BY/.in_(org_ids) batching in org_aggregates,
    the 7-day job-error cutoff, and the last_report_at.isoformat() branch —
    real non-zero data in, real non-zero rollup values out."""
    from datetime import datetime, timezone

    from app.models.dmarc_aggregate import DmarcAggregateReport
    from app.models.domain import Domain
    from app.models.enums import JobStatus, JobType
    from app.models.job_run import JobRun

    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Org With Data"})).json()["id"]
    other_org_id = (await client.post("/api/admin/organizations", json={"name": "Org Without Data"})).json()["id"]

    async with owner_factory() as db:
        domain = Domain(organization_id=uuid.UUID(org_id), name="example.com")
        db.add(domain)
        await db.flush()

        db.add(
            JobRun(
                job_type=JobType.mailbox_poll,
                organization_id=uuid.UUID(org_id),
                status=JobStatus.failure,
                started_at=datetime.now(timezone.utc),
            )
        )
        db.add(
            DmarcAggregateReport(
                organization_id=uuid.UUID(org_id),
                domain_id=domain.id,
                report_id="report-1",
                org_name="reporter.example",
                date_range_begin=datetime.now(timezone.utc),
                date_range_end=datetime.now(timezone.utc),
                policy_published_domain="example.com",
                received_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()

    response = await client.get("/api/admin/organizations")

    assert response.status_code == 200
    body = response.json()["organizations"]
    org = next(o for o in body if o["id"] == org_id)
    assert org["domain_count"] == 1
    assert org["job_error_count_7d"] == 1
    assert org["last_report_at"] is not None

    other_org = next(o for o in body if o["id"] == other_org_id)
    assert other_org["domain_count"] == 0
    assert other_org["job_error_count_7d"] == 0
    assert other_org["last_report_at"] is None


async def test_list_organization_names_unpaginated(api):
    """Regression test for Fix 2: the /organizations/names picker/lookup
    endpoint must return every organization as a bare list, never a page
    of it — AdminJobRuns' org filter dropdown and name lookup broke on a
    real platform with 200+ orgs because it was reading the paginated
    /organizations endpoint's first 50-row page and never called
    fetchNextPage for it."""
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        await set_platform_admin_context(db, is_admin=True)
        for i in range(60):
            db.add(Organization(name=f"Org {i:03d}"))
        await db.commit()

    response = await client.get("/api/admin/organizations/names")

    assert response.status_code == 200
    body = response.json()
    assert isinstance(body, list)
    assert len(body) == 60
    assert {org["name"] for org in body} == {f"Org {i:03d}" for i in range(60)}
    assert all(set(org.keys()) == {"id", "name"} for org in body)


async def test_list_organization_names_requires_admin(api):
    client, _owner_factory = api
    response = await client.get("/api/admin/organizations/names")
    assert response.status_code == 401


async def test_organizations_names_route_not_shadowed_by_org_id_route(api):
    """/organizations/names must resolve to the dedicated names route, not
    be swallowed by GET /organizations/{org_id} trying (and failing) to
    parse "names" as a UUID — this is the exact placement bug the fix's
    route ordering guards against."""
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)

    response = await client.get("/api/admin/organizations/names")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


async def test_list_organizations_paginated_and_searchable(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        from app.models.organization import Organization
        await set_platform_admin_context(db, is_admin=True)
        for name in ["Zeta Corp", "Alpha Corp", "Beta Corp"]:
            db.add(Organization(name=name))
        await db.commit()

    page1 = await client.get("/api/admin/organizations", params={"limit": 2})
    assert page1.status_code == 200
    body1 = page1.json()
    # Ascending alphabetical, not newest-first.
    assert [o["name"] for o in body1["organizations"]] == ["Alpha Corp", "Beta Corp"]
    assert body1["has_more"] is True
    assert body1["summary"]["total"] == 3

    last_id = body1["organizations"][-1]["id"]
    page2 = await client.get("/api/admin/organizations", params={"limit": 2, "before_id": last_id})
    body2 = page2.json()
    assert [o["name"] for o in body2["organizations"]] == ["Zeta Corp"]
    assert body2["has_more"] is False
    # The summary bar is only ever read from the first page (see
    # AdminOrganizations.tsx) — org_summary_stats is skipped on later pages
    # rather than computed and discarded.
    assert body2["summary"] is None

    search = await client.get("/api/admin/organizations", params={"search": "zeta"})
    assert [o["name"] for o in search.json()["organizations"]] == ["Zeta Corp"]
    assert search.json()["summary"]["total"] == 1


async def test_organizations_summary_job_errors_respects_search_filter(api):
    """The orgs_with_job_errors_7d subquery must be scoped by the same
    `search` filter as the org listing itself, not counted globally —
    flagged during the pagination review as the easiest part of this
    combination to get wrong. Seeds one org matching the search term with a
    recent job failure and a second, non-matching org that also has one, and
    checks the count reflects only the matching org."""
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        from app.models.enums import JobStatus, JobType
        from app.models.job_run import JobRun
        await set_platform_admin_context(db, is_admin=True)
        matching_org = Organization(name="Acme Corp")
        other_org = Organization(name="Globex Inc")
        db.add(matching_org)
        db.add(other_org)
        await db.flush()
        db.add(
            JobRun(
                organization_id=matching_org.id, job_type=JobType.mailbox_poll, status=JobStatus.failure,
                started_at=now - timedelta(hours=1), finished_at=now,
            )
        )
        db.add(
            JobRun(
                organization_id=other_org.id, job_type=JobType.mailbox_poll, status=JobStatus.failure,
                started_at=now - timedelta(hours=1), finished_at=now,
            )
        )
        await db.commit()

    response = await client.get("/api/admin/organizations", params={"search": "acme"})
    body = response.json()
    assert [o["name"] for o in body["organizations"]] == ["Acme Corp"]
    assert body["summary"]["orgs_with_job_errors_7d"] == 1


async def test_organizations_summary_counts_status_and_errors(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        from app.models.organization import Organization
        from app.models.enums import OrganizationStatus
        await set_platform_admin_context(db, is_admin=True)
        db.add(Organization(name="Active One", status=OrganizationStatus.active))
        db.add(Organization(name="Suspended One", status=OrganizationStatus.suspended))
        await db.commit()

    response = await client.get("/api/admin/organizations")
    summary = response.json()["summary"]
    assert summary["active"] >= 1
    assert summary["suspended"] == 1


async def test_job_runs_empty(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)

    response = await client.get("/api/admin/job-runs")

    assert response.status_code == 200
    assert response.json() == {"job_runs": [], "has_more": False}


async def test_job_runs_paginated(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        from app.models.enums import JobStatus, JobType
        from app.models.job_run import JobRun
        await set_platform_admin_context(db, is_admin=True)
        for i in range(3):
            db.add(
                JobRun(
                    organization_id=org.id, job_type=JobType.mailbox_poll, status=JobStatus.success,
                    started_at=now - timedelta(hours=3 - i), finished_at=now - timedelta(hours=3 - i) + timedelta(minutes=1),
                )
            )
        await db.commit()

    page1 = await client.get("/api/admin/job-runs", params={"limit": 2})
    assert page1.status_code == 200
    body1 = page1.json()
    assert len(body1["job_runs"]) == 2
    assert body1["has_more"] is True

    last_id = body1["job_runs"][-1]["id"]
    page2 = await client.get("/api/admin/job-runs", params={"limit": 2, "before_id": last_id})
    body2 = page2.json()
    assert len(body2["job_runs"]) == 1
    assert body2["has_more"] is False


async def test_job_runs_summary_empty(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)

    response = await client.get("/api/admin/job-runs/summary")

    assert response.status_code == 200
    body = response.json()
    assert body["last_failure"] is None
    assert body["success_rate_pct_24h"] is None
    assert body["reports_processed_today"] == 0


async def test_job_runs_summary_marks_last_failure_recovered_after_a_later_success(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)

    from app.db.rls import set_platform_admin_context
    from app.models.enums import JobStatus, JobType, OrganizationStatus
    from app.models.job_run import JobRun
    from app.models.organization import Organization

    async with owner_factory() as db:
        other_org = Organization(name="Other Org", status=OrganizationStatus.active)
        db.add(other_org)
        await db.commit()
        await db.refresh(other_org)

    async def add(org_id, status, hours_ago):
        async with owner_factory() as db:
            await set_platform_admin_context(db, is_admin=True)
            db.add(JobRun(organization_id=org_id, job_type=JobType.mailbox_poll, status=status,
                          started_at=now - timedelta(hours=hours_ago), error_message="down" if status == JobStatus.failure else None))
            await db.commit()

    await add(org.id, JobStatus.failure, 5)
    await add(other_org.id, JobStatus.success, 4)
    body = (await client.get("/api/admin/job-runs/summary")).json()
    assert body["last_failure"]["recovered"] is False

    await add(org.id, JobStatus.success, 3)
    body = (await client.get("/api/admin/job-runs/summary")).json()
    assert body["last_failure"]["organization_id"] == str(org.id)
    assert body["last_failure"]["recovered"] is True


async def test_entra_consent_callback_success(monkeypatch):
    """Unauthenticated, no DB fixture needed — this endpoint does no DB
    writes at all (see its own docstring)."""
    import httpx
    from httpx import ASGITransport

    from app.main import app

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        monkeypatch.setattr(settings, "entra_mail_client_id", None)
        off = await client.get("/api/admin/entra/consent-callback")
        monkeypatch.setattr(settings, "entra_mail_client_id", "mail-app")
        response = await client.get("/api/admin/entra/consent-callback")

    assert off.status_code == 404  # no mail app, no consent link that leads here
    assert response.status_code == 200
    assert "Mail access granted" in response.text


async def test_entra_consent_callback_error(monkeypatch):
    import httpx
    from httpx import ASGITransport

    from app.main import app

    monkeypatch.setattr(settings, "entra_mail_client_id", "mail-app")
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/api/admin/entra/consent-callback", params={"error": "access_denied", "error_description": "User declined"}
        )

    assert response.status_code == 200
    assert "wasn't granted" in response.text
    assert "access_denied" in response.text


@pytest.mark.parametrize(
    "key, expected",
    [(None, "FERNET_KEY is not set"), ("not-a-real-key", "FERNET_KEY isn't a valid key")],
)
async def test_enrollment_without_a_usable_fernet_key_says_so(api, monkeypatch, key, expected):
    """Regression: a missing or malformed FERNET_KEY made the first
    authenticator setup fail with a bare "Internal Server Error"."""
    from app.models.platform_admin import PlatformAdmin
    from app.services.auth.password import hash_password

    client, owner_factory = api
    async with owner_factory() as db:
        admin = PlatformAdmin(
            email=f"fresh-admin+{uuid.uuid4()}@platform.example",
            password_hash=hash_password("correct horse battery staple"),
            is_active=True,
        )
        db.add(admin)
        await db.commit()
    await client.post("/api/admin/login", json={"email": admin.email, "password": "correct horse battery staple"})
    secret = (await client.post("/api/admin/enroll-otp")).json()["secret"]

    monkeypatch.setattr(settings, "fernet_key", key)
    crypto_secrets._fernet.cache_clear()
    response = await client.post(
        "/api/admin/enroll-otp/confirm", json={"secret": secret, "code": pyotp.TOTP(secret).now()}
    )

    assert response.status_code == 503
    assert expected in response.json()["detail"]
    assert "openssl rand -base64 32" in response.json()["detail"]


async def test_job_runs_filter_by_date_range(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org, _user = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        from app.db.rls import set_platform_admin_context
        from app.models.enums import JobStatus, JobType
        from app.models.job_run import JobRun
        await set_platform_admin_context(db, is_admin=True)
        for day in (1, 5, 9):
            started = datetime(2026, 9, day, 12, tzinfo=timezone.utc)
            db.add(
                JobRun(
                    organization_id=org.id, job_type=JobType.mailbox_poll, status=JobStatus.success,
                    started_at=started, finished_at=started + timedelta(minutes=1),
                )
            )
        await db.commit()

    response = await client.get(
        "/api/admin/job-runs", params={"from": "2026-09-03T00:00:00Z", "to": "2026-09-08T00:00:00Z"}
    )

    assert response.status_code == 200
    assert [r["started_at"][:10] for r in response.json()["job_runs"]] == ["2026-09-05"]


async def test_admin_sign_in_events_filter_by_date_range(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    async with owner_factory() as db:
        from app.models.enums import AuthMethod, SignInResult
        from app.models.sign_in_event import SignInEvent
        for email, day in (("before@example.com", 1), ("inside@example.com", 5)):
            db.add(
                SignInEvent(
                    attempted_email=email, auth_method=AuthMethod.platform_admin,
                    result=SignInResult.failure, created_at=datetime(2026, 9, day, 12, tzinfo=timezone.utc),
                )
            )
        await db.commit()

    response = await client.get(
        "/api/admin/sign-in-events", params={"from": "2026-09-03T00:00:00Z", "to": "2026-09-08T00:00:00Z"}
    )

    assert response.status_code == 200
    assert [e["email"] for e in response.json()["events"]] == ["inside@example.com"]


async def test_the_admin_email_is_optional_and_kept_lowercase(api):
    # The break-glass account promotes people; an admin email is optional.
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    tenant = str(uuid.uuid4())

    without = await client.post("/api/admin/organizations", json={"name": "No Admin Org", "entra_tenant_id": str(uuid.uuid4())})
    assert without.status_code == 201

    created = await client.post(
        "/api/admin/organizations",
        json={"name": "Admin Org", "entra_tenant_id": tenant, "expected_admin_email": "Boss@Example.com"},
    )
    assert created.status_code == 201
    assert created.json()["expected_admin_email"] == "boss@example.com"
    assert created.json()["has_org_admin"] is False

    org_id = created.json()["id"]
    changed = await client.patch(f"/api/admin/organizations/{org_id}", json={"expected_admin_email": "new@example.com"})
    assert changed.json()["expected_admin_email"] == "new@example.com"


async def test_platform_admin_can_make_a_member_org_admin(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org, member = await seed_org_and_user(owner_factory, role=UserRole.member, entra=True)

    assert (await _listed_org(client, org.id))["has_org_admin"] is False

    response = await client.post(f"/api/admin/organizations/{org.id}/users/{member.id}/make-org-admin")

    assert response.status_code == 200 and response.json()["role"] == "org_admin"
    assert (await _listed_org(client, org.id))["has_org_admin"] is True


async def test_domain_limits_and_sweep_budget_are_set_per_organization(api):
    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    org_id = (await client.post("/api/admin/organizations", json={"name": "Limits Org"})).json()["id"]

    custom = await client.patch(
        f"/api/admin/organizations/{org_id}",
        json={"max_domains": 1000, "max_pending_domains": 40, "sweep_budget_minutes": 10},
    )
    assert custom.json()["limits"]["effective"] == {"max_domains": 1000, "max_pending_domains": 40, "sweep_budget_minutes": 10}

    back = await client.patch(f"/api/admin/organizations/{org_id}", json={"max_domains": None})
    limits = back.json()["limits"]
    assert limits["max_domains"] is None and limits["effective"]["max_domains"] == 250
    assert limits["max_pending_domains"] == 40

    too_big = await client.patch(f"/api/admin/organizations/{org_id}", json={"max_domains": 20_000})
    assert too_big.status_code == 422


async def test_sweeps_overview_lists_the_slowest_organization_first(api):
    from app.models.organization import Organization

    client, owner_factory = api
    await login_as_platform_admin(client, owner_factory)
    fast = (await client.post("/api/admin/organizations", json={"name": "Fast"})).json()["id"]
    slow = (await client.post("/api/admin/organizations", json={"name": "Slow"})).json()["id"]
    async with owner_factory() as db:
        (await db.get(Organization, uuid.UUID(fast))).dns_sweep_stats = {"seconds": 3, "domains": 1}
        (await db.get(Organization, uuid.UUID(slow))).dns_sweep_stats = {"seconds": 300, "domains": 90}
        await db.commit()

    body = (await client.get("/api/admin/sweeps")).json()

    names = [o["name"] for o in body["organizations"]]
    assert names.index("Slow") < names.index("Fast")
    assert body["slow"] is False
