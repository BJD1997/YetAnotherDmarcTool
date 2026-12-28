import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.config import settings
from app.main import app
from app.models.enums import AuthMethod, UserRole, UserStatus
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.session import UserSession
from app.models.user import User
from app.services import msp
from tests.conftest import login_as, login_as_platform_admin

ACCESS = "/api/msp/access"
CURRENT = "/api/organizations/current"


@pytest.fixture(autouse=True)
def _msp_mode(monkeypatch):
    monkeypatch.setattr(settings, "msp_mode", True)


async def _org(owner_factory, name, **fields):
    async with owner_factory() as db:
        org = Organization(name=name, **fields)
        db.add(org)
        await db.commit()
        return org


async def _user(owner_factory, org, role=UserRole.member, msp_role=None):
    async with owner_factory() as db:
        user = User(
            organization_id=org.id, email=f"{uuid.uuid4().hex[:8]}@example.com", display_name="Jan", role=role,
            status=UserStatus.active, auth_method=AuthMethod.local, msp_role=msp_role,
        )
        db.add(user)
        await db.commit()
        return user


async def _set(owner_factory, row, **fields):
    async with owner_factory() as db:
        found = await db.get(type(row), row.id)
        for key, value in fields.items():
            setattr(found, key, value)
        await db.commit()


async def _visits(owner_factory):
    async with owner_factory() as db:
        return list((await db.execute(select(MspVisit).order_by(MspVisit.started_at))).scalars())


@pytest.fixture
async def orgs(api):
    _, owner_factory = api
    return (
        await _org(owner_factory, "Our MSP", is_operator=True),
        await _org(owner_factory, "Bakery", msp_access=True),
    )


async def _visiting(client, owner_factory, orgs, msp_role):
    operator, customer = orgs
    user = await _user(owner_factory, operator, msp_role=msp_role)
    await login_as(client, owner_factory, user)
    assert (await client.post(f"/api/msp/customers/{customer.id}/open")).status_code == 204
    return user


async def test_a_visit_from_start_to_end(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    user = await _visiting(client, owner_factory, orgs, "engineer")

    me = (await client.get("/api/auth/me")).json()
    assert me["organization_id"] == str(customer.id)
    assert me["visiting"] == {"name": "Bakery", "role": "engineer"}
    assert me["role"] == "org_admin" and me["is_break_glass"] is False
    assert (await client.get(CURRENT)).json()["name"] == "Bakery"
    # Not in the customer's team, and not saved there either.
    assert (await client.get("/api/users")).json() == []

    assert (await client.post("/api/msp/leave")).status_code == 204
    me = (await client.get("/api/auth/me")).json()
    assert me["organization_id"] == str(operator.id) and me["visiting"] is None and me["msp_role"] == "engineer"
    [visit] = await _visits(owner_factory)
    assert (visit.organization_id, visit.user_id, visit.user_email) == (customer.id, user.id, user.email)
    assert visit.msp_name == "Our MSP" and visit.role == "engineer" and visit.ended_at is not None


async def test_an_engineer_changes_the_customers_settings_but_not_who_gets_in(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "engineer")
    changed = await client.patch(CURRENT, json={"name": "Bakery", "rating_window_days": 60})
    assert changed.status_code == 200 and changed.json()["rating_window_days"] == 60
    assert (await client.post("/api/domains", json={"name": "bakery.example.com"})).status_code == 201

    for response in (
        await client.patch(CURRENT, json={"name": "Bakery", "require_passkey": False}),
        await client.put(ACCESS, json={"allowed": True}),
        await client.post("/api/users", json={"email": "me@example.com", "display_name": "Me", "role": "org_admin"}),
        await client.get("/api/auth/passkeys"),
        await client.post("/api/auth/change-password", json={"current_password": "x", "new_password": "y" * 12}),
    ):
        assert response.status_code == 403


async def test_a_viewer_only_looks(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "viewer")
    assert (await client.get("/api/auth/me")).json()["role"] == "member"
    assert (await client.get("/api/domains")).status_code == 200
    assert (await client.patch(CURRENT, json={"name": "Mine"})).status_code == 403
    assert (await client.post("/api/domains", json={"name": "bakery.example.com"})).status_code == 403


async def test_who_can_open_a_customer(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    url = f"/api/msp/customers/{customer.id}/open"
    outsider = await _user(owner_factory, await _org(owner_factory, "Florist"), role=UserRole.org_admin, msp_role="engineer")
    for user in (await _user(owner_factory, operator), outsider):
        await login_as(client, owner_factory, user)
        assert (await client.get("/api/msp/customers")).status_code == 403
        assert (await client.post(url)).status_code == 403
    await login_as(client, owner_factory, await _user(owner_factory, operator, role=UserRole.org_admin))
    assert (await client.post(url)).status_code == 204
    assert (await client.get("/api/auth/me")).json()["msp_role"] == "admin"


async def test_which_customers_can_be_opened(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    closed = await _org(owner_factory, "Closed shop")
    demo = await _org(owner_factory, "Demo", msp_access=True, is_demo_read_only=True)
    await login_as(client, owner_factory, await _user(owner_factory, operator, msp_role="engineer"))
    listed = (await client.get("/api/msp/customers")).json()
    assert [(o["name"], o["access"]) for o in listed] == [("Bakery", True), ("Closed shop", False)]
    for org, status in ((closed, 403), (demo, 404), (operator, 404)):
        assert (await client.post(f"/api/msp/customers/{org.id}/open")).status_code == status
    assert await _visits(owner_factory) == []


async def test_a_visit_ends_the_moment_a_condition_no_longer_holds(api, orgs, monkeypatch):
    client, owner_factory = api
    operator, customer = orgs
    user = await _visiting(client, owner_factory, orgs, "engineer")
    [visit] = await _visits(owner_factory)
    now = datetime.now(timezone.utc)
    for row, broken, fine in (
        (customer, {"msp_access": False}, {"msp_access": True}),
        (user, {"msp_role": None}, {"msp_role": "engineer"}),
        (operator, {"is_operator": False}, {"is_operator": True}),
        (visit, {"ended_at": now}, {"ended_at": None}),
        (visit, {"started_at": now - timedelta(hours=9)}, {"started_at": now}),
    ):
        await _set(owner_factory, row, **broken)
        assert (await client.get("/api/domains")).status_code == 409, broken
        await _set(owner_factory, row, **fine)
        assert (await client.get("/api/domains")).status_code == 200, fine
    monkeypatch.setattr(settings, "msp_mode", False)
    assert (await client.get("/api/auth/me")).status_code == 409
    assert (await client.post("/api/msp/leave")).status_code == 204
    assert (await client.get("/api/auth/me")).json()["organization_id"] == str(operator.id)


async def test_the_customer_sees_visits_and_closes_the_door(api, orgs):
    client, owner_factory = api
    _, customer = orgs
    visitor = await _visiting(client, owner_factory, orgs, "engineer")
    msp_cookie = client.cookies[settings.session_cookie_name]
    client.cookies.clear()

    await login_as(client, owner_factory, await _user(owner_factory, customer, role=UserRole.org_admin))
    access = (await client.get(ACCESS)).json()
    assert access["allowed"] is True
    assert [(v["email"], v["ended_at"]) for v in access["visits"]] == [(visitor.email, None)]
    assert (await client.put(ACCESS, json={"allowed": False})).status_code == 204
    access = (await client.get(ACCESS)).json()
    assert access["allowed"] is False and access["visits"][0]["ended_at"]

    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, msp_cookie)
    assert (await client.get("/api/domains")).status_code == 409
    await client.post("/api/msp/leave")
    assert (await client.post(f"/api/msp/customers/{customer.id}/open")).status_code == 403


async def test_a_tab_showing_another_organization_is_refused(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    await _visiting(client, owner_factory, orgs, "engineer")
    old_tab, this_tab = ({"X-Organization": str(org.id)} for org in (operator, customer))
    assert (await client.patch(CURRENT, json={"name": "Wrong"}, headers=old_tab)).status_code == 409
    assert (await client.patch(CURRENT, json={"name": "Right"}, headers=this_tab)).status_code == 200


async def test_signing_out_ends_the_visit(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "viewer")
    assert (await client.post("/api/auth/logout")).status_code == 204
    [visit] = await _visits(owner_factory)
    assert visit.ended_at is not None


async def test_opening_another_customer_ends_the_first_visit(api, orgs):
    client, owner_factory = api
    florist = await _org(owner_factory, "Florist", msp_access=True)
    await _visiting(client, owner_factory, orgs, "viewer")
    assert (await client.post(f"/api/msp/customers/{florist.id}/open")).status_code == 204
    assert (await client.get("/api/auth/me")).json()["visiting"]["name"] == "Florist"
    assert [v.ended_at is None for v in await _visits(owner_factory)] == [False, True]


async def test_an_msp_admin_gives_out_roles(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    admin = await _user(owner_factory, operator, role=UserRole.org_admin)
    member = await _user(owner_factory, operator)
    stranger = await _user(owner_factory, customer)
    await login_as(client, owner_factory, admin)
    assert (await client.put(f"/api/msp/staff/{member.id}", json={"role": "viewer"})).status_code == 204
    roles = {u["id"]: u["msp_role"] for u in (await client.get("/api/users")).json()}
    assert roles == {str(admin.id): "admin", str(member.id): "viewer"}
    assert (await client.put(f"/api/msp/staff/{stranger.id}", json={"role": "viewer"})).status_code == 404
    assert (await client.put(f"/api/msp/staff/{member.id}", json={"role": "admin"})).status_code == 422
    await login_as(client, owner_factory, member)
    assert (await client.put(f"/api/msp/staff/{member.id}", json={"role": "engineer"})).status_code == 403


@pytest.mark.parametrize("mode", [True, False])
async def test_new_organizations_start_open_only_in_msp_mode(api, monkeypatch, mode):
    client, owner_factory = api
    monkeypatch.setattr(settings, "msp_mode", mode)
    await login_as_platform_admin(client, owner_factory)
    assert (await client.post("/api/admin/organizations", json={"name": "New"})).status_code == 201
    async with owner_factory() as db:
        assert (await db.execute(select(Organization.msp_access))).scalar_one() is mode


async def test_the_session_is_the_only_thing_that_moves(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    user = await _visiting(client, owner_factory, orgs, "engineer")
    async with owner_factory() as db:
        session = (await db.execute(select(UserSession))).scalar_one()
        assert (session.organization_id, session.visit_organization_id) == (operator.id, customer.id)
        assert (await db.get(User, user.id)).organization_id == operator.id


# Every route a visitor may change something with. A new route shows up here
# as a difference, so someone decides whether MSP staff may use it.
VIEWER = {"POST /api/domains/{domain_id}/dns/spf-builder/evaluate"}
ENGINEER = VIEWER | {
    "PATCH /api/organizations/current",
    "POST /api/organizations/current/trusted-reporters",
    "DELETE /api/organizations/current/trusted-reporters/{domain}",
    "POST /api/domains",
    "POST /api/domains/detected",
    "PATCH /api/domains/{domain_id}",
    "DELETE /api/domains/{domain_id}",
    "POST /api/domains/{domain_id}/verify",
    "POST /api/domains/{domain_id}/hosted-report-address",
    "DELETE /api/domains/{domain_id}/hosted-report-address",
    "POST /api/domains/{domain_id}/selectors",
    "DELETE /api/domains/{domain_id}/selectors/{selector_id}",
    "POST /api/domains/{domain_id}/checks/recheck",
    "PATCH /api/domains/{domain_id}/dmarc/sender-inventory/{service_label}",
    "POST /api/dmarc/detected-domains/{name}/dismiss",
    "PUT /api/mailbox-connection",
    "POST /api/mailbox-connection/resync",
    "POST /api/mailbox-connection/microsoft/test",
    "POST /api/mailbox-connection/google/test",
    "PUT /api/mailbox-connection/google",
    "POST /api/mailbox-connection/imap/test",
    "PUT /api/mailbox-connection/imap",
    "POST /api/notifications/{notification_id}/dismiss",
    "POST /api/onboarding/complete",
}


@pytest.mark.parametrize("role, allowed", [("viewer", VIEWER), ("engineer", ENGINEER), ("admin", ENGINEER)])
def test_what_a_visitor_may_change(role, allowed):
    found = set()
    for path, methods in app.openapi()["paths"].items():
        for method in (m.upper() for m in methods):
            if method == "GET" or path.startswith("/api/admin/"):
                continue
            if msp.may_request(role, method, re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)):
                found.add(f"{method} {path}")
    assert found == allowed
