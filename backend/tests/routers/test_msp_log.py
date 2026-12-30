import csv
import io
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.config import settings
from app.db.rls import set_org_context
from app.middleware import msp_log
from app.models.enums import UserRole
from app.models.msp_log import MspEvent, MspRequest
from app.models.msp_visit import MspVisit
from app.repositories import msp as msp_repo
from tests.conftest import login_as
from tests.routers.test_msp import ACCESS, CURRENT, _org, _set, _user, _visiting

LOG = "/api/msp/access/log"


@pytest.fixture(autouse=True)
def _msp_mode(monkeypatch):
    monkeypatch.setattr(settings, "msp_mode", True)


@pytest.fixture
async def orgs(api):
    _, owner_factory = api
    return (
        await _org(owner_factory, "Our MSP", is_operator=True),
        await _org(owner_factory, "Bakery", msp_access="always"),
    )


async def _lines(owner_factory):
    async with owner_factory() as db:
        rows = (await db.execute(select(MspEvent).order_by(MspEvent.created_at, MspEvent.id))).scalars()
        return [(e.kind, e.action, e.subject, e.details, e.result) for e in rows]


async def test_changes_and_views_end_up_in_the_log(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "engineer")
    added = await client.post("/api/domains", json={"name": "bakery.example.com"})
    domain = added.json()["id"]
    for _ in range(2):
        await client.get(f"/api/domains/{domain}/checks")
    await client.get("/api/domains")
    await client.patch(CURRENT, json={"name": "Bakery", "rating_window_days": 60, "ask_ai_enabled": True})
    await client.patch(CURRENT, json={"name": "Bakery", "require_passkey": True})
    await client.post("/api/users", json={"email": "me@example.com", "role": "org_admin"})
    await client.post("/api/domains", json={"name": "bakery.example.com"})
    await client.delete(f"/api/domains/{domain}")
    await client.post("/api/msp/leave")
    assert await _lines(owner_factory) == [
        ("access", "Opened as engineer", "", "", "ok"),
        ("change", "Added a domain", "bakery.example.com", "", "ok"),
        ("view", "DNS checks", "bakery.example.com", "", "ok"),
        ("change", "Changed settings", "", "rating window days, ask ai enabled", "ok"),
        ("change", "Changed settings", "", "require passkey", "refused"),
        ("change", "Tried POST /api/users", "", "", "refused"),
        ("change", "Added a domain", "bakery.example.com", "", "failed"),
        ("change", "Removed a domain", "bakery.example.com", "", "ok"),
        ("access", "Left", "", "", "ok"),
    ]


async def test_a_password_never_gets_into_the_log(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "engineer")
    await client.put(
        "/api/mailbox-connection/imap",
        json={"host": "imap.example.com", "username": "reports@example.com", "password": "hunter2-secret"},
    )
    [_, line] = await _lines(owner_factory)
    assert line[1] == "Changed the report mailbox" and "password" in line[3]
    assert "hunter2" not in str(line) and "reports@example.com" not in str(line)


async def test_no_change_without_a_line(api, orgs, monkeypatch):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "engineer")

    async def broken(*args, **kwargs):
        raise RuntimeError("log is down")

    monkeypatch.setattr(msp_log, "add_event", broken)
    with pytest.raises(RuntimeError):
        await client.patch(CURRENT, json={"name": "Renamed"})
    monkeypatch.undo()
    monkeypatch.setattr(settings, "msp_mode", True)
    assert (await client.get(CURRENT)).json()["name"] == "Bakery"


async def test_your_own_organization_isnt_logged(api, orgs):
    client, owner_factory = api
    await login_as(client, owner_factory, await _user(owner_factory, orgs[1], role=UserRole.org_admin))
    assert (await client.patch(CURRENT, json={"name": "Bakery 2"})).status_code == 200
    assert await _lines(owner_factory) == []


async def test_both_sides_read_only_their_own_lines(api, orgs):
    client, owner_factory = api
    operator, bakery = orgs
    florist = await _org(owner_factory, "Florist", msp_access="always")
    jan = await _visiting(client, owner_factory, orgs, "engineer")
    assert (await client.post(f"/api/msp/customers/{florist.id}/open")).status_code == 204
    await client.post("/api/msp/leave")
    assert (await client.get("/api/msp/log")).status_code == 403  # an engineer

    await login_as(client, owner_factory, await _user(owner_factory, bakery, role=UserRole.org_admin))
    assert {e["customer"] for e in (await client.get(LOG)).json()["events"]} == {"Bakery"}
    assert (await client.get("/api/msp/log")).status_code == 403
    await login_as(client, owner_factory, await _user(owner_factory, bakery))
    assert (await client.get(LOG)).status_code == 403

    await login_as(client, owner_factory, await _user(owner_factory, operator, role=UserRole.org_admin))
    everything = (await client.get("/api/msp/log")).json()["events"]
    assert {e["customer"] for e in everything} == {"Bakery", "Florist"}
    only = (await client.get("/api/msp/log", params={"organization_id": str(florist.id)})).json()["events"]
    assert [e["action"] for e in only] == ["Left", "Opened as engineer"]
    assert (await client.get("/api/msp/log", params={"user": jan.email[:5], "kind": "view"})).json()["events"] == []
    later = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
    assert (await client.get("/api/msp/log", params={"from": later})).json()["events"] == []

    first = (await client.get("/api/msp/log", params={"limit": 3})).json()
    rest = (await client.get("/api/msp/log", params={"limit": 3, "before_id": first["events"][-1]["id"]})).json()
    assert first["has_more"] and [e["id"] for e in first["events"] + rest["events"]] == [e["id"] for e in everything]


async def test_the_msp_can_read_but_not_write_its_lines_in_the_database(api, orgs, app_sessionmaker):
    client, owner_factory = api
    operator, bakery = orgs
    await _visiting(client, owner_factory, orgs, "engineer")
    other = await _org(owner_factory, "Another MSP", is_operator=True)
    async with app_sessionmaker() as db:
        await set_org_context(db, operator.id)
        assert len((await db.execute(select(MspEvent))).scalars().all()) == 1
        with pytest.raises(Exception, match="row-level security"):
            await db.execute(text("UPDATE msp_events SET action = 'nothing'"))
        await db.rollback()
        await set_org_context(db, other.id)
        assert (await db.execute(select(MspEvent))).scalars().all() == []


async def test_export(api, orgs):
    client, owner_factory = api
    _, bakery = orgs
    async with owner_factory() as db:
        await msp_repo.add_event(
            db, organization_id=bakery.id, msp_organization_id=None, user_id=(await _user(owner_factory, bakery)).id,
            user_email="jan@example.com", kind="change", action="Added a domain", subject='=HYPERLINK("x")',
        )
        await db.commit()
    await login_as(client, owner_factory, await _user(owner_factory, bakery, role=UserRole.org_admin))
    response = await client.get(f"{LOG}/export", params={"kind": "change"})
    assert response.headers["content-type"].startswith("text/csv") and "attachment" in response.headers["content-disposition"]
    [line] = csv.DictReader(io.StringIO(response.text))
    assert line["subject"] == '\'=HYPERLINK("x")' and line["customer"] == "Bakery"


async def _asked(client, owner_factory, orgs, reason="DKIM fails since Monday"):
    operator, bakery = orgs
    await _set(owner_factory, bakery, msp_access="ask")
    jan = await _user(owner_factory, operator, msp_role="engineer")
    baker = await _user(owner_factory, bakery, role=UserRole.org_admin)
    await login_as(client, owner_factory, jan)
    url = f"/api/msp/customers/{bakery.id}"
    assert (await client.post(f"{url}/open")).status_code == 403
    assert (await client.post(f"{url}/request", json={"reason": reason})).status_code == 204
    return jan, baker, url


async def _state(client):
    return (await client.get("/api/msp/customers")).json()[0]["request"]


async def test_an_approved_request_is_good_for_one_visit(api, orgs):
    client, owner_factory = api
    jan, baker, url = await _asked(client, owner_factory, orgs)
    assert await _state(client) == "waiting"
    assert (await client.post(f"{url}/request", json={"reason": "again"})).status_code == 409
    assert (await client.post(f"{url}/open")).status_code == 403

    await login_as(client, owner_factory, baker)
    [bell] = (await client.get("/api/notifications")).json()
    assert bell["title"] == f"{jan.email} asks to open your organization"
    [asked] = (await client.get(ACCESS)).json()["requests"]
    assert (asked["email"], asked["reason"]) == (jan.email, "DKIM fails since Monday")
    decide = f"/api/msp/requests/{asked['id']}/decide"
    assert (await client.post(decide, json={"approve": True})).status_code == 204
    assert (await client.post(decide, json={"approve": False})).status_code == 409
    assert (await client.get("/api/notifications/count")).json() == {"open": 0}

    await login_as(client, owner_factory, jan)
    assert await _state(client) == "approved"
    assert (await client.post(f"{url}/open")).status_code == 204
    assert (await client.get("/api/domains")).status_code == 200
    await client.post("/api/msp/leave")
    assert await _state(client) is None
    assert (await client.post(f"{url}/open")).status_code == 403
    actions = [line[1] for line in await _lines(owner_factory)]
    assert actions == ["Asked for access", f"Approved a visit by {jan.email}", "Opened as engineer", "Left"]


async def test_a_refused_or_old_approval_opens_nothing(api, orgs):
    client, owner_factory = api
    jan, baker, url = await _asked(client, owner_factory, orgs)
    async with owner_factory() as db:
        asked = (await db.execute(select(MspRequest))).scalar_one()
    now = datetime.now(timezone.utc)
    for fields, state in (
        ({"decided_at": now, "approved": False}, "refused"),
        ({"decided_at": now - timedelta(hours=25), "approved": True}, None),
    ):
        await _set(owner_factory, asked, **fields)
        assert await _state(client) == state
        assert (await client.post(f"{url}/open")).status_code == 403
    await _set(owner_factory, asked, decided_at=now, approved=True)
    await _set(owner_factory, orgs[1], msp_access="off")
    assert (await client.post(f"{url}/open")).status_code == 403


async def test_only_the_customers_own_admins_answer(api, orgs):
    client, owner_factory = api
    operator, bakery = orgs
    jan, baker, url = await _asked(client, owner_factory, orgs)
    async with owner_factory() as db:
        asked = (await db.execute(select(MspRequest))).scalar_one()
    decide = f"/api/msp/requests/{asked.id}/decide"
    assert (await client.post(decide, json={"approve": True})).status_code in (403, 404)
    member = await _user(owner_factory, bakery)
    florist = await _org(owner_factory, "Florist")
    stranger = await _user(owner_factory, florist, role=UserRole.org_admin)
    for user, status in ((member, 403), (stranger, 404)):
        await login_as(client, owner_factory, user)
        assert (await client.post(decide, json={"approve": True})).status_code == status
    await login_as(client, owner_factory, member)
    assert (await client.get("/api/notifications")).json() == []
    # A colleague already inside can't answer for the customer.
    await _set(owner_factory, bakery, msp_access="always")
    await _visiting(client, owner_factory, orgs, "engineer")
    assert (await client.post(decide, json={"approve": True})).status_code == 403


async def test_old_lines_are_deleted(api, orgs):
    client, owner_factory = api
    await _visiting(client, owner_factory, orgs, "viewer")
    async with owner_factory() as db:
        old = datetime.now(timezone.utc) - timedelta(days=400)
        for row in (await db.execute(select(MspEvent))).scalars():
            row.created_at = old
        for row in (await db.execute(select(MspVisit))).scalars():
            row.started_at = old
        await db.commit()
        assert await msp_repo.delete_older_than(db, old + timedelta(days=1)) == 2
        await db.rollback()


async def test_many_views_on_one_connection(api, orgs, app_sessionmaker):
    """PostgreSQL plans a repeated statement differently after a few times."""
    _, owner_factory = api
    _, bakery = orgs
    jan = await _user(owner_factory, bakery)
    async with app_sessionmaker() as db:
        await set_org_context(db, bakery.id)
        visit = MspVisit(
            organization_id=bakery.id, user_id=jan.id, user_email=jan.email, msp_name="Our MSP", role="viewer",
            started_at=datetime.now(timezone.utc),
        )
        db.add(visit)
        await db.flush()
        for n in range(24):
            await msp_repo.add_event(
                db, organization_id=bakery.id, msp_organization_id=None, user_id=jan.id, user_email=jan.email,
                visit_id=visit.id, kind="view", action="DNS checks", subject=f"{n % 12}.example.com",
            )
        assert len((await db.execute(select(MspEvent))).scalars().all()) == 12
