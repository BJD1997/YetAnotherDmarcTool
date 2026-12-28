"""MSP mode: skipping DNS verification for one customer."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.config import settings
from app.models.domain import Domain
from app.models.enums import UserRole
from app.models.msp_log import MspEvent
from app.models.organization import Organization
from app.repositories.domains import verified_domain_names
from app.routers.auth_providers import _org_for_email_domain
from app.services.dns_checks import domain_verification
from tests.conftest import login_as
from tests.routers.test_msp import _msp_mode, _org, _set, _user, _visiting, orgs  # noqa: F401


def _url(customer):
    return f"/api/msp/customers/{customer.id}/verification"


async def _off(client, owner_factory, orgs, days=7):
    """The MSP admin turns it off; then the customer's own admin is signed in."""
    operator, customer = orgs
    await login_as(client, owner_factory, await _user(owner_factory, operator, role=UserRole.org_admin))
    assert (await client.put(_url(customer), json={"off_for_days": days})).status_code == 204
    await login_as(client, owner_factory, await _user(owner_factory, customer, role=UserRole.org_admin))


async def _domains(client):
    return {
        d["name"]: (d["verification_status"], d["added_without_verification"])
        for d in (await client.get("/api/domains")).json()
    }


async def _add(client, name, parent=None):
    created = await client.post("/api/domains", json={"name": name, "parent_domain_id": parent})
    assert created.status_code == 201, created.text
    return created.json()["id"]


def _record(monkeypatch, found):
    async def check(_name, _token):
        return found

    monkeypatch.setattr(domain_verification, "verify_domain_ownership", check)


SKIPPED, PROVEN, WAITING = ("verified", True), ("verified", False), ("pending", False)


async def test_domains_work_without_the_record_until_the_date(api, orgs):
    client, owner_factory = api
    _, customer = orgs
    await login_as(client, owner_factory, await _user(owner_factory, customer, role=UserRole.org_admin))
    await _add(client, "waiting.example")
    await _off(client, owner_factory, orgs)
    root = await _add(client, "new.example")
    await _add(client, "mail.new.example", root)
    assert await _domains(client) == {n: SKIPPED for n in ("waiting.example", "new.example", "mail.new.example")}
    assert (await client.get("/api/domains/usage")).json()["verification_off_until"]
    assert (await client.get("/api/msp/access")).json()["verification_off_until"]

    # Over: what was added keeps working, new domains need the record again.
    await _set(owner_factory, customer, verification_off_until=datetime.now(timezone.utc) - timedelta(minutes=1))
    await _add(client, "late.example")
    domains = await _domains(client)
    assert domains["new.example"] == SKIPPED and domains["late.example"] == WAITING
    assert (await client.get("/api/domains/usage")).json()["verification_off_until"] is None


async def test_such_a_domain_never_counts_for_signing_in(api, orgs):
    client, owner_factory = api
    _, customer = orgs
    await _set(owner_factory, customer, google_workspace_domain="bakery.example")
    await _off(client, owner_factory, orgs)
    await _add(client, "someone-else.example")
    async with owner_factory() as db:
        assert await verified_domain_names(db, customer.id) == []
        assert await _org_for_email_domain(db, "someone-else.example") is None
        domain = await db.scalar(select(Domain).where(Domain.name == "someone-else.example"))
        domain.added_without_verification = False
        await db.commit()
        # The same domain, proven.
        assert await verified_domain_names(db, customer.id) == ["someone-else.example"]
        assert (await _org_for_email_domain(db, "someone-else.example")).id == customer.id


async def test_the_mark_goes_once_the_record_is_found(api, orgs, monkeypatch):
    client, owner_factory = api
    await _off(client, owner_factory, orgs)
    root = await _add(client, "new.example")
    await _add(client, "mail.new.example", root)
    _record(monkeypatch, False)
    assert (await client.post(f"/api/domains/{root}/verify")).json()["verified"] is False
    assert (await _domains(client))["new.example"] == SKIPPED
    _record(monkeypatch, True)
    assert (await client.post(f"/api/domains/{root}/verify")).json()["verified"] is True
    assert await _domains(client) == {"new.example": PROVEN, "mail.new.example": PROVEN}
    # Under a proven domain there is nothing to skip.
    await _add(client, "web.new.example", root)
    assert (await _domains(client))["web.new.example"] == PROVEN


async def test_the_hourly_check_finds_the_record_too(api, orgs, monkeypatch):
    client, owner_factory = api
    await _off(client, owner_factory, orgs)
    await _add(client, "new.example")
    _record(monkeypatch, True)
    monkeypatch.setattr(domain_verification, "async_session_factory", owner_factory)
    await domain_verification._verify_pending_domains()
    assert await _domains(client) == {"new.example": PROVEN}


async def test_an_mx_change_doesnt_touch_it(api, orgs, monkeypatch):
    client, owner_factory = api
    await _off(client, owner_factory, orgs)
    await _add(client, "new.example")

    async def mx(_name):
        raise AssertionError("not looked up")

    monkeypatch.setattr(domain_verification, "resolve_mx", mx)
    async with owner_factory() as db:
        await domain_verification.recheck_ownership(db, await db.scalar(select(Domain)))


async def test_only_an_msp_admin_and_only_when_the_customer_lets_them_in(api, orgs, monkeypatch):
    client, owner_factory = api
    operator, customer = orgs
    await _visiting(client, owner_factory, orgs, "engineer")
    assert (await client.put(_url(customer), json={"off_for_days": 7})).status_code == 403
    await login_as(client, owner_factory, await _user(owner_factory, customer, role=UserRole.org_admin))
    assert (await client.put(_url(customer), json={"off_for_days": 7})).status_code == 403

    await login_as(client, owner_factory, await _user(owner_factory, operator, role=UserRole.org_admin))
    for days in (0, 31, 365, "x"):
        assert (await client.put(_url(customer), json={"off_for_days": days})).status_code == 422
    assert (await client.put(_url(customer), json={})).status_code == 422
    assert (await client.put(_url(operator), json={"off_for_days": 7})).status_code == 404
    await _set(owner_factory, customer, msp_access="off")
    assert (await client.put(_url(customer), json={"off_for_days": 7})).status_code == 403
    await _set(owner_factory, customer, msp_access="ask")
    assert (await client.put(_url(customer), json={"off_for_days": 7})).status_code == 204
    # Only while MSP mode is on.
    async with owner_factory() as db:
        from app.services.msp import verification_off

        row = await db.get(Organization, customer.id)
        assert verification_off(row)
        monkeypatch.setattr(settings, "msp_mode", False)
        assert not verification_off(row)


async def test_it_is_logged_and_the_customer_can_end_it(api, orgs):
    client, owner_factory = api
    operator, customer = orgs
    await login_as(client, owner_factory, await _user(owner_factory, customer, role=UserRole.org_admin))
    await _add(client, "waiting.example")
    await _off(client, owner_factory, orgs, days=30)
    [event] = (await client.get("/api/msp/access/log")).json()["events"]
    assert event["kind"] == "change" and event["action"].startswith("Turned DNS verification off until 20")
    assert event["details"] == "1 waiting domain added without verification"

    assert (await client.put("/api/msp/access", json={"access": "off"})).status_code == 204
    await _add(client, "late.example")
    assert (await _domains(client))["late.example"] == WAITING

    await _set(owner_factory, customer, msp_access="always")
    await login_as(client, owner_factory, await _user(owner_factory, operator, role=UserRole.org_admin))
    assert (await client.put(_url(customer), json={"off_for_days": 1})).status_code == 204
    for _ in range(2):  # the second time there is nothing to turn on
        assert (await client.put(_url(customer), json={"off_for_days": None})).status_code == 204
    assert [c["verification_off_until"] for c in (await client.get("/api/msp/customers")).json()] == [None]
    async with owner_factory() as db:
        actions = [e.action for e in (await db.execute(select(MspEvent))).scalars()]
    assert actions.count("Turned DNS verification back on") == 1
