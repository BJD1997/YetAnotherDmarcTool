"""Changing the record: who may, when, and what happens when it goes wrong."""

import dataclasses
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app.db.rls import set_org_context
from app.models.domain import Domain
from app.models.enums import Disposition, ProtectionMode
from app.models.notification import Notification
from app.models.organization import Organization
from app.models.protection import PolicyChange, ProtectionAnalysis
from app.repositories import protection as repo
from app.services.notifications.refresh import resolve_handled
from app.services.protection import service
from app.services.protection.types import Decision
from tests.services.protection.dbdata import add_domain, add_report, add_row, new_ip
from tests.services.protection.fakedns import dns  # noqa: F401

NONE = "v=DMARC1; p=none; rua=mailto:dmarc@example.nl"
QUARANTINE = "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.nl"
REJECT = "v=DMARC1; p=reject; rua=mailto:dmarc@example.nl"
STEP_UP = Decision("step_up", "quarantine", ("Every known sender passes.",))
NAME = "shop.example.nl"


@pytest.fixture
def decides(monkeypatch):
    """Makes the engine decide this, whatever the reports say."""
    real = service.analyse

    def use(decision):
        monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), decision=decision))

    return use


async def _setup(owner, dns, *, mode=ProtectionMode.live, switch=True, hosted="ok", name=NAME, days=range(1, 21)):
    """A domain whose one sender has passed for twenty days at p=none."""
    org = Organization(name=f"Org {name}", dns_changes_enabled=switch)
    owner.add(org)
    await owner.flush()
    domain = await add_domain(
        owner, org, name, protection_mode=mode, hosted_dmarc_status=hosted, min_messages_to_enforce=10
    )
    ip = new_ip()
    for days_ago in days:
        add_row(owner, await add_report(owner, domain, days_ago=days_ago), ip, count=50, dkim=True, spf=True)
    await owner.commit()
    dns.shown[name] = NONE
    return org, domain, ip


async def _fails_today(owner, domain, ip, count=40):
    report = await add_report(owner, domain, days_ago=0, policy="quarantine")
    add_row(owner, report, ip, count=count, disposition=Disposition.quarantine)
    await owner.commit()


async def _changes(owner):
    query = select(PolicyChange).order_by(PolicyChange.created_at, PolicyChange.id)
    return (await owner.execute(query.execution_options(populate_existing=True))).scalars().all()


async def _notes(owner):
    query = select(Notification).order_by(Notification.created_at).execution_options(populate_existing=True)
    return [(n.kind, n.payload["title"]) for n in (await owner.execute(query)).scalars()]


async def _mode(owner, domain):
    query = select(Domain).where(Domain.id == domain.id).execution_options(populate_existing=True)
    return (await owner.execute(query)).scalar_one().protection_mode.value


async def _proposal(app, domain, *, old=NONE, new=QUARANTINE, kind="step_up"):
    await set_org_context(app, domain.organization_id)
    change = await repo.add_policy_change(
        app, organization_id=domain.organization_id, domain_id=domain.id, kind=kind, mode="shadow", status="proposed",
        old_record=old, new_record=new, old_policy="none", new_policy="quarantine", reasons=["Because."], actor="engine",
    )
    await app.commit()
    await set_org_context(app, domain.organization_id)
    return change


# --- live: the job changes the record itself ---


async def test_the_job_steps_a_live_domain_up_one_step(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)

    # The engine itself decides here: twenty clean days at p=none.
    assert await service.propose_for_all(app) == 1
    assert dns.writes == [(NAME, QUARANTINE)]
    [change] = await _changes(owner)
    assert (change.kind, change.mode, change.status, change.actor) == ("step_up", "live", "verified", "engine")
    assert (change.old_record, change.new_record) == (NONE, QUARANTINE)
    assert (change.old_policy, change.new_policy) == ("none", "quarantine")
    assert change.reasons and change.error is None
    assert change.applied_at is not None and change.verified_at is not None
    assert len(change.known_senders) == 1 and next(iter(change.known_senders)).startswith("ip:")
    assert await _notes(owner) == [("policy_changed", f"{NAME} now publishes p=quarantine")]

    # One step at a time: not on to reject, whatever the engine says.
    decides(Decision("step_up", "reject", ("Further.",)))
    assert await service.propose_for_all(app) == 0
    assert len(dns.writes) == 1 and len(await _changes(owner)) == 1
    stored = (await owner.execute(select(ProtectionAnalysis))).scalar_one()
    assert stored.result["decision"]["action"] == "hold"
    assert "has to hold for 14 days" in stored.result["decision"]["reasons"][0]
    assert stored.result["current_policy"] == "quarantine"


async def test_nothing_is_written_while_the_switch_is_off(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, switch=False)
    decides(STEP_UP)

    assert await service.propose_for_all(app) == 1
    [change] = await _changes(owner)
    assert (change.mode, change.status) == ("shadow", "proposed")
    assert dns.writes == [] and dns.checks == [] and dns.prepared == []

    await set_org_context(app, domain.organization_id)
    with pytest.raises(service.Refused, match="not switched on"):
        await service.apply_change(app, await app.get(PolicyChange, change.id), "someone")
    with pytest.raises(service.Refused):
        await service.step_back(app, await app.get(Domain, domain.id), "someone", ["By hand."])
    dns.status[NAME] = "not_delegated"
    out = await service.check_delegation(app, await app.get(Domain, domain.id))
    await app.commit()
    assert out["prepared"] is False and "not switched on" in out["detail"] and out["instruction"]
    assert dns.writes == [] and dns.prepared == []
    assert [c.status for c in await _changes(owner)] == ["proposed"]


async def test_shadow_only_proposes_and_a_person_applies(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)

    assert await service.propose_for_all(app) == 1
    assert await service.propose_for_all(app) == 0
    [change] = await _changes(owner)
    assert (change.mode, change.status) == ("shadow", "proposed") and dns.writes == []
    assert await _notes(owner) == [("protection_proposal", f"{NAME}: step to p=quarantine proposed")]

    await set_org_context(app, domain.organization_id)
    applied = await service.apply_change(app, await app.get(PolicyChange, change.id), "user-1")
    await app.commit()
    assert (applied.mode, applied.status, applied.actor) == ("live", "verified", "user-1")
    assert dns.writes == [(NAME, QUARANTINE)] and dns.shown[NAME] == QUARANTINE
    # The proposal's notification is done; the change has its own.
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    open_kinds = (await owner.execute(select(Notification.kind).where(Notification.resolved_at.is_(None)))).scalars().all()
    assert open_kinds == ["policy_changed"]


async def test_an_unexplained_sender_stops_the_step(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    old = await _proposal(app, domain)
    # Somebody new, failing everything, on several days.
    stranger = new_ip()
    for days_ago in (1, 2, 3, 4, 5):
        add_row(owner, await add_report(owner, domain, days_ago=days_ago), stranger, count=30, spf=False, dkim=False,
                auth={"spf": [{"domain": "unknown-mailer.example", "scope": "mfrom", "result": "pass"}]})
    await owner.commit()

    assert await service.propose_for_all(app) == 0
    stored = (await owner.execute(select(ProtectionAnalysis))).scalar_one().result
    assert stored["counts"]["unexplained"]["senders"] >= 1 and stored["decision"]["action"] == "hold"
    assert dns.writes == []

    # Nor by hand, with a proposal from before.
    await set_org_context(app, domain.organization_id)
    change = await service.apply_change(app, await app.get(PolicyChange, old.id), "user-1")
    await app.commit()
    assert (change.status, change.error) == ("failed", "superseded") and dns.writes == []


async def test_only_the_newest_proposal_can_be_applied(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    old = await _proposal(app, domain, new=REJECT)
    await _proposal(app, domain)

    change = await service.apply_change(app, await app.get(PolicyChange, old.id), "user-1")
    await app.commit()
    assert (change.status, change.error, change.applied_at) == ("failed", "superseded", None)
    assert dns.writes == []


async def test_a_record_changed_outside_is_left_alone(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    proposal = await _proposal(app, domain)
    dns.shown[NAME] = "v=DMARC1; p=none; rua=mailto:someone@else.example"

    change = await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1")
    await app.commit()
    assert (change.status, change.error) == ("failed", "record changed outside YADT")
    assert dns.writes == [] and change.verified_at is None


async def test_the_hosted_record_has_to_be_pointed_at(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    proposal = await _proposal(app, domain)
    dns.status[NAME] = "not_delegated"
    with pytest.raises(service.Refused, match="Point _dmarc"):
        await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1")
    await app.commit()
    assert dns.writes == [] and [c.status for c in await _changes(owner)] == ["proposed"]


# --- a write that isn't confirmed, or fails ---


async def test_an_unconfirmed_write_is_not_done_until_it_is_read_back(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)
    decides(STEP_UP)
    dns.write_status = "unconfirmed"

    await service.propose_for_all(app)
    [change] = await _changes(owner)
    assert (change.status, change.verified_at) == ("applied", None) and change.applied_at is not None
    assert "don't show it yet" in change.error
    assert await _notes(owner) == []

    # Still not readable: nothing else happens to the domain.
    dns.read_fails = True
    assert await service.propose_for_all(app) == 0
    assert [c.status for c in await _changes(owner)] == ["applied"] and len(dns.writes) == 1

    dns.read_fails = False
    dns.show_accepted()
    await service.propose_for_all(app)
    [change] = await _changes(owner)
    assert change.status == "verified" and change.verified_at is not None and change.error is None
    assert len(dns.writes) == 1
    assert await _notes(owner) == [("policy_changed", f"{NAME} now publishes p=quarantine")]


async def test_a_write_the_name_servers_never_show_fails(rls_sessions, dns, decides):
    owner, app = rls_sessions
    await _setup(owner, dns)
    decides(STEP_UP)
    dns.write_status = "unconfirmed"
    await service.propose_for_all(app)
    dns._accepted.clear()
    dns.write_status = "failed"  # the retry of the same run fails too

    await service.propose_for_all(app)
    first, retry = await _changes(owner)
    assert (first.status, first.applied_at) == ("failed", None) and "never showed" in first.error
    assert retry.status == "failed"
    assert [kind for kind, _ in await _notes(owner)] == ["protection_attention", "protection_attention"]


async def test_within_a_request_an_unconfirmed_write_is_read_again(rls_sessions, dns, decides, monkeypatch):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    proposal = await _proposal(app, domain)
    dns.write_status = "unconfirmed"
    reads = []
    real = dns.read_target

    async def _shows_on_the_third(name):
        reads.append(name)
        if len(reads) == 3:
            dns.show_accepted()
        return await real(name)

    monkeypatch.setattr(service.hosted_record, "read_target", _shows_on_the_third)
    change = await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1", retries=3)
    await app.commit()
    assert change.status == "verified" and len(reads) == 3


async def test_a_failed_write_changes_nothing_but_says_so(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    decides(STEP_UP)
    dns.write_status = "failed"

    await service.propose_for_all(app)
    [change] = await _changes(owner)
    assert (change.status, change.error) == ("failed", "Cloudflare said no.")
    assert change.applied_at is None and change.verified_at is None
    assert dns.shown[NAME] == NONE and await _mode(owner, domain) == "live"
    assert await _notes(owner) == [
        ("protection_attention", f"{NAME}: the DMARC record could not be changed to p=quarantine")
    ]
    await set_org_context(app, domain.organization_id)
    assert await repo.latest_applied_live_step_up(app, domain.id) is None
    await app.rollback()


# --- watch and step back ---


async def test_a_known_sender_that_starts_to_fail_puts_the_old_record_back(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)
    await service.propose_for_all(app)
    assert dns.shown[NAME] == QUARANTINE

    # A sender nobody knew failing doesn't count.
    add_row(owner, await add_report(owner, domain, days_ago=0, policy="quarantine"), new_ip(), count=40,
            disposition=Disposition.quarantine)
    await owner.commit()
    await service.propose_for_all(app)
    assert len(dns.writes) == 1

    await _fails_today(owner, domain, ip)
    await service.propose_for_all(app)
    assert dns.writes[-1] == (NAME, NONE) and dns.shown[NAME] == NONE
    up, back = await _changes(owner)
    assert up.status == "rolled_back"
    assert (back.kind, back.mode, back.status, back.actor) == ("step_back", "live", "verified", "engine")
    assert (back.old_record, back.new_record, back.old_policy, back.new_policy) == (QUARANTINE, NONE, "quarantine", "none")
    assert "40 of 40 messages fail" in back.reasons[0]
    assert (await _notes(owner))[-1] == ("policy_stepped_back", f"{NAME} is back at p=none")

    # Not the same step again, whatever the engine says.
    decides(STEP_UP)
    assert await service.propose_for_all(app) == 0
    assert len(dns.writes) == 2 and len(await _changes(owner)) == 2
    reasons = (await owner.execute(select(ProtectionAnalysis))).scalar_one().result["decision"]["reasons"]
    assert reasons[0].startswith("Stepped back to p=none on") and "No new step before" in reasons[0]

    # Two weeks on the guard is over; then the engine's own rules decide.
    await owner.execute(text("UPDATE policy_changes SET created_at = created_at - interval '15 days', applied_at = applied_at - interval '15 days'"))
    await owner.commit()
    assert await service.propose_for_all(app) == 1


async def test_in_shadow_a_step_back_is_proposed_not_made(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    await service.propose_for_all(app)
    [proposal] = await _changes(owner)
    await set_org_context(app, domain.organization_id)
    await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1")
    await app.commit()

    await _fails_today(owner, domain, ip)
    await service.propose_for_all(app)
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert up.status == "verified" and len(dns.writes) == 1
    assert (back.kind, back.mode, back.status, back.new_record) == ("step_back", "shadow", "proposed", NONE)
    assert (await _notes(owner))[-1] == ("protection_proposal", f"{NAME}: step back to p=none proposed")

    # Applying that proposal puts the old record back.
    await set_org_context(app, domain.organization_id)
    await service.apply_change(app, await app.get(PolicyChange, back.id), "user-1")
    await app.commit()
    up, back = await _changes(owner)
    assert (up.status, back.status, back.mode) == ("rolled_back", "verified", "live") and dns.shown[NAME] == NONE


async def test_a_blocked_sender_no_longer_triggers_a_step_back(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)
    await service.propose_for_all(app)
    [up] = await _changes(owner)
    await set_org_context(app, domain.organization_id)
    await repo.set_review(app, organization_id=domain.organization_id, domain_id=domain.id,
                          sender_key=next(iter(up.known_senders)), status="blocked", reviewed_by=None)
    await app.commit()
    await _fails_today(owner, domain, ip)
    await service.propose_for_all(app)
    assert len(dns.writes) == 1 and [c.status for c in await _changes(owner)] == ["verified"]


async def test_a_person_steps_back(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    await service.propose_for_all(app)

    await set_org_context(app, domain.organization_id)
    back = await service.step_back(app, await app.get(Domain, domain.id), "user-1", ["Put back by hand."])
    await app.commit()
    assert (back.kind, back.status, back.actor, back.new_record) == ("step_back", "verified", "user-1", NONE)
    assert dns.shown[NAME] == NONE and [c.status for c in await _changes(owner)] == ["rolled_back", "verified"]

    await set_org_context(app, domain.organization_id)
    with pytest.raises(service.Refused, match="no change to step back from"):
        await service.step_back(app, await app.get(Domain, domain.id), "user-1", ["Again."])
    await app.rollback()


async def test_a_step_back_that_cant_be_written(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)
    await service.propose_for_all(app)
    await _fails_today(owner, domain, ip)
    dns.write_status = "failed"
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert (up.status, back.kind, back.status) == ("verified", "step_back", "failed")
    assert (await _notes(owner))[-1][0] == "protection_attention"
    # It is tried again on the next run.
    dns.write_status = "written"
    await service.propose_for_all(app)
    assert [c.status for c in await _changes(owner)] == ["rolled_back", "failed", "verified"]


# --- the hosted record ---


async def test_a_live_domain_that_lost_its_cname_goes_to_shadow(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    decides(STEP_UP)

    # A lookup that failed says nothing: no write, still live.
    dns.status[NAME] = "lookup_failed"
    await service.propose_for_all(app)
    assert dns.writes == [] and await _mode(owner, domain) == "live"

    dns.status[NAME] = "not_delegated"
    await service.propose_for_all(app)
    assert dns.writes == [] and await _mode(owner, domain) == "shadow"
    fresh = (await owner.execute(select(Domain).where(Domain.id == domain.id).execution_options(populate_existing=True))).scalar_one()
    assert fresh.hosted_dmarc_status == "not_delegated" and fresh.hosted_dmarc_checked_at is not None
    assert ("protection_attention", f"{NAME} no longer points at the hosted DMARC record") in await _notes(owner)

    # Resolved once the CNAME is back.
    fresh.hosted_dmarc_status = "ok"
    await owner.commit()
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    kinds = (await owner.execute(select(Notification.kind).where(Notification.resolved_at.is_(None)))).scalars().all()
    assert "protection_attention" not in kinds


async def test_checking_the_cname_copies_the_record_first(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow, hosted=None)
    dns.status[NAME] = "not_delegated"
    await set_org_context(app, domain.organization_id)
    out = await service.check_delegation(app, await app.get(Domain, domain.id))
    await app.commit()
    assert dns.prepared == [NAME]
    assert (out["status"], out["prepared"], out["target"]) == ("not_delegated", True, f"{NAME}._dmarc.dmarc.operator.example")
    assert out["instruction"] and out["checked_at"]

    dns.status[NAME] = "ok"
    await set_org_context(app, domain.organization_id)
    out = await service.check_delegation(app, await app.get(Domain, domain.id))
    await app.commit()
    assert (out["status"], out["prepared"]) == ("ok", False) and dns.prepared == [NAME]


# --- two organizations ---


async def test_each_organization_keeps_its_own_switch(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, on, _ = await _setup(owner, dns, name="on.example.nl")
    _, off, _ = await _setup(owner, dns, name="off.example.nl", switch=False)
    decides(STEP_UP)
    await service.propose_for_all(app)
    assert dns.writes == [("on.example.nl", QUARANTINE)] and dns.checks == ["on.example.nl"]
    by_domain = {c.domain_id: c for c in await _changes(owner)}
    assert (by_domain[on.id].status, by_domain[off.id].status) == ("verified", "proposed")
    assert by_domain[on.id].organization_id == on.organization_id
    assert by_domain[off.id].organization_id == off.organization_id
