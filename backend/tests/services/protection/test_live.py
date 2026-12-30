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
from app.services.protection.engine import analyse as engine_analyse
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
    assert await _notes(owner) == [("protection_proposal", f"{NAME}: step up to p=quarantine proposed")]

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
    assert (change.status, change.error) == ("failed", "A newer analysis replaced this proposal.") and dns.writes == []


async def test_only_the_newest_proposal_can_be_applied(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    old = await _proposal(app, domain, new=REJECT)
    await _proposal(app, domain)

    change = await service.apply_change(app, await app.get(PolicyChange, old.id), "user-1")
    await app.commit()
    assert (change.status, change.error, change.applied_at) == ("failed", "A newer analysis replaced this proposal.", None)
    assert dns.writes == []


async def test_a_record_changed_outside_is_left_alone(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    proposal = await _proposal(app, domain)
    dns.shown[NAME] = "v=DMARC1; p=none; rua=mailto:someone@else.example"

    change = await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1")
    await app.commit()
    assert (change.status, change.error) == ("failed", "The record was changed outside YADT.")
    assert dns.writes == [] and change.verified_at is None


async def test_the_hosted_record_has_to_be_pointed_at(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    proposal = await _proposal(app, domain)
    dns.status[NAME] = "not_delegated"
    with pytest.raises(service.Refused, match="Create the CNAME for _dmarc first"):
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
    assert reasons[0].startswith("Stepped back to p=none on") and "No new step up before" in reasons[0]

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
    # The proposal, and the sender the policy hits.
    assert (await _notes(owner))[-2:] == [
        ("protection_proposal", f"{NAME}: step back to p=none proposed"),
        ("protection_attention", f"{NAME}: {next(iter(up.known_senders.values()))} fails at p=quarantine"),
    ]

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
    with pytest.raises(service.Refused, match="no step up to take back"):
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


async def test_what_failed_before_the_step_is_no_reason_to_step_back(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns, days=())
    # One in ten failed before the step, and one in ten fails after it.
    for days_ago in range(0, 21):
        report = await add_report(owner, domain, days_ago=days_ago, policy="quarantine" if days_ago < 3 else "none")
        add_row(owner, report, ip, count=45, dkim=True, spf=True)
        add_row(owner, report, ip, count=5)
    await owner.commit()
    step = await _proposal(app, domain)
    key = "ip:" + ".".join(ip.split(".")[:3]) + ".0/24"
    await owner.execute(
        text("UPDATE policy_changes SET mode = 'live', status = 'verified', known_senders = cast(:known AS jsonb), "
             "applied_at = now() - interval '3 days', verified_at = now() - interval '3 days'"),
        {"known": '{"%s": "the mail server"}' % key},
    )
    await owner.commit()
    dns.shown[NAME] = QUARANTINE

    await set_org_context(app, domain.organization_id)
    today = (await app.execute(text("SELECT (now() AT TIME ZONE 'UTC')::date"))).scalar_one()
    origin, back = await service._watch(app, await app.get(Domain, domain.id), today)
    assert origin.id == step.id and back is None

    # Four in ten is more than before.
    add_row(owner, await add_report(owner, domain, days_ago=0, policy="quarantine"), ip, count=60,
            disposition=Disposition.quarantine)
    await owner.commit()
    await set_org_context(app, domain.organization_id)
    origin, back = await service._watch(app, await app.get(Domain, domain.id), today)
    assert (back.action, back.policy) == ("step_back", "none") and "10% failed before" in back.reasons[0]
    await app.rollback()


async def test_a_step_back_undoes_every_step_made_through_yadt(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns)
    await service.propose_for_all(app)
    await owner.execute(text("UPDATE policy_changes SET created_at = created_at - interval '15 days', applied_at = applied_at - interval '15 days'"))
    await owner.commit()
    decides(Decision("step_up", "reject", ("Further.",)))
    await service.propose_for_all(app)
    assert dns.shown[NAME] == REJECT and [c.status for c in await _changes(owner)] == ["verified", "verified"]

    report = await add_report(owner, domain, days_ago=0, policy="reject")
    add_row(owner, report, ip, count=40, disposition=Disposition.reject)
    await owner.commit()
    decides(Decision("hold", "reject", ("Wait.",)))
    await service.propose_for_all(app)
    # Quarantine would hit the sender too: back to where YADT started.
    first, second, back = await _changes(owner)
    assert dns.shown[NAME] == NONE and (first.status, second.status) == ("rolled_back", "rolled_back")
    assert (back.kind, back.status, back.old_policy, back.new_policy, back.new_record) == (
        "step_back", "verified", "reject", "none", NONE
    )


async def test_a_person_steps_back_one_step(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    await service.propose_for_all(app)
    await owner.execute(text("UPDATE policy_changes SET created_at = created_at - interval '15 days', applied_at = applied_at - interval '15 days'"))
    await owner.commit()
    decides(Decision("step_up", "reject", ("Further.",)))
    await service.propose_for_all(app)

    await set_org_context(app, domain.organization_id)
    back = await service.step_back(app, await app.get(Domain, domain.id), "user-1", ["Put back by hand."])
    await app.commit()
    assert back.new_record == QUARANTINE and dns.shown[NAME] == QUARANTINE
    assert [c.status for c in await _changes(owner)] == ["verified", "rolled_back", "verified"]


# --- a step back the analysis asks for ---

KNOWN_FAILS = Decision("step_back", "none", ("The mail server had 40 of 40 messages fail the check.",))


async def test_the_analysis_takes_back_a_step_made_through_yadt(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    await service.propose_for_all(app)
    assert dns.shown[NAME] == QUARANTINE

    # Nothing for the watch to see; the analysis says it.
    decides(KNOWN_FAILS)
    assert await service.propose_for_all(app) == 0
    up, back = await _changes(owner)
    assert dns.writes[-1] == (NAME, NONE) and up.status == "rolled_back"
    assert (back.kind, back.mode, back.status, back.actor, back.new_record) == ("step_back", "live", "verified", "engine", NONE)
    assert back.reasons == list(KNOWN_FAILS.reasons)
    assert (await _notes(owner))[-1] == ("policy_stepped_back", f"{NAME} is back at p=none")
    # Done once; at p=none the engine asks for no step back.
    decides(Decision("hold", "none", ("Wait.",)))
    await service.propose_for_all(app)
    assert len(dns.writes) == 2 and len(await _changes(owner)) == 2


async def test_a_strict_policy_set_elsewhere_is_never_stepped_back_by_itself(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    dns.shown[NAME] = QUARANTINE
    decides(KNOWN_FAILS)

    assert await service.propose_for_all(app) == 1
    assert await service.propose_for_all(app) == 0
    [change] = await _changes(owner)
    assert (change.kind, change.mode, change.status) == ("step_back", "shadow", "proposed")
    assert (change.old_record, change.new_record, change.old_policy, change.new_policy) == (QUARANTINE, NONE, "quarantine", "none")
    assert dns.writes == []
    assert await _notes(owner) == [("protection_attention", f"{NAME}: a known sender fails at p=quarantine")]
    await set_org_context(app, domain.organization_id)
    shown = await service.view(app, await app.get(Domain, domain.id), *await service.fresh_stored(app, await app.get(Domain, domain.id)))
    assert (shown["can_apply"], shown["can_step_back"]) == (True, False) and len(await _changes(owner)) == 1

    # A person may.
    applied = await service.apply_change(app, await app.get(PolicyChange, change.id), "user-1")
    await app.commit()
    assert (applied.status, applied.mode, applied.actor) == ("verified", "live", "user-1") and dns.shown[NAME] == NONE
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    open_kinds = (await owner.execute(select(Notification.kind).where(Notification.resolved_at.is_(None)))).scalars().all()
    assert open_kinds == ["policy_stepped_back"]


async def test_that_proposal_needs_the_switch_too(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, switch=False)
    dns.shown[NAME] = QUARANTINE
    decides(KNOWN_FAILS)
    await service.propose_for_all(app)
    [change] = await _changes(owner)
    await set_org_context(app, domain.organization_id)
    with pytest.raises(service.Refused, match="not switched on"):
        await service.apply_change(app, await app.get(PolicyChange, change.id), "user-1")
    await app.rollback()
    assert dns.writes == []


async def test_a_record_changed_elsewhere_after_yadts_step_is_not_yadts_anymore(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    await service.propose_for_all(app)
    dns.shown[NAME] = REJECT  # somebody else went further
    decides(KNOWN_FAILS)
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert len(dns.writes) == 1 and (up.status, back.mode, back.status, back.old_record) == ("verified", "shadow", "proposed", REJECT)
    assert (await _notes(owner))[-1][0] == "protection_attention"


@pytest.mark.parametrize("look_first", [True, False])
async def test_the_watch_and_the_analysis_give_one_step_back(rls_sessions, dns, decides, look_first):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(STEP_UP)
    await service.propose_for_all(app)
    [proposal] = await _changes(owner)
    await set_org_context(app, domain.organization_id)
    await service.apply_change(app, await app.get(PolicyChange, proposal.id), "user-1")
    await app.commit()

    # Both see it: the watch on the step, and the analysis.
    await _fails_today(owner, domain, ip)
    decides(KNOWN_FAILS)

    async def _look():
        await set_org_context(app, domain.organization_id)
        fresh = await app.get(Domain, domain.id)
        await service.view(app, fresh, *await service.refresh_analysis(app, fresh))
        await app.commit()

    if look_first:
        await _look()
    await service.propose_for_all(app)
    await _look()
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert (back.kind, back.mode, back.status, back.new_record) == ("step_back", "shadow", "proposed", NONE)
    assert dns.shown[NAME] == QUARANTINE
    assert [n for n in await _notes(owner) if "step back" in n[1]] == [
        ("protection_proposal", f"{NAME}: step back to p=none proposed")
    ]


# --- memory ---


async def test_the_engine_gets_its_memory_back(rls_sessions, dns, monkeypatch):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    given = []
    real = service.analyse

    def _analyse(**kw):
        given.append((kw["memory"], min(r.day for r in kw["records"])))
        assert "tolerate_share" not in kw
        return real(**kw)

    monkeypatch.setattr(service, "analyse", _analyse)
    await service.propose_for_all(app)
    first = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result["memory"]
    assert given[0][0] is None and first["version"] == 2 and len(first["senders"]) == 1

    await service.propose_for_all(app)
    assert given[1][0] == first

    # A proposal that fails keeps it; the analysis is worked out again.
    [change] = await _changes(owner)
    dns.shown[NAME] = "v=DMARC1; p=none; rua=mailto:someone@else.example"
    await set_org_context(app, domain.organization_id)
    await service.apply_change(app, await app.get(PolicyChange, change.id), "user-1")
    await app.commit()
    await set_org_context(app, domain.organization_id)
    assert await service.fresh_stored(app, await app.get(Domain, domain.id)) is None
    assert (await repo.stored_memory(app, domain.id))["senders"] == first["senders"]
    await app.rollback()


async def test_a_memory_of_version_1_is_read_and_stored_as_version_2(rls_sessions, dns, monkeypatch):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    await service.propose_for_all(app)
    stored = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one()
    kept = ("name", "first", "last", "days", "gap", "verdict", "since", "yours")
    old = {
        **stored.result["memory"], "version": 1,
        "senders": {key: {k: m[k] for k in kept if k in m} for key, m in stored.result["memory"]["senders"].items()},
    }
    stored.result = {**stored.result, "memory": old}
    await owner.commit()

    given = []
    real = service.analyse

    def _analyse(**kw):
        given.append((kw["memory"], min(r.day for r in kw["records"])))
        return real(**kw)

    monkeypatch.setattr(service, "analyse", _analyse)
    await service.propose_for_all(app)
    # Read as it is, and only the window: nothing is built again.
    [(memory, oldest)] = given
    assert memory == old and oldest >= (await _today(owner)) - timedelta(days=90)
    new = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result["memory"]
    assert new["version"] == 2
    [(key, sender)] = new["senders"].items()
    assert sender["first"] == old["senders"][key]["first"] and sender["rate"] == 0.0


# --- one step back, and every tag kept ---

SP_NONE = "v=DMARC1; p=none; sp=none; adkim=s; rua=mailto:dmarc@example.nl; fo=1"
SP_QUARANTINE = "v=DMARC1; p=quarantine; sp=none; adkim=s; rua=mailto:dmarc@example.nl; fo=1"
SP_REJECT = "v=DMARC1; p=reject; sp=none; adkim=s; rua=mailto:dmarc@example.nl; fo=1"
OLDER = "UPDATE policy_changes SET created_at = created_at - interval '15 days', applied_at = applied_at - interval '15 days', verified_at = verified_at - interval '15 days'"


async def _today(owner):
    return (await owner.execute(text("SELECT (now() AT TIME ZONE 'UTC')::date"))).scalar_one()


async def _at_reject(owner, app, dns, decides, **setup):
    """A domain YADT took from none to quarantine and on to reject."""
    _, domain, ip = await _setup(owner, dns, **setup)
    dns.shown[NAME] = SP_NONE
    await service.propose_for_all(app)
    await owner.execute(text(OLDER))
    await owner.commit()
    decides(Decision("step_up", "reject", ("Further.",)))
    await service.propose_for_all(app)
    assert dns.writes == [(NAME, SP_QUARANTINE), (NAME, SP_REJECT)]
    decides(Decision("hold", "reject", ("Wait.",)))
    return domain, ip


async def _fails_a_little(owner, domain, ip):
    """3% of today's mail of the known sender fails."""
    report = await add_report(owner, domain, days_ago=0, policy="reject", sp="none")
    add_row(owner, report, ip, count=485, dkim=True, spf=True)
    add_row(owner, report, ip, count=15, disposition=Disposition.reject)
    await owner.commit()


async def test_a_sender_that_fails_a_little_takes_the_policy_one_step_back(rls_sessions, dns, decides, monkeypatch):
    owner, app = rls_sessions
    domain, ip = await _at_reject(owner, app, dns, decides)
    await _fails_a_little(owner, domain, ip)

    await service.propose_for_all(app)
    # To quarantine, not to where YADT started; sp= and the other tags stay.
    assert dns.writes[-1] == (NAME, SP_QUARANTINE) and len(dns.writes) == 3
    first, second, back = await _changes(owner)
    assert (first.status, second.status) == ("verified", "rolled_back")
    assert (back.kind, back.mode, back.status, back.actor) == ("step_back", "live", "verified", "engine")
    assert (back.old_record, back.new_record, back.old_policy, back.new_policy) == (SP_REJECT, SP_QUARANTINE, "reject", "quarantine")
    assert "15 of 500 messages fail" in back.reasons[0]
    assert (await _notes(owner))[-1] == ("policy_stepped_back", f"{NAME} is back at p=quarantine")
    assert (await owner.execute(select(ProtectionAnalysis))).scalar_one().result["attention"] == []

    # What failed under reject is no reason to go on to none: not for the
    # watch, and not for the engine, which is told when quarantine started.
    given = []
    monkeypatch.setattr(service, "analyse", lambda **kw: given.append(kw) or engine_analyse(**kw))
    await service.propose_for_all(app)
    assert len(dns.writes) == 3 and len(await _changes(owner)) == 3
    today = await _today(owner)
    assert (given[-1]["current_policy"], given[-1]["policy_since"]) == ("quarantine", today + timedelta(days=1))
    stored = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result
    assert stored["decision"]["action"] == "hold" and stored["policy_since"] == today.isoformat()
    assert stored["attention"] == []
    # The step to quarantine is still YADT's own and still watched.
    await set_org_context(app, domain.organization_id)
    fresh = await app.get(Domain, domain.id)
    target, decision = await service._watch(app, fresh, await _today(owner))
    assert target.id == first.id and decision is None
    # From the day after the step back a broken sender takes it to the start.
    add_row(owner, await add_report(owner, domain, days_ago=-1, policy="quarantine", sp="none"), ip, count=60,
            disposition=Disposition.quarantine)
    await owner.commit()
    await set_org_context(app, domain.organization_id)
    target, decision = await service._watch(app, fresh, await _today(owner) + timedelta(days=1))
    assert target.id == first.id and (decision.action, decision.policy) == ("step_back", "none")
    await app.rollback()


async def test_in_shadow_the_one_step_back_is_proposed(rls_sessions, dns, decides):
    owner, app = rls_sessions
    domain, ip = await _at_reject(owner, app, dns, decides)
    await owner.execute(text("UPDATE domains SET protection_mode = 'shadow'"))
    await owner.commit()
    await _fails_a_little(owner, domain, ip)

    await service.propose_for_all(app)
    await service.propose_for_all(app)
    *_, back = changes = await _changes(owner)
    assert len(changes) == 3 and len(dns.writes) == 2
    assert (back.kind, back.mode, back.status) == ("step_back", "shadow", "proposed")
    assert (back.old_record, back.new_record, back.old_policy, back.new_policy) == (SP_REJECT, SP_QUARANTINE, "reject", "quarantine")
    assert ("protection_proposal", f"{NAME}: step back to p=quarantine proposed") in await _notes(owner)


@pytest.mark.parametrize("policy, record", [("quarantine", SP_QUARANTINE), ("none", SP_NONE)])
async def test_the_analysis_names_how_far_back(rls_sessions, dns, decides, policy, record):
    owner, app = rls_sessions
    await _at_reject(owner, app, dns, decides)
    decides(Decision("step_back", policy, ("Mailchimp had 12 of 400 messages fail the check.",)))

    assert await service.propose_for_all(app) == 0
    first, second, back = await _changes(owner)
    assert dns.writes[-1] == (NAME, record) and dns.shown[NAME] == record
    assert (back.kind, back.status, back.actor, back.new_policy, back.new_record) == ("step_back", "verified", "engine", policy, record)
    assert (first.status, second.status) == ("verified" if policy == "quarantine" else "rolled_back", "rolled_back")
    assert (await _notes(owner))[-1] == ("policy_stepped_back", f"{NAME} is back at p={policy}")


async def test_a_step_back_never_goes_below_where_yadt_started(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    dns.shown[NAME] = SP_QUARANTINE  # set by somebody else, before YADT
    decides(Decision("step_up", "reject", ("Further.",)))
    await service.propose_for_all(app)
    assert dns.shown[NAME] == SP_REJECT

    decides(Decision("step_back", "none", ("The mail server had 40 of 40 messages fail the check.",)))
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert dns.shown[NAME] == SP_QUARANTINE and (back.status, back.new_policy, back.new_record) == ("verified", "quarantine", SP_QUARANTINE)
    stored = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result
    assert stored["current_policy"] == "quarantine"


async def test_a_policy_set_elsewhere_gets_the_one_step_back_as_a_proposal(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    dns.shown[NAME] = SP_REJECT
    decides(Decision("step_back", "quarantine", ("Mailchimp had 12 of 400 messages fail the check.",)))

    assert await service.propose_for_all(app) == 1
    [change] = await _changes(owner)
    assert (change.kind, change.mode, change.status) == ("step_back", "shadow", "proposed")
    assert (change.old_record, change.new_record, change.new_policy) == (SP_REJECT, SP_QUARANTINE, "quarantine")
    assert dns.writes == []
    assert await _notes(owner) == [("protection_attention", f"{NAME}: a known sender fails at p=reject")]


# --- a sender that comes back after the step ---


async def _old_sender(owner, domain):
    """Mailed and passed months ago: not in the window when YADT steps up."""
    ip = new_ip()
    for days_ago in range(130, 150):
        add_row(owner, await add_report(owner, domain, days_ago=days_ago), ip, count=30, dkim=True, spf=True)
    await owner.commit()
    return ip


@pytest.mark.parametrize("mode", [ProtectionMode.live, ProtectionMode.shadow])
async def test_a_sender_that_comes_back_and_fails_takes_yadts_step_back(rls_sessions, dns, mode):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    returning = await _old_sender(owner, domain)
    key = "ip:" + ".".join(returning.split(".")[:3]) + ".0/24"
    await service.propose_for_all(app)
    [up] = await _changes(owner)
    assert dns.shown[NAME] == QUARANTINE and key not in up.known_senders
    if mode == ProtectionMode.shadow:
        await owner.execute(text("UPDATE domains SET protection_mode = 'shadow'"))
        await owner.commit()

    await _fails_today(owner, domain, returning)
    await set_org_context(app, domain.organization_id)
    assert (await service._watch(app, await app.get(Domain, domain.id), await _today(owner)))[1] is None
    await app.rollback()

    # The engine itself decides here: the watch on the step doesn't know this sender.
    await service.propose_for_all(app)
    up, back = await _changes(owner)
    assert (back.kind, back.actor, back.new_policy, back.new_record) == ("step_back", "engine", "none", NONE)
    assert "40 of 40 messages fail" in back.reasons[0]
    if mode == ProtectionMode.live:
        assert dns.writes[-1] == (NAME, NONE) and (up.status, back.mode, back.status) == ("rolled_back", "live", "verified")
        assert (await _notes(owner))[-1] == ("policy_stepped_back", f"{NAME} is back at p=none")
    else:
        assert len(dns.writes) == 1 and (up.status, back.mode, back.status) == ("verified", "shadow", "proposed")
        assert ("protection_proposal", f"{NAME}: step back to p=none proposed") in await _notes(owner)


async def test_a_sender_that_comes_back_under_a_policy_set_elsewhere_is_only_proposed(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    returning = await _old_sender(owner, domain)
    dns.shown[NAME] = QUARANTINE  # not through YADT
    await service.propose_for_all(app)
    assert await _changes(owner) == [] and dns.writes == []

    await _fails_today(owner, domain, returning)
    assert await service.propose_for_all(app) == 1
    assert await service.propose_for_all(app) == 0
    [back] = await _changes(owner)
    assert (back.kind, back.mode, back.status, back.new_record) == ("step_back", "shadow", "proposed", NONE)
    assert dns.writes == [] and dns.shown[NAME] == QUARANTINE
    assert ("protection_attention", f"{NAME}: a known sender fails at p=quarantine") in await _notes(owner)


# --- real senders the current policy hits ---


async def _open_notes(owner, domain):
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    query = select(Notification).where(Notification.resolved_at.is_(None)).order_by(Notification.created_at)
    return [(n.payload["title"], n.payload["detail"]) for n in (await owner.execute(query.execution_options(populate_existing=True))).scalars()]


async def test_a_sender_hit_by_the_policy_is_told_once_while_it_lasts(rls_sessions, dns, monkeypatch):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    dns.shown[NAME] = QUARANTINE
    listed = []
    real = service.analyse
    monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), attention=list(listed)))

    def hit(key, name, why, messages=12):
        return {"key": key, "name": name, "why": why, "messages": messages, "since": "2026-12-01"}

    await service.propose_for_all(app)
    assert await _open_notes(owner, domain) == []

    listed[:] = [hit("svc:mailchimp", "Mailchimp", "failing"), hit("mail.shop.example.nl", "mail.shop.example.nl", "own_name", 1),
                 hit("ip:192.0.2.0/24", "192.0.2.0/24", "approved", 1500)]
    await service.propose_for_all(app)
    notes = await _open_notes(owner, domain)
    assert notes == [
        (f"{NAME}: Mailchimp fails at p=quarantine",
         "p=quarantine hit 12 messages of Mailchimp in the last 30 days. It passed before. Fix its setup or step back."),
        (f"{NAME}: your own server mail.shop.example.nl is hit by p=quarantine",
         f"p=quarantine hit 1 message of mail.shop.example.nl in the last 30 days. It is a server named in {NAME}. Fix its setup."),
        (f"{NAME}: 192.0.2.0/24 is hit by p=quarantine",
         "p=quarantine hit 1,500 messages of 192.0.2.0/24 in the last 30 days. You approved it. Fix its setup."),
    ]
    stored = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result
    assert [a["key"] for a in stored["attention"]] == ["svc:mailchimp", "mail.shop.example.nl", "ip:192.0.2.0/24"]

    # The next days: nothing new, also not after somebody dismissed one.
    dismissed = (await owner.execute(select(Notification).order_by(Notification.created_at))).scalars().first()
    dismissed.resolved_at, dismissed.resolved_reason = dismissed.created_at, "dismissed"
    await owner.commit()
    listed[0] = hit("svc:mailchimp", "Mailchimp", "failing", 40)
    await service.propose_for_all(app)
    await set_org_context(app, domain.organization_id)
    await service.refresh_analysis(app, await app.get(Domain, domain.id), today=await _today(owner) + timedelta(days=1))
    await app.commit()
    assert await _open_notes(owner, domain) == notes[1:]
    assert (await owner.execute(select(text("count(*)")).select_from(Notification))).scalar_one() == 3

    # Gone: resolved. Back on a later day: told again.
    listed[:] = [listed[1]]
    await service.propose_for_all(app)
    assert await _open_notes(owner, domain) == notes[1:2]
    listed.append(hit("ip:192.0.2.0/24", "192.0.2.0/24", "approved", 3))
    await set_org_context(app, domain.organization_id)
    await service.refresh_analysis(app, await app.get(Domain, domain.id), today=await _today(owner) + timedelta(days=2))
    await app.commit()
    assert [title for title, _ in await _open_notes(owner, domain)] == [notes[1][0], notes[2][0]]


async def test_a_hit_sender_is_not_told_about_in_off_mode_or_twice_as_a_new_sender(rls_sessions, dns, monkeypatch):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.off)
    dns.shown[NAME] = QUARANTINE
    hit = {"key": "svc:mailchimp", "name": "Mailchimp", "why": "approved", "messages": 12, "since": "2026-12-01"}
    new = {"key": "svc:mailchimp", "name": "Mailchimp", "verdict": "misconfigured", "first_day": "2026-12-01", "messages": 12}
    real = service.analyse
    monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), attention=[hit]))
    await set_org_context(app, domain.organization_id)
    result, _ = await service.refresh_analysis(app, await app.get(Domain, domain.id))
    await app.commit()
    assert result["attention"] == [hit] and await _notes(owner) == []

    # Switched to shadow while it lasts: told now.
    await owner.execute(text("UPDATE domains SET protection_mode = 'shadow'"))
    await owner.commit()
    await service.propose_for_all(app)
    assert await _notes(owner) == [("protection_attention", f"{NAME}: Mailchimp is hit by p=quarantine")]

    # A new sender is asked about, not also told about.
    await owner.execute(text("DELETE FROM notifications"))
    await owner.execute(text("DELETE FROM protection_analyses"))
    await owner.commit()
    monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), attention=[hit], new_senders=[new]))
    await service.propose_for_all(app)
    assert await _notes(owner) == [("protection_attention", f"{NAME}: new sender Mailchimp")]


# --- a new sender under a strict policy ---


async def test_a_new_sender_under_a_strict_policy_is_asked_about(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow, days=())
    known, stranger = new_ip(), new_ip()
    mailer = {"spf": [{"domain": "newsletters-r-us.example", "scope": "mfrom", "result": "pass"}]}
    for days_ago in range(0, 40):
        report = await add_report(owner, domain, days_ago=days_ago, policy="quarantine")
        add_row(owner, report, known, count=50, dkim=True, spf=True)
        if days_ago < 3:
            add_row(owner, report, stranger, count=10, auth=mailer, disposition=Disposition.quarantine)
    await owner.commit()
    dns.shown[NAME] = QUARANTINE

    await service.propose_for_all(app)
    await service.propose_for_all(app)
    stored = (await owner.execute(select(ProtectionAnalysis).execution_options(populate_existing=True))).scalar_one().result
    [new] = stored["new_senders"]
    assert (new["key"], new["messages"]) == ("newsletters-r-us.example", 30)
    title = f"{NAME}: new sender newsletters-r-us.example"
    assert await _notes(owner) == [("protection_attention", title)]
    note = (await owner.execute(select(Notification))).scalar_one()
    assert note.payload["detail"] == (
        f"newsletters-r-us.example started mailing for {NAME} after the policy became strict and 30 messages failed. "
        "Say whether it is yours."
    )
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    assert (await owner.execute(select(Notification.resolved_at).execution_options(populate_existing=True))).scalar_one() is None
    # It never gives a step back by itself.
    assert stored["decision"]["action"] != "step_back" and await _changes(owner) == []

    # Somebody says whose it is: no question left.
    await set_org_context(app, domain.organization_id)
    await repo.set_review(app, organization_id=domain.organization_id, domain_id=domain.id, sender_key=new["key"],
                          status="blocked", reviewed_by=None)
    result, _ = await service.refresh_analysis(app, await app.get(Domain, domain.id))
    await app.commit()
    assert result["new_senders"] == []
    await resolve_handled(owner, domain.organization_id)
    await owner.commit()
    assert (await owner.execute(select(Notification.resolved_at).execution_options(populate_existing=True))).scalar_one() is not None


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
    assert ("protection_attention", f"{NAME}: the CNAME for the hosted record is gone") in await _notes(owner)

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


# --- a hosted record that is empty under the CNAME ---

EMPTY_TITLE = f"{NAME} has no DMARC record: the hosted record is empty"


async def _fresh(owner, domain):
    query = select(Domain).where(Domain.id == domain.id).execution_options(populate_existing=True)
    return (await owner.execute(query)).scalar_one()


async def _check(app, domain, actor="engine"):
    await set_org_context(app, domain.organization_id)
    out = await service.check_delegation(app, await app.get(Domain, domain.id), actor)
    await app.commit()
    return out


def _cname_before_the_copy(dns):
    """The customer creates the CNAME while the target is empty: the TXT is gone."""
    dns.status.pop(NAME, None)
    dns.shown.pop(NAME, None)


async def _view(app, domain):
    await set_org_context(app, domain.organization_id)
    fresh = await app.get(Domain, domain.id)
    result, computed_at = await service.refresh_analysis(app, fresh)
    out = await service.view(app, fresh, result, computed_at)
    await app.commit()
    return out


async def test_a_cname_made_before_the_copy_gets_the_last_record_back(rls_sessions, dns):
    """What went wrong on a real install: a record of its own, the CNAME
    created without a check first, then the check."""
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow, hosted=None)
    dns.shown[NAME] = REJECT
    dns.status[NAME] = "not_delegated"
    # YADT saw the record on a look at the page; nobody pressed Check.
    await _view(app, domain)
    assert (await _fresh(owner, domain)).last_dmarc_record == REJECT and dns.writes == [] and dns.prepared == []

    _cname_before_the_copy(dns)
    out = await _check(app, domain, "a-user")
    assert dns.writes == [(NAME, REJECT)]
    assert (out["status"], out["detail"]) == ("ok", "The hosted record was empty. YADT put back the last record it saw.")
    fresh = await _fresh(owner, domain)
    assert (fresh.hosted_dmarc_status, fresh.hosted_dmarc_record) == ("ok", REJECT)
    [change] = await _changes(owner)
    assert (change.kind, change.mode, change.status, change.actor) == ("restore", "live", "verified", "a-user")
    assert (change.old_record, change.new_record, change.new_policy) == (None, REJECT, "reject")
    assert change.verified_at is not None and change.reasons == [
        "The hosted record was empty. The last record YADT saw was put back."
    ]
    # No step: the proposals and the step guard don't see it.
    await set_org_context(app, domain.organization_id)
    assert await repo.latest_policy_change(app, domain.id) is None
    assert await _notes(owner) == []


async def test_a_record_yadt_never_saw_is_shown_and_not_written(rls_sessions, dns):
    """The same order on an install that never stored the record."""
    owner, app = rls_sessions
    org, domain, _ = await _setup(owner, dns, hosted="ok")
    (await _fresh(owner, domain)).hosted_report_address = "abc+reports@hosted.example"
    await owner.commit()
    _cname_before_the_copy(dns)

    out = await _check(app, domain, "a-user")
    assert (out["status"], out["detail"], dns.writes) == ("empty", None, [])
    fresh = await _fresh(owner, domain)
    assert (fresh.hosted_dmarc_status, fresh.hosted_dmarc_record, fresh.last_dmarc_record) == ("empty", None, None)
    assert await _changes(owner) == [] and await _mode(owner, domain) == "live"
    assert await _notes(owner) == [("protection_attention", EMPTY_TITLE)]

    # The page: no record now, and one made from the newest report to check.
    built = "v=DMARC1; p=none; rua=mailto:abc+reports@hosted.example"
    shown = await _view(app, domain)
    assert shown["current_policy"] is None and shown["policy_source"] is None and shown["proposed_record"] is None
    assert shown["published_record"] == {"raw": None, "lookup_failed": False, "hosted_empty": True}
    assert shown["decision"]["action"] == "hold" and shown["decision"]["reasons"] == [service.EMPTY_HOSTED]
    assert (shown["can_apply"], shown["delegation"]["status"]) == (False, "empty")
    assert shown["delegation"]["recovery"] == {
        "record": built, "source": "reports", "seen_at": None, "detail": None, "can_publish": True,
    }
    # Told once, however often it is checked.
    await _check(app, domain)
    await service.propose_for_all(app)
    assert await _notes(owner) == [("protection_attention", EMPTY_TITLE)] and dns.writes == []
    assert await _mode(owner, domain) == "live"

    # Only the record the page showed is published.
    await set_org_context(app, domain.organization_id)
    with pytest.raises(service.Refused, match="not the one shown"):
        await service.publish_by_hand(app, await app.get(Domain, domain.id), "a-user", REJECT)
    await app.commit()
    await set_org_context(app, domain.organization_id)
    change = await service.publish_by_hand(app, await app.get(Domain, domain.id), "a-user", built)
    await app.commit()
    assert dns.writes == [(NAME, built)]
    assert (change.kind, change.status, change.actor) == ("restore", "verified", "a-user")
    assert change.reasons == ["The hosted record was empty. This record was made from the newest report."]
    assert (await _fresh(owner, domain)).hosted_dmarc_status == "ok"

    await resolve_handled(owner, org.id)
    await owner.commit()
    assert (await owner.execute(select(Notification.resolved_at).execution_options(populate_existing=True))).scalar_one() is not None
    await set_org_context(app, domain.organization_id)
    with pytest.raises(service.Refused, match="not empty anymore"):
        await service.publish_by_hand(app, await app.get(Domain, domain.id), "a-user", built)
    await app.commit()


async def test_the_record_from_the_reports_keeps_what_they_show(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, ip = await _setup(owner, dns, hosted="empty")
    fresh = await _fresh(owner, domain)
    await set_org_context(app, domain.organization_id)
    # Without a report address nothing can be made.
    recovery = await service.recovery_for(app, await app.get(Domain, domain.id))
    assert recovery.record is None
    out = await service._recovery_out(app, fresh, "t.example", switch=True, refusal=None)
    assert out["can_publish"] is False and out["detail"] == (
        f"YADT has no record to put back. Remove the CNAME at _dmarc.{NAME}, or add a TXT record at t.example by hand."
    )

    fresh.hosted_report_address = "abc+reports@hosted.example"
    report = await add_report(owner, domain, days_ago=0, policy="reject", sp="quarantine", adkim="s", aspf="r")
    add_row(owner, report, ip, count=5, dkim=True)
    await owner.commit()
    await set_org_context(app, domain.organization_id)
    recovery = await service.recovery_for(app, await _domain_row(app, domain))
    assert (recovery.source, recovery.writable) == ("reports", True)
    assert recovery.record == "v=DMARC1; p=reject; sp=quarantine; adkim=s; rua=mailto:abc+reports@hosted.example"
    await app.commit()


async def _domain_row(app, domain):
    query = select(Domain).where(Domain.id == domain.id).execution_options(populate_existing=True)
    return (await app.execute(query)).scalar_one()


async def test_the_job_puts_the_record_back_and_the_domain_stays_live(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns)
    decides(Decision("hold", "none", ("Not yet.",)))
    await service.propose_for_all(app)  # sees the record
    assert (await _fresh(owner, domain)).last_dmarc_record == NONE
    _cname_before_the_copy(dns)

    await service.propose_for_all(app)
    assert dns.writes == [(NAME, NONE)] and await _mode(owner, domain) == "live"
    [change] = await _changes(owner)
    assert (change.kind, change.status, change.actor) == ("restore", "verified", "engine")
    assert (await _fresh(owner, domain)).hosted_dmarc_status == "ok" and await _notes(owner) == []
    # A step up afterwards starts from the record that is back.
    decides(STEP_UP)
    await service.propose_for_all(app)
    assert dns.writes[-1] == (NAME, QUARANTINE)


async def test_the_job_puts_the_record_back_in_shadow_too(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    await service.propose_for_all(app)
    _cname_before_the_copy(dns)
    await service.propose_for_all(app)
    assert dns.writes == [(NAME, NONE)] and (await _fresh(owner, domain)).hosted_dmarc_status == "ok"


@pytest.mark.parametrize("why", ["off", "switch"])
async def test_nothing_is_put_back_in_off_mode_or_with_the_switch_off(rls_sessions, dns, why):
    owner, app = rls_sessions
    mode = ProtectionMode.off if why == "off" else ProtectionMode.shadow
    _, domain, _ = await _setup(owner, dns, mode=mode, switch=why != "switch", hosted="ok")
    fresh = await _fresh(owner, domain)
    fresh.last_dmarc_record = REJECT
    await owner.commit()
    _cname_before_the_copy(dns)

    out = await _check(app, domain, "a-user")
    assert (out["status"], dns.writes) == ("empty", []) and await _changes(owner) == []
    shown = await _view(app, domain)
    recovery = shown["delegation"]["recovery"]
    assert (recovery["record"], recovery["source"]) == (REJECT, "seen")
    if why == "switch":
        assert recovery["can_publish"] is False and recovery["detail"].startswith("DNS changes are not switched on")
        await set_org_context(app, domain.organization_id)
        with pytest.raises(service.Refused, match="not switched on"):
            await service.publish_by_hand(app, await app.get(Domain, domain.id), "a-user", REJECT)
        await app.commit()
        return
    # Off: no notification, and a person publishes it.
    assert recovery["can_publish"] is True and await _notes(owner) == []
    await set_org_context(app, domain.organization_id)
    change = await service.publish_by_hand(app, await app.get(Domain, domain.id), "a-user", REJECT)
    await app.commit()
    assert change.status == "verified" and dns.writes == [(NAME, REJECT)]


async def test_a_record_that_cant_be_put_back_says_so_and_is_tried_again(rls_sessions, dns, decides):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    decides(Decision("hold", "none", ("Not yet.",)))
    await service.propose_for_all(app)
    _cname_before_the_copy(dns)

    dns.write_status = "failed"
    out = await _check(app, domain, "a-user")
    assert (out["status"], out["detail"]) == ("empty", "The record could not be put back: Cloudflare said no.")
    [change] = await _changes(owner)
    assert (change.kind, change.status, change.error, change.applied_at) == ("restore", "failed", "Cloudflare said no.", None)
    assert await _notes(owner) == [("protection_attention", EMPTY_TITLE)]

    # Not read back counts as not done.
    dns.write_status = "unconfirmed"
    out = await _check(app, domain, "a-user")
    assert out["status"] == "empty" and (await _fresh(owner, domain)).hosted_dmarc_status == "empty"

    dns.write_status = "written"
    out = await _check(app, domain, "a-user")
    assert out["status"] == "ok"
    [change] = await _changes(owner)
    assert (change.status, change.error) == ("verified", None) and change.applied_at is not None


async def test_a_last_record_with_pct_is_shown_and_not_written(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow)
    fresh = await _fresh(owner, domain)
    fresh.last_dmarc_record = "v=DMARC1; p=quarantine; pct=50"
    await owner.commit()
    _cname_before_the_copy(dns)
    out = await _check(app, domain)
    assert (out["status"], dns.writes) == ("empty", [])
    recovery = (await _view(app, domain))["delegation"]["recovery"]
    assert recovery["can_publish"] is False and "pct=" in recovery["detail"] and "Remove the CNAME" in recovery["detail"]


async def test_a_domain_without_a_record_gets_its_first_record_before_the_cname(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow, hosted=None)
    dns.shown.pop(NAME)
    dns.status[NAME] = "missing"
    out = await _check(app, domain)
    assert out["prepared"] is False and dns.writes == []
    assert out["detail"] == "Set a report address first. A record without one would end the reports. Don't create the CNAME yet."

    (await _fresh(owner, domain)).hosted_report_address = "abc+reports@hosted.example"
    await owner.commit()
    first = "v=DMARC1; p=none; rua=mailto:abc+reports@hosted.example"
    out = await _check(app, domain)
    assert out["prepared"] is True and dns.writes == [(NAME, first)]
    assert (await _fresh(owner, domain)).hosted_dmarc_record == first


async def test_the_page_knows_whether_the_record_was_copied(rls_sessions, dns):
    owner, app = rls_sessions
    _, domain, _ = await _setup(owner, dns, mode=ProtectionMode.shadow, hosted=None)
    dns.status[NAME] = "not_delegated"
    shown = (await _view(app, domain))["delegation"]
    assert (shown["copy_record"], shown["copy_first"], shown["copied"]) == (NONE, False, False)
    await _check(app, domain)
    assert (await _view(app, domain))["delegation"]["copied"] is True
    # The record changed since: copy it again first.
    dns.shown[NAME] = QUARANTINE
    shown = (await _view(app, domain))["delegation"]
    assert (shown["copy_record"], shown["copied"]) == (QUARANTINE, False)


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
