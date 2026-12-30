import dataclasses

import pytest
import pytest_asyncio
from sqlalchemy import select, text

from app.models.enums import OrganizationStatus, ProtectionMode
from app.models.organization import Organization
from app.models.protection import PolicyChange
from app.services.protection import service
from app.services.protection.types import Decision
from tests.services.protection.dbdata import add_domain, add_report, add_row, new_ip

RECORD = "v=DMARC1; p=none; rua=mailto:dmarc@example.nl"
STEP_UP = Decision("step_up", "quarantine", ("Every known sender passes.",))
_fetch_published = service.fetch_published  # the real one; a fixture stands in for it


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("v=DMARC1; p=none; rua=mailto:a@b.nl; pct=50", "v=DMARC1; p=quarantine; rua=mailto:a@b.nl; pct=50"),
        ("v=DMARC1;p=none", "v=DMARC1;p=quarantine"),
        ("v=DMARC1; sp=none; P = none ;rua=mailto:x@y.nl", "v=DMARC1; sp=none; P = quarantine;rua=mailto:x@y.nl"),
        ("v=DMARC1; rua=mailto:x@y.nl; sp=reject", "v=DMARC1; p=quarantine; rua=mailto:x@y.nl; sp=reject"),
        ("v=DMARC1", "v=DMARC1; p=quarantine"),
    ],
)
def test_with_policy_changes_only_p(raw, expected):
    assert service.with_policy(raw, "quarantine") == expected
    assert "pct" not in service.with_policy("v=DMARC1; p=none", "reject")


@pytest_asyncio.fixture(autouse=True)
async def _no_dns(monkeypatch):
    from app.services.source_identification import service_identifier

    async def _none(ip):
        return None

    async def _published(name):
        return service.Published(RECORD)

    monkeypatch.setattr(service_identifier, "resolve_ptr", _none)
    monkeypatch.setattr(service, "fetch_published", _published)


@pytest.fixture
def decides(monkeypatch):
    """Makes the engine decide this, whatever the reports say."""
    real = service.analyse

    def use(decision):
        monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), decision=decision))

    return use


async def _org_with_domain(owner, name, mode, **fields):
    org = Organization(name=name)
    owner.add(org)
    await owner.flush()
    domain = await add_domain(owner, org, f"{name.lower()}.example.nl", protection_mode=mode, **fields)
    add_row(owner, await add_report(owner, domain), new_ip(), count=20, dkim=True)
    return org, domain


async def _changes(owner):
    query = select(PolicyChange).order_by(PolicyChange.created_at).execution_options(populate_existing=True)
    return (await owner.execute(query)).scalars().all()


async def test_one_proposal_per_domain_in_shadow_or_live(rls_sessions, decides):
    owner, app = rls_sessions
    _, shadow = await _org_with_domain(owner, "A", ProtectionMode.shadow)
    _, live = await _org_with_domain(owner, "B", ProtectionMode.live)
    await _org_with_domain(owner, "C", ProtectionMode.off)
    await owner.commit()
    decides(STEP_UP)

    assert await service.propose_for_all(app) == 2
    changes = await _changes(owner)
    # Each row in its own organization, written in that organization's context.
    assert {(c.organization_id, c.domain_id) for c in changes} == {
        (shadow.organization_id, shadow.id), (live.organization_id, live.id)
    }
    for change in changes:
        assert (change.kind, change.mode, change.status, change.actor) == ("step_up", "shadow", "proposed", "engine")
        assert (change.old_record, change.old_policy) == (RECORD, "none")
        assert change.new_record == "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.nl"
        assert change.new_policy == "quarantine" and change.reasons == ["Every known sender passes."]
        assert change.applied_at is None

    # The same again: nothing new.
    assert await service.propose_for_all(app) == 0
    assert len(await _changes(owner)) == 2

    # Another outcome is a new row.
    decides(Decision("step_up", "reject", ("Further.",)))
    assert await service.propose_for_all(app) == 2
    assert [c.new_policy for c in await _changes(owner)].count("reject") == 2


async def test_no_proposal_without_a_step(rls_sessions, decides, monkeypatch):
    owner, app = rls_sessions
    await _org_with_domain(owner, "A", ProtectionMode.shadow)
    await owner.commit()

    decides(Decision("hold", "none", ("Wait.",)))
    assert await service.propose_for_all(app) == 0

    async def _failed(name):
        return service.Published(None, lookup_failed=True)

    decides(STEP_UP)
    monkeypatch.setattr(service, "fetch_published", _failed)
    assert await service.propose_for_all(app) == 0
    assert await _changes(owner) == []


async def test_domains_the_job_skips(rls_sessions, decides):
    owner, app = rls_sessions
    await _org_with_domain(owner, "A", ProtectionMode.shadow, is_active=False)
    _, pending = await _org_with_domain(owner, "B", ProtectionMode.shadow)
    suspended, _ = await _org_with_domain(owner, "C", ProtectionMode.shadow)
    await owner.flush()
    await owner.execute(text("UPDATE domains SET verification_status = 'pending' WHERE id = :id"), {"id": pending.id})
    suspended.status = OrganizationStatus.suspended
    await owner.commit()
    decides(STEP_UP)
    assert await service.propose_for_all(app) == 0


async def test_a_step_back_is_recorded_too(rls_sessions, decides):
    owner, app = rls_sessions
    await _org_with_domain(owner, "A", ProtectionMode.live)
    await owner.commit()
    decides(Decision("step_back", "none", ("Mailchimp started to fail.",)))
    assert await service.propose_for_all(app) == 1
    [change] = await _changes(owner)
    assert (change.kind, change.mode, change.status, change.new_policy) == ("step_back", "shadow", "proposed", "none")


async def test_one_failing_domain_doesnt_stop_the_rest(rls_sessions, decides, monkeypatch):
    owner, app = rls_sessions
    _, bad = await _org_with_domain(owner, "A", ProtectionMode.shadow)
    await _org_with_domain(owner, "B", ProtectionMode.shadow)
    await owner.commit()
    decides(STEP_UP)
    real = service.record_proposal

    async def _fails_for_one(db, domain, analysis):
        if domain.id == bad.id:
            raise RuntimeError("boom")
        return await real(db, domain, analysis)

    monkeypatch.setattr(service, "record_proposal", _fails_for_one)
    assert await service.propose_for_all(app) == 1


async def test_a_domain_without_a_record(rls_sessions, decides, monkeypatch):
    owner, app = rls_sessions
    org, apex = await _org_with_domain(owner, "A", ProtectionMode.shadow, hosted_report_address="abc+reports@hosted.example")
    sub = await add_domain(owner, org, "sub.a.example.nl", parent_domain_id=apex.id, protection_mode=ProtectionMode.shadow)
    add_row(owner, await add_report(owner, sub), new_ip(), count=20, dkim=True)
    await owner.commit()

    async def _none(name):
        return service.Published(None)

    monkeypatch.setattr(service, "fetch_published", _none)
    decides(STEP_UP)
    # The subdomain follows its parent: nothing to publish there.
    assert await service.propose_for_all(app) == 1
    [change] = await _changes(owner)
    # No record in DNS, but yesterday's report shows p=none.
    assert change.domain_id == apex.id and change.old_record is None and change.old_policy == "none"
    assert change.new_record == "v=DMARC1; p=quarantine; rua=mailto:abc+reports@hosted.example"


async def test_no_record_behind_the_cname_to_the_hosted_record_is_told_apart(monkeypatch):
    from app.services.dns_checks.dmarc_record import DmarcRecordInfo
    from app.services.dns_checks.resolver import DnsLookupError
    from app.services.protection import hosted_record

    found = {"record": None, "cname": True}

    async def _record(name):
        return found["record"]

    async def _points(name):
        if found["cname"] is None:
            raise DnsLookupError("SERVFAIL")
        return found["cname"]

    monkeypatch.setattr(service, "fetch_current_dmarc_record", _record)
    monkeypatch.setattr(hosted_record, "points_at_target", _points)
    assert await _fetch_published("example.nl") == service.Published(None, hosted_empty=True)
    found["cname"] = False
    assert await _fetch_published("example.nl") == service.Published(None)
    found["cname"] = None
    assert await _fetch_published("example.nl") == service.Published(None, lookup_failed=True)
    found["record"] = DmarcRecordInfo(raw="v=DMARC1; p=none", tags={"p": "none"})
    assert await _fetch_published("example.nl") == service.Published("v=DMARC1; p=none")
