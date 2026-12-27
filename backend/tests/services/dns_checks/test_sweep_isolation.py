"""One domain can't stop the cross-organization sweeps for the others."""

from sqlalchemy import select, text

from app.db import session as session_module
from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.enums import CheckType, DomainVerificationStatus
from app.services.dns_checks import domain_verification, scheduled_recheck
from app.services.dns_checks.base import Finding
from tests.conftest import seed_org_and_user


async def _domains(owner_factory, *names, status=DomainVerificationStatus.verified):
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        for name in names:
            db.add(Domain(organization_id=org.id, name=name, verification_status=status))
        await db.commit()


async def test_a_failing_domain_doesnt_roll_back_the_others(api, monkeypatch):
    _client, owner_factory = api
    await _domains(owner_factory, "bad.example", "good.example", "nul.example")
    real = scheduled_recheck.run_and_persist_checks

    async def _run_all(name, *args, **kwargs):
        summary = "has a \x00 in it" if name == "nul.example" else "ok"
        return {CheckType.spf: [Finding(status="pass", summary=summary, subject="s\x00" + "x" * 300)]}

    async def _persist(db, domain, org):
        if domain.name == "bad.example":
            await db.execute(text("SELECT 1/0"))
        return await real(db, domain, org)

    monkeypatch.setattr(scheduled_recheck, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(scheduled_recheck, "run_all", _run_all)
    monkeypatch.setattr(scheduled_recheck, "run_and_persist_checks", _persist)

    await scheduled_recheck._sweep_due_domains()

    async with owner_factory() as db:
        rows = (await db.execute(select(Domain.name, DnsCheckResult.summary).join(Domain))).all()
    assert sorted(rows) == [("good.example", "ok"), ("nul.example", "has a  in it")]


async def test_a_malformed_pending_domain_doesnt_stop_verification(api, monkeypatch):
    _client, owner_factory = api
    await _domains(owner_factory, "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + ".example", "fine.example",
                   status=DomainVerificationStatus.pending)

    async def _owned(name, token):
        if name.startswith("aaa"):
            raise ValueError("name too long")
        return True

    monkeypatch.setattr(domain_verification, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(domain_verification, "verify_domain_ownership", _owned)

    await domain_verification._verify_pending_domains()

    async with owner_factory() as db:
        verified = (
            await db.execute(select(Domain.name).where(Domain.verification_status == DomainVerificationStatus.verified))
        ).scalars().all()
    assert verified == ["fine.example"]


async def test_a_failed_check_waits_like_a_finished_one(api, monkeypatch):
    _client, owner_factory = api
    await _domains(owner_factory, "slow.example")
    calls = []

    async def _persist(db, domain, org):
        calls.append(domain.name)
        raise TimeoutError

    monkeypatch.setattr(scheduled_recheck, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(scheduled_recheck, "run_and_persist_checks", _persist)

    await scheduled_recheck._sweep_due_domains()
    await scheduled_recheck._sweep_due_domains()

    assert calls == ["slow.example"]


async def test_organizations_take_turns_in_the_sweeps(api, monkeypatch):
    _client, owner_factory = api
    from app.models.enums import OrganizationStatus
    from app.models.organization import Organization

    await _domains(owner_factory, "a1.example", "a2.example", "a3.example", status=DomainVerificationStatus.pending)
    async with owner_factory() as db:
        other = Organization(name="Other Org", status=OrganizationStatus.active)
        db.add(other)
        await db.flush()
        db.add(Domain(organization_id=other.id, name="b1.example", verification_status=DomainVerificationStatus.pending))
        await db.commit()
    order = []

    async def _owned(name, token):
        order.append(name)
        return False

    monkeypatch.setattr(domain_verification, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(domain_verification, "verify_domain_ownership", _owned)

    await domain_verification._verify_pending_domains()

    assert order.index("b1.example") < order.index("a2.example")


async def test_a_long_pending_domain_is_left_to_check_now(api, monkeypatch):
    _client, owner_factory = api
    await _domains(owner_factory, "old.example", "new.example", status=DomainVerificationStatus.pending)
    async with owner_factory() as db:
        await db.execute(text("UPDATE domains SET updated_at = now() - interval '31 days' WHERE name = 'old.example'"))
        await db.commit()
    checked = []

    async def _owned(name, token):
        checked.append(name)
        return False

    monkeypatch.setattr(domain_verification, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(domain_verification, "verify_domain_ownership", _owned)

    await domain_verification._verify_pending_domains()

    assert checked == ["new.example"]


async def test_an_organization_over_its_sweep_budget_waits_for_the_next_run(api, monkeypatch):
    from app.models.organization import Organization
    from app.services.dns_checks import sweep_stats

    _client, owner_factory = api
    await _domains(owner_factory, "first.example", "second.example")
    checked = []

    async def _persist(db, domain, org):
        checked.append(domain.name)

    # Every domain takes a minute; the budget is one minute.
    ticks = iter(range(0, 10_000, 60))
    monkeypatch.setattr(sweep_stats, "_now", lambda: next(ticks))
    monkeypatch.setattr(scheduled_recheck, "async_session_factory", session_module.async_session_factory)
    monkeypatch.setattr(scheduled_recheck, "run_and_persist_checks", _persist)
    async with owner_factory() as db:
        for org in (await db.execute(select(Organization))).scalars():
            org.sweep_budget_minutes = 1
        await db.commit()

    await scheduled_recheck._sweep_due_domains()

    assert len(checked) == 1
    async with owner_factory() as db:
        stats = (await db.execute(select(Organization.dns_sweep_stats))).scalars().first()
    assert stats["domains"] == 1 and stats["deferred"] == 1 and stats["seconds"] == 60
