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
