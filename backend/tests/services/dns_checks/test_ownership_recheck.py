"""A verified domain shows ownership again when its MX records change."""

from datetime import datetime, timedelta, timezone

from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus
from app.services.dns_checks import domain_verification as dv
from tests.conftest import seed_org_and_user

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


async def _seed(owner_factory):
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        apex = Domain(organization_id=org.id, name="example.com", verification_status=DomainVerificationStatus.verified)
        db.add(apex)
        await db.flush()
        db.add(Domain(
            organization_id=org.id, name="mail.example.com", parent_domain_id=apex.id,
            verification_status=DomainVerificationStatus.verified,
        ))
        await db.commit()
    return apex.id


def _dns(monkeypatch, mx, record_present):
    async def _mx(name):
        return [(10, host) for host in mx]

    async def _owned(name, token):
        return record_present

    monkeypatch.setattr(dv, "resolve_mx", _mx)
    monkeypatch.setattr(dv, "verify_domain_ownership", _owned)


async def _recheck(owner_factory, apex_id, now):
    async with owner_factory() as db:
        domain = await db.get(Domain, apex_id)
        await dv.recheck_ownership(db, domain, now)
        await db.commit()
    async with owner_factory() as db:
        domain = await db.get(Domain, apex_id)
        sub = [d for d in (await db.execute(Domain.__table__.select())).all() if d.parent_domain_id == apex_id][0]
        return domain, sub


async def test_mx_change_without_the_record_warns_then_unverifies(api, monkeypatch):
    _client, owner_factory = api
    apex_id = await _seed(owner_factory)

    _dns(monkeypatch, ["mx1.old.example"], record_present=False)
    domain, _ = await _recheck(owner_factory, apex_id, NOW)
    assert domain.verified_mx == "mx1.old.example"  # first sweep: baseline only

    _dns(monkeypatch, ["mx.new.example"], record_present=False)
    domain, sub = await _recheck(owner_factory, apex_id, NOW)
    assert domain.ownership_recheck_since == NOW
    assert domain.verification_status == DomainVerificationStatus.verified

    domain, sub = await _recheck(owner_factory, apex_id, NOW + timedelta(days=29))
    assert domain.verification_status == DomainVerificationStatus.verified

    domain, sub = await _recheck(owner_factory, apex_id, NOW + timedelta(days=31))
    assert domain.verification_status == DomainVerificationStatus.pending
    assert sub.verification_status == DomainVerificationStatus.pending


async def test_mx_change_with_the_record_keeps_the_domain_verified(api, monkeypatch):
    _client, owner_factory = api
    apex_id = await _seed(owner_factory)
    _dns(monkeypatch, ["mx1.old.example"], record_present=True)
    await _recheck(owner_factory, apex_id, NOW)

    _dns(monkeypatch, ["mx.new.example"], record_present=True)
    domain, _ = await _recheck(owner_factory, apex_id, NOW)
    assert (domain.verified_mx, domain.ownership_recheck_since) == ("mx.new.example", None)


async def test_mx_back_to_the_old_hosts_clears_the_warning(api, monkeypatch):
    _client, owner_factory = api
    apex_id = await _seed(owner_factory)
    _dns(monkeypatch, ["mx1.old.example"], record_present=False)
    await _recheck(owner_factory, apex_id, NOW)
    _dns(monkeypatch, ["mx.new.example"], record_present=False)
    await _recheck(owner_factory, apex_id, NOW)
    _dns(monkeypatch, ["MX1.old.example"], record_present=False)
    domain, _ = await _recheck(owner_factory, apex_id, NOW)
    assert domain.ownership_recheck_since is None
