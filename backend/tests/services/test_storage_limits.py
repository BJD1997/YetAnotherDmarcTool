"""What anyone can make the app store stays bounded: DNS check history,
reports the sender check leaves out, sign-in failures tied to nobody, and
the shared sender lookups."""

import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select

from app.db.report_trust import INCLUDE_UNVERIFIED
from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.enums import AuthMethod, CheckStatus, CheckType, SignInResult, SourceMatchMethod
from app.models.sign_in_event import SignInEvent
from app.models.source_ip_identity import SourceIpIdentity
from app.repositories.dns_checks import prune_old_runs
from app.services.auth import sign_in_log
from app.services.auth.rate_limit import _InMemoryWindow
from app.services.ingestion import report_writer
from app.services.ingestion.sender_auth import SenderAuth
from app.services.retention import forensic_purge

from tests.conftest import seed_org_and_user
from tests.workers.test_poll_jobs import _aggregate


async def _org_with_domain(owner_factory):
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name="example.com")
        db.add(domain)
        await db.commit()
    return org, domain


async def test_only_the_latest_check_runs_are_kept(api):
    _client, owner_factory = api
    org, domain = await _org_with_domain(owner_factory)
    start = datetime.now(timezone.utc) - timedelta(days=1)
    async with owner_factory() as db:
        for run in range(5):
            db.add(DnsCheckResult(
                organization_id=org.id, domain_id=domain.id, check_type=CheckType.spf, status=CheckStatus.pass_,
                summary=f"run {run}", details={}, rule_version="1", checked_at=start + timedelta(hours=run),
            ))
        await db.flush()
        await prune_old_runs(db, domain.id, keep=2)
        await db.commit()
        summaries = sorted((await db.execute(select(DnsCheckResult.summary))).scalars().all())
    assert summaries == ["run 3", "run 4"]


async def test_left_out_reports_are_limited_per_day(api, monkeypatch):
    _client, owner_factory = api
    org, _ = await _org_with_domain(owner_factory)
    monkeypatch.setattr(report_writer, "MAX_LEFT_OUT_PER_DAY", 1)
    monkeypatch.setattr(report_writer, "MAX_LEFT_OUT_RECORDS", 2)
    sender = SenderAuth(origin="external", dmarc="fail", domain="evil.example")
    first = _aggregate("r-1")
    first["report"]["records"] = first["report"]["records"] * 5

    async with owner_factory() as db:
        assert await report_writer.write_aggregate_report(db, org.id, first["report"], "m1", sender, verified=False) is True
        assert await report_writer.write_aggregate_report(db, org.id, _aggregate("r-2")["report"], "m2", sender, verified=False) is False
        # Counted reports aren't limited.
        assert await report_writer.write_aggregate_report(db, org.id, _aggregate("r-3")["report"], "m3", sender, verified=True) is True
        await db.commit()
        reports = (await db.execute(select(func.count()).select_from(DmarcAggregateReport).execution_options(**{INCLUDE_UNVERIFIED: True}))).scalar_one()
        records = (await db.execute(
            select(func.count()).select_from(DmarcAggregateRecord).where(DmarcAggregateRecord.sender_verified.is_(False))
            .execution_options(**{INCLUDE_UNVERIFIED: True})
        )).scalar_one()
    assert (reports, records) == (2, 2)


async def test_sign_in_failures_tied_to_nobody_are_limited(api, monkeypatch):
    _client, owner_factory = api
    monkeypatch.setattr(sign_in_log, "_anonymous_failures", _InMemoryWindow(max_events=3, window_seconds=60))
    async with owner_factory() as db:
        for i in range(5):
            await sign_in_log.record_sign_in_event(
                db, result=SignInResult.failure, auth_method=AuthMethod.local, ip_address=None, user_agent=None,
                attempted_email=f"{i}@test.example", failure_reason="invalid_state",
            )
        await db.commit()
        assert (await db.execute(select(func.count()).select_from(SignInEvent))).scalar_one() == 3


async def test_retention_clears_old_unattributed_events_and_sender_lookups(api, monkeypatch):
    _client, owner_factory = api
    org, _ = await _org_with_domain(owner_factory)
    monkeypatch.setattr(forensic_purge, "async_session_factory", owner_factory)
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        for org_id, days, email in ((None, 40, "anon-old"), (None, 5, "anon-new"), (org.id, 40, "org-old")):
            await sign_in_log.record_sign_in_event(
                db, result=SignInResult.failure, auth_method=AuthMethod.local, ip_address=None, user_agent=None,
                organization_id=org_id, attempted_email=email, created_at=now - timedelta(days=days),
            )
        # This table isn't emptied between tests.
        old_ip, new_ip = (f"198.51.{secrets.randbelow(256)}.{secrets.randbelow(256)}" for _ in range(2))
        await db.execute(delete(SourceIpIdentity).where(SourceIpIdentity.source_ip.in_([old_ip, new_ip])))
        for ip, days in ((old_ip, 120), (new_ip, 1)):
            db.add(SourceIpIdentity(
                source_ip=ip, service_label=ip, match_method=SourceMatchMethod.ip_fallback, resolved_at=now - timedelta(days=days),
            ))
        await db.commit()

    await forensic_purge.run_retention_purge()

    async with owner_factory() as db:
        emails = sorted((await db.execute(select(SignInEvent.attempted_email))).scalars().all())
        ips = {str(ip) for ip in (await db.execute(select(SourceIpIdentity.source_ip))).scalars().all()}
    assert emails == ["anon-new", "org-old"]
    assert new_ip in ips and old_ip not in ips
