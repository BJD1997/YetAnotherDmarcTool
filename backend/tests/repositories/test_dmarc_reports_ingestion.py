# backend/tests/repositories/test_dmarc_reports_ingestion.py
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dmarc_forensic import DmarcForensicReport
from app.models.domain import Domain
from app.models.enums import AuthResult, Disposition, TlsRptPolicyType
from app.models.tls_rpt import TlsRptReport
from app.repositories.dmarc_reports import (
    distinct_header_froms_for_domain_or_descendants,
    insert_aggregate_report_if_new,
    insert_forensic_report_if_new,
    insert_tls_rpt_report_if_new,
    list_unmatched_aggregate_reports,
    list_unmatched_forensic_reports_for_org,
    list_unmatched_tls_rpt_reports_for_org,
    delete_unverified_reports_older_than,
    purge_forensic_raw_messages_older_than,
    update_record_domain_id_for_header_from,
)

from tests.conftest import seed_org_and_user


def _agg_report(org_id, *, domain_id=None, report_id=None, org_name="reporter.example") -> DmarcAggregateReport:
    now = datetime.now(timezone.utc)
    return DmarcAggregateReport(
        organization_id=org_id, domain_id=domain_id, report_id=report_id or str(uuid.uuid4()),
        org_name=org_name, date_range_begin=now, date_range_end=now,
        policy_published_domain="example.com", received_at=now,
    )


async def test_insert_aggregate_report_if_new_rejects_duplicate(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    natural_key_report_id = "dup-test-1"

    async with owner_factory() as db:
        first = await insert_aggregate_report_if_new(db, _agg_report(org.id, report_id=natural_key_report_id))
        await db.commit()
    assert first is True

    async with owner_factory() as db:
        second = await insert_aggregate_report_if_new(db, _agg_report(org.id, report_id=natural_key_report_id))
        await db.commit()
    assert second is False


async def test_insert_forensic_report_if_new_rejects_duplicate(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)

    def _forensic(source_message_id):
        return DmarcForensicReport(
            organization_id=org.id, arrival_date=now, reported_domain="example.com",
            source_message_id=source_message_id, created_at=now,
        )

    async with owner_factory() as db:
        first = await insert_forensic_report_if_new(db, _forensic("msg-1"))
        await db.commit()
    assert first is True

    async with owner_factory() as db:
        second = await insert_forensic_report_if_new(db, _forensic("msg-1"))
        await db.commit()
    assert second is False


async def test_insert_tls_rpt_report_if_new_rejects_duplicate(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)
    # uq_tls_rpt_reports_natural_key: organization_id, policy_domain, org_name,
    # date_range_begin, date_range_end — held fixed across both insert attempts.
    date_range_begin = now
    date_range_end = now

    def _tls_report():
        return TlsRptReport(
            organization_id=org.id, domain_id=None, org_name="reporter.example",
            date_range_begin=date_range_begin, date_range_end=date_range_end,
            policy_type=TlsRptPolicyType.sts, policy_domain="example.com",
            source_message_id="tls-msg-1", received_at=now, created_at=now,
        )

    async with owner_factory() as db:
        first = await insert_tls_rpt_report_if_new(db, _tls_report())
        await db.commit()
    assert first is True

    async with owner_factory() as db:
        second = await insert_tls_rpt_report_if_new(db, _tls_report())
        await db.commit()
    assert second is False


async def test_list_unmatched_tls_rpt_reports_for_org(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)

    async with owner_factory() as db:
        db.add(TlsRptReport(
            organization_id=org.id, domain_id=None, org_name="reporter.example",
            date_range_begin=now, date_range_end=now,
            policy_type=TlsRptPolicyType.sts, policy_domain="example.com",
            source_message_id="tls-msg-2", received_at=now, created_at=now,
        ))
        await db.commit()

    async with owner_factory() as db:
        results = await list_unmatched_tls_rpt_reports_for_org(db, org.id)
    assert len(results) == 1


async def test_list_unmatched_aggregate_reports_no_limit_returns_all(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)

    async with owner_factory() as db:
        for i in range(3):
            await insert_aggregate_report_if_new(db, _agg_report(org.id, report_id=f"unmatched-{i}"))
        await db.commit()

    async with owner_factory() as db:
        results = await list_unmatched_aggregate_reports(db, org.id, limit=None)
    assert len(results) == 3


async def test_list_unmatched_forensic_reports_for_org(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)

    async with owner_factory() as db:
        db.add(DmarcForensicReport(
            organization_id=org.id, domain_id=None, arrival_date=now,
            reported_domain="example.com", source_message_id="fx-1", created_at=now,
        ))
        await db.commit()

    async with owner_factory() as db:
        results = await list_unmatched_forensic_reports_for_org(db, org.id)
    assert len(results) == 1


async def test_distinct_header_froms_and_update_domain_id(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name="example.com")
        db.add(domain)
        await db.flush()
        report = _agg_report(org.id, report_id="hf-test")
        db.add(report)
        await db.flush()
        db.add(DmarcAggregateRecord(
            organization_id=org.id, report_id=report.id, domain_id=None, source_ip="203.0.113.5",
            count=1, disposition=Disposition.none, dkim_result=AuthResult.pass_, spf_result=AuthResult.pass_,
            header_from="mail.example.com", auth_results={}, created_at=datetime.now(timezone.utc),
        ))
        await db.commit()

    async with owner_factory() as db:
        candidates = await distinct_header_froms_for_domain_or_descendants(db, org.id, "example.com")
    assert "mail.example.com" in candidates

    async with owner_factory() as db:
        updated = await update_record_domain_id_for_header_from(db, org.id, "mail.example.com", domain.id)
        await db.commit()
    assert updated == 1


async def test_purge_forensic_raw_messages_older_than(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=45)

    async with owner_factory() as db:
        db.add(DmarcForensicReport(
            organization_id=org.id, arrival_date=old, reported_domain="example.com",
            source_message_id="old-1", raw_message="secret contents", created_at=old,
        ))
        db.add(DmarcForensicReport(
            organization_id=org.id, arrival_date=now, reported_domain="example.com",
            source_message_id="new-1", raw_message="still fresh", created_at=now,
        ))
        await db.commit()

    async with owner_factory() as db:
        purged = await purge_forensic_raw_messages_older_than(db, now - timedelta(days=30))
        await db.commit()
    assert purged == 1


async def test_old_left_out_reports_are_deleted(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    old = datetime.now(timezone.utc) - timedelta(days=100)

    async with owner_factory() as db:
        for verified, received in ((False, old), (True, old), (None, old), (False, datetime.now(timezone.utc))):
            report = _agg_report(org.id)
            report.sender_verified, report.received_at = verified, received
            db.add(report)
        await db.commit()

    async with owner_factory() as db:
        deleted = await delete_unverified_reports_older_than(db, datetime.now(timezone.utc) - timedelta(days=90))
        await db.commit()
    assert deleted == 1
    async with owner_factory() as db:
        left = (
            await db.execute(
                select(DmarcAggregateReport.sender_verified).execution_options(include_unverified_reports=True)
            )
        ).scalars().all()
    assert sorted(left, key=str) == sorted([True, None, False], key=str)
