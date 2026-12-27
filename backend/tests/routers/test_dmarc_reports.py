import uuid
from datetime import datetime, timedelta, timezone

import pytest_asyncio

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.domain import Domain
from app.models.enums import AuthResult, Disposition, DomainVerificationStatus, UserRole

from tests.conftest import login_as, seed_org_and_user


@pytest_asyncio.fixture(autouse=True)
async def _fast_ip_fallback(monkeypatch):
    """Every source_ip in this file resolves via identify_many, which does a
    real reverse-DNS lookup through app.services.dns_checks.resolver — that
    module talks to a hostname ("resolver") that only exists on the real
    Docker network. Unpatched, the first call in the whole test run raises
    socket.gaierror. Patching resolve_ptr to return None (matching the
    "no PTR record" branch _resolve_one already handles) makes every source_ip
    resolve to a deterministic ip_fallback identity (service_label == the IP
    itself) with no network I/O at all — same idiom as
    tests/services/source_identification/test_forward_confirm.py."""
    from app.services.source_identification import service_identifier

    async def _no_ptr(ip: str) -> str | None:
        return None

    monkeypatch.setattr(service_identifier, "resolve_ptr", _no_ptr)


async def _add_domain(owner_factory, org, *, name: str = "example.com", **kwargs) -> Domain:
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name=name, **kwargs)
        db.add(domain)
        await db.flush()
        await db.refresh(domain)
        await db.commit()
        return domain


async def _add_aggregate_report(
    owner_factory,
    org,
    domain,
    *,
    policy_p: str | None = "quarantine",
    date_range_begin: datetime | None = None,
    org_name: str = "google.com",
    report_id: str | None = None,
) -> DmarcAggregateReport:
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        report = DmarcAggregateReport(
            organization_id=org.id,
            domain_id=domain.id if domain is not None else None,
            report_id=report_id or str(uuid.uuid4()),
            org_name=org_name,
            date_range_begin=date_range_begin or now - timedelta(days=1),
            date_range_end=date_range_begin + timedelta(days=1) if date_range_begin else now,
            policy_published_domain=domain.name if domain is not None else "unmatched.example",
            policy_p=policy_p,
            received_at=now,
        )
        db.add(report)
        await db.flush()
        await db.refresh(report)
        await db.commit()
        return report


async def _add_aggregate_record(
    owner_factory,
    org,
    domain,
    report,
    *,
    source_ip: str = "203.0.113.10",
    count: int = 10,
    disposition: Disposition = Disposition.none,
    spf_result: AuthResult = AuthResult.pass_,
    dkim_result: AuthResult = AuthResult.pass_,
    header_from: str | None = None,
) -> DmarcAggregateRecord:
    async with owner_factory() as db:
        record = DmarcAggregateRecord(
            organization_id=org.id,
            report_id=report.id,
            domain_id=domain.id if domain is not None else None,
            source_ip=source_ip,
            count=count,
            disposition=disposition,
            dkim_result=dkim_result,
            spf_result=spf_result,
            header_from=header_from or (domain.name if domain is not None else "unmatched.example"),
            auth_results={},
            created_at=datetime.now(timezone.utc),
        )
        db.add(record)
        await db.flush()
        await db.refresh(record)
        await db.commit()
        return record


async def test_dmarc_summary_no_reports(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/summary")

    assert response.status_code == 200
    body = response.json()
    assert body["total_message_count"] == 0
    assert body["dmarc_pass_count"] == 0
    assert body["dmarc_fail_count"] == 0
    assert body["by_disposition"] == {}
    assert body["report_count"] == 0
    assert body["current_policy"] is None


async def test_dmarc_summary_with_records(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain, policy_p="quarantine")
    await _add_aggregate_record(owner_factory, org, domain, report, count=8, disposition=Disposition.none, spf_result=AuthResult.pass_, dkim_result=AuthResult.fail)
    await _add_aggregate_record(owner_factory, org, domain, report, count=2, disposition=Disposition.reject, spf_result=AuthResult.fail, dkim_result=AuthResult.fail)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/summary")

    assert response.status_code == 200
    body = response.json()
    assert body["total_message_count"] == 10
    assert body["dmarc_pass_count"] == 8  # spf pass counts even though dkim failed
    assert body["dmarc_fail_count"] == 2
    assert body["by_disposition"] == {"none": 8, "reject": 2}
    assert body["report_count"] == 1
    assert body["current_policy"] == "quarantine"


async def test_dmarc_summary_404_for_other_orgs_domain(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    other_org, _other_user = await seed_org_and_user(owner_factory, entra=True)
    other_domain = await _add_domain(owner_factory, other_org)

    response = await client.get(f"/api/domains/{other_domain.id}/dmarc/summary")

    assert response.status_code == 404


async def test_domain_rating_not_verified(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.pending)

    response = await client.get(f"/api/domains/{domain.id}/rating")

    assert response.status_code == 200
    body = response.json()
    assert body == {
        "not_verified": True, "insufficient_data": True, "score": None, "grade": None, "factors": [],
        "setup": None, "delivery": None, "sends_mail": True,
    }


async def test_domain_rating_verified_insufficient_data(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)

    response = await client.get(f"/api/domains/{domain.id}/rating")

    assert response.status_code == 200
    body = response.json()
    assert body["not_verified"] is False
    assert body["insufficient_data"] is True
    assert body["score"] is None


async def test_dmarc_sources_empty(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/sources")

    assert response.status_code == 200
    assert response.json() == []


async def test_sender_inventory_lazily_creates_pending_reviews(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10", count=5)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/sender-inventory")

    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["service_label"] == "203.0.113.10"  # ip_fallback label == the IP
    assert body[0]["status"] == "pending"
    assert body[0]["owner"] is None


async def test_sender_inventory_second_call_reuses_existing_review(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10")

    first = await client.get(f"/api/domains/{domain.id}/dmarc/sender-inventory")
    await client.patch(
        f"/api/domains/{domain.id}/dmarc/sender-inventory/203.0.113.10", json={"status": "approved", "owner": "IT"}
    )
    second = await client.get(f"/api/domains/{domain.id}/dmarc/sender-inventory")

    assert first.status_code == 200 and second.status_code == 200
    assert second.json()[0]["status"] == "approved"
    assert second.json()[0]["owner"] == "IT"


async def test_sender_inventory_multi_batches_across_domains(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain_a = await _add_domain(owner_factory, org, name="a.example.com", verification_status=DomainVerificationStatus.verified)
    domain_b = await _add_domain(owner_factory, org, name="b.example.com", verification_status=DomainVerificationStatus.verified)
    report_a = await _add_aggregate_report(owner_factory, org, domain_a)
    report_b = await _add_aggregate_report(owner_factory, org, domain_b)
    await _add_aggregate_record(owner_factory, org, domain_a, report_a, source_ip="203.0.113.10", count=5)
    await _add_aggregate_record(owner_factory, org, domain_b, report_b, source_ip="203.0.113.20", count=7)

    response = await client.get(f"/api/dmarc/sender-inventory?domain_ids={domain_a.id}&domain_ids={domain_b.id}")

    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {str(domain_a.id), str(domain_b.id)}
    assert body[str(domain_a.id)][0]["service_label"] == "203.0.113.10"
    assert body[str(domain_a.id)][0]["volume"] == 5
    assert body[str(domain_a.id)][0]["status"] == "pending"
    assert body[str(domain_b.id)][0]["service_label"] == "203.0.113.20"
    assert body[str(domain_b.id)][0]["volume"] == 7


async def test_sender_inventory_multi_includes_empty_domains_with_no_traffic(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain_with_traffic = await _add_domain(owner_factory, org, name="busy.example.com", verification_status=DomainVerificationStatus.verified)
    domain_quiet = await _add_domain(owner_factory, org, name="quiet.example.com", verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain_with_traffic)
    await _add_aggregate_record(owner_factory, org, domain_with_traffic, report, source_ip="203.0.113.10", count=5)

    response = await client.get(
        f"/api/dmarc/sender-inventory?domain_ids={domain_with_traffic.id}&domain_ids={domain_quiet.id}"
    )

    assert response.status_code == 200
    body = response.json()
    assert len(body[str(domain_with_traffic.id)]) == 1
    assert body[str(domain_quiet.id)] == []


async def test_sender_inventory_multi_reuses_existing_reviews(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10")

    first = await client.get(f"/api/dmarc/sender-inventory?domain_ids={domain.id}")
    await client.patch(
        f"/api/domains/{domain.id}/dmarc/sender-inventory/203.0.113.10", json={"status": "approved", "owner": "IT"}
    )
    second = await client.get(f"/api/dmarc/sender-inventory?domain_ids={domain.id}")

    assert first.status_code == 200 and second.status_code == 200
    assert second.json()[str(domain.id)][0]["status"] == "approved"
    assert second.json()[str(domain.id)][0]["owner"] == "IT"


async def test_sender_inventory_multi_drops_domain_ids_not_owned_by_org(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10")
    other_org, _other_user = await seed_org_and_user(owner_factory, entra=True)
    other_domain = await _add_domain(owner_factory, other_org, name="other-org.example.com", verification_status=DomainVerificationStatus.verified)

    response = await client.get(f"/api/dmarc/sender-inventory?domain_ids={domain.id}&domain_ids={other_domain.id}")

    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {str(domain.id)}


async def test_update_sender_review_creates_row_when_missing(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10")

    response = await client.patch(
        f"/api/domains/{domain.id}/dmarc/sender-inventory/203.0.113.10", json={"status": "blocked"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["service_label"] == "203.0.113.10"
    assert body["status"] == "blocked"
    assert body["reviewed_at"] is not None


async def test_update_sender_review_requires_org_admin(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.member)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    response = await client.patch(
        f"/api/domains/{domain.id}/dmarc/sender-inventory/some-service", json={"status": "approved"}
    )

    assert response.status_code == 403


async def test_dmarc_trend_buckets_by_day(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    # "All domains" counts verified domains only.
    domain = await _add_domain(
        owner_factory, org, verification_status=DomainVerificationStatus.verified, verified_at=datetime.now(timezone.utc)
    )
    day = datetime.now(timezone.utc) - timedelta(days=2)
    report = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=day)
    await _add_aggregate_record(owner_factory, org, domain, report, count=6, spf_result=AuthResult.pass_, dkim_result=AuthResult.pass_)
    await _add_aggregate_record(owner_factory, org, domain, report, count=4, disposition=Disposition.reject, spf_result=AuthResult.fail, dkim_result=AuthResult.fail)

    response = await client.get("/api/dmarc/trend")

    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["total"] == 10
    assert body[0]["dmarc_pass"] == 6
    assert body[0]["rejected"] == 4


async def test_dmarc_posture_no_domains(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    response = await client.get("/api/dmarc/posture")

    assert response.status_code == 200
    body = response.json()
    assert body["compliance_pct"] is None
    assert body["failed_volume"] == 0
    assert body["report_freshness_hours"] is None
    assert body["new_sender_count"] == 0
    assert body["ready_to_enforce_count"] == 0


async def test_dmarc_posture_reports_freshness_and_failed_volume(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, count=3, spf_result=AuthResult.fail, dkim_result=AuthResult.fail)

    response = await client.get(f"/api/dmarc/posture?domain_id={domain.id}")

    assert response.status_code == 200
    body = response.json()
    assert body["failed_volume"] == 3
    assert body["report_freshness_hours"] is not None


async def test_dmarc_posture_compliance_follows_selected_range(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    recent = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=datetime.now(timezone.utc) - timedelta(days=3))
    await _add_aggregate_record(owner_factory, org, domain, recent, count=10, spf_result=AuthResult.pass_, dkim_result=AuthResult.pass_)
    older = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=datetime.now(timezone.utc) - timedelta(days=60))
    await _add_aggregate_record(owner_factory, org, domain, older, count=10, spf_result=AuthResult.fail, dkim_result=AuthResult.fail)

    week = (await client.get("/api/dmarc/posture?days=7")).json()
    quarter = (await client.get("/api/dmarc/posture?days=90")).json()

    assert (week["compliance_pct"], week["failed_volume"]) == (100.0, 0)
    assert (quarter["compliance_pct"], quarter["failed_volume"]) == (50.0, 10)


async def test_dmarc_posture_policies_across_domains_and_for_one(api):
    """Locks in the policy tiles before dmarc_posture moved into a service."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    reject = await _add_domain(owner_factory, org, name="a.example", verification_status=DomainVerificationStatus.verified)
    none_ = await _add_domain(owner_factory, org, name="b.example", verification_status=DomainVerificationStatus.verified)
    for domain, policy in ((reject, "reject"), (none_, "none")):
        report = await _add_aggregate_report(owner_factory, org, domain, policy_p=policy)
        await _add_aggregate_record(owner_factory, org, domain, report, count=5)

    everything = (await client.get("/api/dmarc/posture")).json()
    assert (everything["policy_distribution"], everything["current_policy"]) == ({"reject": 1, "none": 1}, None)
    assert everything["ready_to_enforce_count"] == 0  # 5 messages is below the readiness minimum

    one = (await client.get(f"/api/dmarc/posture?domain_id={none_.id}")).json()
    assert (one["policy_distribution"], one["current_policy"]) == (None, "none")


async def test_dmarc_reports_by_day_groups_and_paginates(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    day1 = datetime.now(timezone.utc) - timedelta(days=3)
    day2 = datetime.now(timezone.utc) - timedelta(days=1)
    report1 = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=day1)
    report2 = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=day2)
    await _add_aggregate_record(owner_factory, org, domain, report1, count=5)
    await _add_aggregate_record(owner_factory, org, domain, report2, count=7, disposition=Disposition.reject)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/by-day")

    assert response.status_code == 200
    body = response.json()
    assert len(body["days"]) == 2
    assert body["days"][0]["message_count"] == 7  # most recent day first
    assert body["has_more"] is False


async def test_dmarc_reports_by_day_filters_by_disposition(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, count=3, disposition=Disposition.none)
    await _add_aggregate_record(owner_factory, org, domain, report, count=2, disposition=Disposition.reject)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/by-day?disposition=reject")

    assert response.status_code == 200
    body = response.json()
    assert len(body["days"]) == 1
    assert body["days"][0]["message_count"] == 2


async def test_dmarc_record_detail_returns_full_record(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain, policy_p="reject")
    record = await _add_aggregate_record(owner_factory, org, domain, report, source_ip="198.51.100.7", count=4)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/records/{record.id}")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == str(record.id)
    assert body["source_ip"] == "198.51.100.7"
    assert body["count"] == 4
    assert body["report"]["policy_p"] == "reject"
    assert body["verdict"]["dmarc_aligned"] is True


async def test_dmarc_record_detail_404_for_unknown_record(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/records/{uuid.uuid4()}")

    assert response.status_code == 404


async def test_dmarc_reports_by_day_keyset_pagination_with_before_id(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    # Create records across two days with small limit to force pagination
    day1 = datetime.now(timezone.utc) - timedelta(days=2)
    day2 = datetime.now(timezone.utc) - timedelta(days=1)
    report1 = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=day1)
    report2 = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=day2)

    # Create multiple records on each day
    record1_day1 = await _add_aggregate_record(owner_factory, org, domain, report1, source_ip="203.0.113.1", count=1)
    record2_day1 = await _add_aggregate_record(owner_factory, org, domain, report1, source_ip="203.0.113.2", count=2)
    record1_day2 = await _add_aggregate_record(owner_factory, org, domain, report2, source_ip="203.0.113.3", count=3)
    record2_day2 = await _add_aggregate_record(owner_factory, org, domain, report2, source_ip="203.0.113.4", count=4)

    # Fetch first page with limit=2 (should get 2 records from day2, the more
    # recent day, since results are ordered date_range_begin desc)
    response1 = await client.get(f"/api/domains/{domain.id}/dmarc/reports/by-day?limit=2")
    assert response1.status_code == 200
    body1 = response1.json()
    assert body1["has_more"] is True
    page1_records = body1["days"][0]["rows"]
    assert len(page1_records) == 2
    first_page_ids = {r["record_id"] for r in page1_records}
    assert first_page_ids == {str(record1_day2.id), str(record2_day2.id)}

    # Fetch second page using last record's ID as before_id cursor
    last_record_id = page1_records[-1]["record_id"]
    response2 = await client.get(f"/api/domains/{domain.id}/dmarc/reports/by-day?limit=2&before_id={last_record_id}")
    assert response2.status_code == 200
    body2 = response2.json()
    page2_records = []
    for day in body2["days"]:
        page2_records.extend(day["rows"])

    # Page 2 should be exactly the two day1 records (not empty, not overlapping
    # page1's day2 records) — the keyset cursor excludes page1 without
    # skipping or duplicating the remaining rows.
    page2_ids = {r["record_id"] for r in page2_records}
    assert len(page2_records) == 2
    assert page2_ids == {str(record1_day1.id), str(record2_day1.id)}
    assert len(first_page_ids & page2_ids) == 0, "Page 2 should not contain records from Page 1"


async def test_dmarc_reports_by_day_date_range_filters_and_total(api):
    """An arbitrary date_from/date_to window (not a day-count preset)
    should narrow both the returned rows AND the `total` count to exactly
    what falls in [date_from 00:00 UTC, date_to+1 00:00 UTC). `total` is
    only populated on the first page (before_id is None) — a later page
    must come back with total: null, same convention as Admin
    Organizations' summary stats."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    now = datetime.now(timezone.utc)

    too_old = now - timedelta(days=30)
    in_range_older = now - timedelta(days=20)
    in_range_newer = now - timedelta(days=15)
    too_recent = now - timedelta(days=3)

    report_old = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=too_old)
    report_a = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=in_range_older)
    report_b = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=in_range_newer)
    report_recent = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=too_recent)

    await _add_aggregate_record(owner_factory, org, domain, report_old, source_ip="203.0.113.1", count=1)
    await _add_aggregate_record(owner_factory, org, domain, report_a, source_ip="203.0.113.2", count=2)
    await _add_aggregate_record(owner_factory, org, domain, report_b, source_ip="203.0.113.3", count=3)
    await _add_aggregate_record(owner_factory, org, domain, report_recent, source_ip="203.0.113.4", count=4)

    # Wide margins around the boundaries (>=2 days each side) so the
    # YYYY-MM-DD truncation _parse_date_range does can't flip an assertion
    # regardless of what time of day this test happens to run at.
    date_from = (now - timedelta(days=22)).strftime("%Y-%m-%d")
    date_to = (now - timedelta(days=13)).strftime("%Y-%m-%d")

    response = await client.get(
        f"/api/domains/{domain.id}/dmarc/reports/by-day?date_from={date_from}&date_to={date_to}&limit=1"
    )
    assert response.status_code == 200
    body = response.json()
    page1_records = [r for day in body["days"] for r in day["rows"]]
    assert len(page1_records) == 1  # limit=1 caps this page…
    assert body["total"] == 2  # …but total reflects the full filtered count

    last_id = page1_records[-1]["record_id"]
    page2 = await client.get(
        f"/api/domains/{domain.id}/dmarc/reports/by-day"
        f"?date_from={date_from}&date_to={date_to}&limit=1&before_id={last_id}"
    )
    assert page2.status_code == 200
    page2_body = page2.json()
    page2_records = [r for day in page2_body["days"] for r in day["rows"]]
    assert len(page2_records) == 1
    assert page2_body["total"] is None  # not recomputed past the first page

    combined_ips = {r["source_ip"] for r in page1_records + page2_records}
    assert combined_ips == {"203.0.113.2", "203.0.113.3"}  # only the in-range records, not too_old/too_recent


async def test_dmarc_reports_by_day_date_to_boundary_is_inclusive_of_whole_day(api):
    """`until` must be computed as `date_to + 1 day` at 00:00 UTC, not
    `date_to` itself — a report exactly AT midnight of date_to must be
    INCLUDED (the whole of date_to is meant to be in range), while a
    report exactly at midnight the day AFTER date_to must be EXCLUDED.
    Unlike the other date-range tests in this file (which deliberately use
    wide margins to avoid this exact edge), this test targets the boundary
    precisely — it would fail if `until` were off by one day in either
    direction (e.g. computed as `date_to` instead of `date_to + 1 day`)."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)

    on_boundary = datetime(2026, 6, 15, 0, 0, 0, tzinfo=timezone.utc)  # exactly date_to's midnight
    past_boundary = datetime(2026, 6, 16, 0, 0, 0, tzinfo=timezone.utc)  # exactly the day after

    report_on = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=on_boundary)
    report_past = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=past_boundary)
    await _add_aggregate_record(owner_factory, org, domain, report_on, source_ip="203.0.113.60", count=3)
    await _add_aggregate_record(owner_factory, org, domain, report_past, source_ip="203.0.113.61", count=9)

    response = await client.get(
        f"/api/domains/{domain.id}/dmarc/reports/by-day?date_from=2026-05-01&date_to=2026-06-15"
    )

    assert response.status_code == 200
    body = response.json()
    all_ips = {r["source_ip"] for day in body["days"] for r in day["rows"]}
    assert all_ips == {"203.0.113.60"}  # the day-after report must be excluded
    assert body["total"] == 1


async def test_dmarc_reports_by_day_malformed_date_params_are_ignored(api):
    """A malformed date_from/date_to must be treated as absent rather than
    erroring — locking in _parse_date_range's defensive fallback against a
    regression that turns it into a 422/500. Covers both failure modes:
    a string that doesn't even match the YYYY-MM-DD regex ("not-a-date"),
    and one that matches the regex shape but isn't a real calendar date
    ("2026-13-40", month 13 / day 40)."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, count=4)

    response = await client.get(
        f"/api/domains/{domain.id}/dmarc/reports/by-day?date_from=not-a-date&date_to=2026-13-40"
    )

    assert response.status_code == 200
    body = response.json()
    all_records = [r for day in body["days"] for r in day["rows"]]
    assert len(all_records) == 1  # both malformed values fell back to "absent", so nothing is filtered out
    assert body["total"] == 1


async def test_dmarc_record_detail_404_for_different_domain(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    # Create two domains in same org
    domain_a = await _add_domain(owner_factory, org, name="example-a.com")
    domain_b = await _add_domain(owner_factory, org, name="example-b.com")

    # Create a report and record under domain A
    report_a = await _add_aggregate_report(owner_factory, org, domain_a)
    record_a = await _add_aggregate_record(owner_factory, org, domain_a, report_a, source_ip="203.0.113.10", count=5)

    # Try to access domain A's record via domain B's endpoint (should 404)
    response = await client.get(f"/api/domains/{domain_b.id}/dmarc/records/{record_a.id}")

    assert response.status_code == 404


async def test_dmarc_reports_summary_totals_and_top_failing(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10", count=8, spf_result=AuthResult.pass_, dkim_result=AuthResult.pass_)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="198.51.100.20", count=2, disposition=Disposition.reject, spf_result=AuthResult.fail, dkim_result=AuthResult.fail)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/summary")

    assert response.status_code == 200
    body = response.json()
    assert body["total_messages"] == 10
    assert body["total_reports"] == 1
    assert body["dmarc_pass_pct"] == 80.0
    assert body["top_failing_source"]["source_ip"] == "198.51.100.20"
    assert body["top_failing_source"]["failed_count"] == 2


async def test_dmarc_reports_summary_no_top_failing_when_all_pass(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, count=5, spf_result=AuthResult.pass_, dkim_result=AuthResult.pass_)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/summary")

    assert response.status_code == 200
    assert response.json()["top_failing_source"] is None


async def test_dmarc_reports_grouped_by_disposition(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, count=6, disposition=Disposition.none)
    await _add_aggregate_record(owner_factory, org, domain, report, count=4, disposition=Disposition.reject)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/grouped?by=disposition")

    assert response.status_code == 200
    body = response.json()
    assert body[0]["key"] == "none"
    assert body[0]["message_count"] == 6
    assert body[1]["key"] == "reject"
    assert body[1]["message_count"] == 4


async def test_dmarc_reports_grouped_by_source(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    report = await _add_aggregate_report(owner_factory, org, domain)
    await _add_aggregate_record(owner_factory, org, domain, report, source_ip="203.0.113.10", count=3)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/reports/grouped?by=source")

    assert response.status_code == 200
    body = response.json()
    assert body[0]["key"] == "203.0.113.10"
    assert body[0]["label"] == "203.0.113.10"  # ip_fallback identity


async def test_dmarc_reports_grouped_respects_date_range(api):
    """Regression test: /reports/grouped must actually narrow its results
    when date_from/date_to are set, not just silently accept (and ignore)
    them. Two source IPs each get one record; one record's report falls
    inside the requested window, the other falls well outside it in both
    directions — grouped-by-source must surface only the in-range IP, and
    its message_count must reflect only that record (not both)."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    now = datetime.now(timezone.utc)

    too_old = now - timedelta(days=30)
    in_range = now - timedelta(days=15)
    too_recent = now - timedelta(days=3)

    report_old = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=too_old)
    report_in_range = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=in_range)
    report_recent = await _add_aggregate_report(owner_factory, org, domain, date_range_begin=too_recent)

    await _add_aggregate_record(owner_factory, org, domain, report_old, source_ip="203.0.113.1", count=9)
    await _add_aggregate_record(owner_factory, org, domain, report_in_range, source_ip="203.0.113.2", count=5)
    await _add_aggregate_record(owner_factory, org, domain, report_recent, source_ip="203.0.113.3", count=7)

    # Wide margins (>=2 days) around both boundaries so the YYYY-MM-DD
    # truncation _parse_date_range does can't flip an assertion regardless
    # of what time of day this test happens to run at.
    date_from = (now - timedelta(days=20)).strftime("%Y-%m-%d")
    date_to = (now - timedelta(days=10)).strftime("%Y-%m-%d")

    # Sanity check: without the date filter, all three sources show up.
    unfiltered = await client.get(f"/api/domains/{domain.id}/dmarc/reports/grouped?by=source")
    assert unfiltered.status_code == 200
    assert {row["key"] for row in unfiltered.json()} == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}

    response = await client.get(
        f"/api/domains/{domain.id}/dmarc/reports/grouped?by=source&date_from={date_from}&date_to={date_to}"
    )

    assert response.status_code == 200
    body = response.json()
    assert {row["key"] for row in body} == {"203.0.113.2"}
    assert body[0]["message_count"] == 5


async def test_unmatched_reports_lists_only_domainless_reports(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)
    await _add_aggregate_report(owner_factory, org, domain, org_name="matched-reporter.com")
    await _add_aggregate_report(owner_factory, org, None, org_name="unmatched-reporter.com")

    response = await client.get("/api/dmarc/unmatched")

    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["org_name"] == "unmatched-reporter.com"


async def test_detected_domains_surfaces_unregistered_header_from(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    report = await _add_aggregate_report(owner_factory, org, None, org_name="reporter.com")
    await _add_aggregate_record(owner_factory, org, None, report, header_from="spoofed.example", count=15)

    response = await client.get("/api/dmarc/detected-domains")

    assert response.status_code == 200
    body = response.json()
    names = {item["name"] for item in body}
    assert "spoofed.example" in names
    entry = next(item for item in body if item["name"] == "spoofed.example")
    assert entry["message_volume"] == 15
    assert entry["relationship"] == "apex"


async def test_detected_domains_flags_subdomain_of_registered(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    parent = await _add_domain(owner_factory, org, name="example.com")
    report = await _add_aggregate_report(owner_factory, org, None, org_name="reporter.com")
    await _add_aggregate_record(owner_factory, org, None, report, header_from="mail.example.com", count=5)

    response = await client.get("/api/dmarc/detected-domains")

    assert response.status_code == 200
    entry = next(item for item in response.json() if item["name"] == "mail.example.com")
    assert entry["relationship"] == "subdomain_of_registered"
    assert entry["suggested_parent_id"] == str(parent.id)


async def test_detected_domains_flags_subdomain_of_detected(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    report = await _add_aggregate_report(owner_factory, org, None, org_name="reporter.com")
    await _add_aggregate_record(
        owner_factory, org, None, report, header_from="detected-parent.example", count=5, source_ip="203.0.113.30"
    )
    await _add_aggregate_record(
        owner_factory, org, None, report, header_from="sub.detected-parent.example", count=2, source_ip="203.0.113.31"
    )

    response = await client.get("/api/dmarc/detected-domains")

    assert response.status_code == 200
    entry = next(item for item in response.json() if item["name"] == "sub.detected-parent.example")
    assert entry["relationship"] == "subdomain_of_detected"
    assert entry["suggested_parent_name"] == "detected-parent.example"


async def test_dismiss_detected_domain_removes_it_and_is_idempotent(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    report = await _add_aggregate_report(owner_factory, org, None, org_name="reporter.com")
    await _add_aggregate_record(owner_factory, org, None, report, header_from="lookalike.example", count=3)

    dismiss_response = await client.post("/api/dmarc/detected-domains/lookalike.example/dismiss")
    assert dismiss_response.status_code == 204

    after = await client.get("/api/dmarc/detected-domains")
    assert "lookalike.example" not in {item["name"] for item in after.json()}

    repeat_dismiss = await client.post("/api/dmarc/detected-domains/lookalike.example/dismiss")
    assert repeat_dismiss.status_code == 204  # idempotent, not a 409/500


async def test_dmarc_policy_builder_insufficient_data_recommends_monitor_only(api, monkeypatch):
    from app.services.dns_checks.dmarc_record import DnsLookupError

    async def _raise_lookup_error(domain_name: str):
        raise DnsLookupError("no resolver in test env")

    monkeypatch.setattr("app.routers.dmarc_reports.fetch_current_dmarc_record", _raise_lookup_error)

    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)

    response = await client.get(f"/api/domains/{domain.id}/dmarc/policy-builder")

    assert response.status_code == 200
    body = response.json()
    assert body["current_record_lookup_error"] is True
    assert body["recommendation"]["policy"] == "none"


async def test_dmarc_policy_builder_shows_the_policy_a_subdomain_gets_from_a_parent_outside_the_org(api, monkeypatch):
    """gtest.example.com sits in its own organization without example.com:
    with no record of its own it is covered by example.com's p=reject, and
    the builder must say so instead of treating it as unprotected."""
    from app.services.dns_checks.dmarc_record import DmarcRecordInfo

    async def _fetch(domain_name: str):
        if domain_name == "example.com":
            return DmarcRecordInfo(raw="v=DMARC1; p=reject; rua=mailto:r@example.com", tags={"p": "reject", "rua": "mailto:r@example.com"})
        return None

    monkeypatch.setattr("app.routers.dmarc_reports.fetch_current_dmarc_record", _fetch)
    monkeypatch.setattr("app.services.dns_checks.dmarc_record.fetch_current_dmarc_record", _fetch)

    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, name="gtest.example.com", verification_status=DomainVerificationStatus.verified)

    body = (await client.get(f"/api/domains/{domain.id}/dmarc/policy-builder")).json()

    assert body["inherited_policy"] == {"from_domain": "example.com", "policy": "reject", "tag": "p", "rua": ["r@example.com"]}
    assert body["recommendation"]["policy"] == "none"
    assert "covered by example.com's p=reject" in body["recommendation"]["reasoning"]


async def test_detected_subdomains_get_their_top_level_parent_whatever_the_case(api):
    """Regression: a detected "Shop.Example.com" (report generators don't
    always lower-case) didn't match the registered example.com, so "Add"
    created it as a root domain, pending verification. A deeper subdomain
    must get the top-level domain as parent (domains nest one level), and a
    registered name never shows as detected."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    parent = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    async with owner_factory() as db:
        db.add(Domain(organization_id=org.id, name=f"web02.{parent.name}", parent_domain_id=parent.id,
                      verification_status=DomainVerificationStatus.verified))
        await db.commit()
    for header_from in ("Shop.Example.com", f"x.web02.{parent.name}", parent.name.upper()):
        report = await _add_aggregate_report(owner_factory, org, None, org_name="reporter.com")
        await _add_aggregate_record(owner_factory, org, None, report, header_from=header_from, count=3)

    detected = {d["name"]: d for d in (await client.get("/api/dmarc/detected-domains")).json()}

    assert parent.name not in detected
    for name in ("shop.example.com", f"x.web02.{parent.name}"):
        assert detected[name]["suggested_parent_id"] == str(parent.id), name
        added = (await client.post("/api/domains", json={"name": name, "parent_domain_id": detected[name]["suggested_parent_id"]})).json()
        assert (added["parent_domain_id"], added["verification_status"]) == (str(parent.id), "verified")


async def test_a_sender_never_seen_for_the_domain_cant_be_reviewed(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    domain = await _add_domain(owner_factory, org)
    await login_as(client, owner_factory, user)

    response = await client.patch(
        f"/api/domains/{domain.id}/dmarc/sender-inventory/mail.other-company.example", json={"status": "blocked"}
    )
    assert response.status_code == 404
