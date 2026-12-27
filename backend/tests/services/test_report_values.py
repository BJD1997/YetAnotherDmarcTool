"""Values in reports are the sender's choice: what's stored and read stays
in the shapes the app expects."""

import uuid
from datetime import datetime, timedelta, timezone

from app.models.domain import Domain
from app.models.enums import TlsRptPolicyType
from app.models.tls_rpt import TlsRptReport
from app.repositories.dmarc_reports import latest_published_policy_for_domain, tls_rpt_session_totals_for_domain
from app.repositories.source_identification import get_cached_identities
from app.services.dmarc_narrative import dkim_narratives, spf_narratives
from app.services.ingestion import clean_values as clean
from app.services.notifications import refresh

from tests.conftest import login_as, seed_org_and_user
from tests.routers.test_dmarc_reports import _add_aggregate_report


def test_policy_values():
    assert [clean.policy(v) for v in ("Reject", " none ", "quarantine", "REJECT;", None, 3)] == [
        "reject", "none", "quarantine", None, None, None,
    ]


def test_counts_stay_in_range():
    assert [clean.count(v) for v in (5, -3, 2**40, "12", "x", None)] == [5, 0, clean.MAX_COUNT, 12, 0, 0]


def test_auth_results_keep_text_and_dns_name_selectors():
    cleaned = clean.auth_results({
        "dkim": [
            {"domain": "example.com", "selector": "s1", "result": "pass"},
            {"domain": ["x"], "selector": "a" * 64, "result": {"y": 1}},
            "not an entry",
        ],
        "spf": {"not": "a list"},
    })
    assert cleaned == {"dkim": [
        {"domain": "example.com", "selector": "s1", "result": "pass"},
        {"domain": None, "selector": None, "result": None},
    ]}
    assert clean.auth_results(["junk"]) == {}


def test_narratives_survive_odd_values():
    odd = {"dkim": [{"domain": 1, "selector": [], "result": None}], "spf": [{"domain": {}, "scope": 5}]}
    assert dkim_narratives(odd, "example.com") and spf_narratives(odd, "203.0.113.1", "example.com")


async def test_huge_tls_counts_add_up_without_overflow(api):
    _client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name="example.com")
        db.add(domain)
        await db.flush()
        for i in range(2):
            db.add(TlsRptReport(
                organization_id=org.id, domain_id=domain.id, org_name=f"r{i}", date_range_begin=now,
                date_range_end=now + timedelta(days=1), policy_type=TlsRptPolicyType.sts, policy_domain="example.com",
                policy_string={}, summary_success_count=clean.MAX_COUNT, summary_failure_count=clean.MAX_COUNT,
                source_message_id=str(uuid.uuid4()), received_at=now, created_at=now,
            ))
        await db.commit()
        success, failure, _details = await tls_rpt_session_totals_for_domain(db, domain.id, now - timedelta(days=1))
    assert success + failure == 4 * clean.MAX_COUNT


async def test_a_subdomains_own_report_is_not_the_parents_policy(api):
    _client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name="example.com")
        db.add(domain)
        await db.commit()
    report = await _add_aggregate_report(owner_factory, org, domain)
    async with owner_factory() as db:
        row = await db.get(type(report), report.id)
        row.policy_published_domain, row.policy_p = "shop.example.com", "reject"
        await db.commit()
        assert await latest_published_policy_for_domain(db, domain.id) is None


async def test_the_ip_cache_takes_any_number_of_addresses(api):
    _client, owner_factory = api
    ips = [f"10.{i // 65536}.{i // 256 % 256}.{i % 256}" for i in range(40_000)] + ["not an ip"]
    async with owner_factory() as db:
        assert await get_cached_identities(db, ips) == {}


async def test_open_notifications_are_capped(api, monkeypatch):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    monkeypatch.setattr(refresh, "MAX_OPEN_NOTIFICATIONS", 3)

    async def _items(_db, _org_id):
        return [{"name": f"n{i}.example", "message_volume": 1, "relationship": "apex"} for i in range(10)]

    async def _none(_db, _org_id):
        return []

    monkeypatch.setattr(refresh, "detected_domain_items", _items)
    monkeypatch.setattr(refresh, "new_selectors", _none)
    async with owner_factory() as db:
        created, _ = await refresh.refresh_org_notifications(db, org.id)
        await db.commit()
    assert created == 3

    await login_as(client, owner_factory, user)
    assert (await client.get("/api/notifications/count")).json() == {"open": 3}
