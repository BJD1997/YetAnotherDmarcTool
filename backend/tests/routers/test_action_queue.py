import uuid
from datetime import datetime, timedelta, timezone

import pytest_asyncio

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.enums import (
    AuthResult, CheckStatus, CheckType, ConsentStatus, Disposition, DomainVerificationStatus, SyncStatus, UserRole,
)
from app.models.mailbox_connection import MailboxConnection

from tests.conftest import login_as, seed_org_and_user


@pytest_asyncio.fixture(autouse=True)
async def _fast_ip_fallback(monkeypatch):
    """Same idiom as test_dmarc_reports.py's fixture of the same name: every
    source_ip here resolves via identify_many, which does a real reverse-DNS
    lookup unless patched — see that file for the full rationale."""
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


async def _add_sender(
    owner_factory,
    org,
    domain,
    *,
    source_ip: str,
    count: int,
    disposition: Disposition = Disposition.none,
    dkim_result: AuthResult = AuthResult.pass_,
    spf_result: AuthResult = AuthResult.pass_,
    days_ago: int = 1,
    org_name: str = "google.com",
    policy_p: str = "quarantine",
) -> None:
    """Seeds one DMARC report + record from `source_ip`, enough for
    service_breakdown/service_breakdown_multi to surface it as a sender —
    same minimal shape as test_dmarc_reports.py's fixtures, but collapsed
    into one call since these tests only need a single record per sender."""
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        report = DmarcAggregateReport(
            organization_id=org.id,
            domain_id=domain.id,
            report_id=str(uuid.uuid4()),
            org_name=org_name,
            date_range_begin=now - timedelta(days=days_ago),
            date_range_end=now - timedelta(days=days_ago - 1),
            policy_published_domain=domain.name,
            policy_p=policy_p,
            received_at=now,
        )
        db.add(report)
        await db.flush()
        record = DmarcAggregateRecord(
            organization_id=org.id,
            report_id=report.id,
            domain_id=domain.id,
            source_ip=source_ip,
            count=count,
            disposition=disposition,
            dkim_result=dkim_result,
            spf_result=spf_result,
            header_from=domain.name,
            auth_results={},
            created_at=now,
        )
        db.add(record)
        await db.commit()


async def test_action_queue_empty_org(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    assert response.json() == []


async def _connect_mailbox(owner_factory, org, *, connected_days_ago: int) -> None:
    now = datetime.now(timezone.utc)
    async with owner_factory() as db:
        db.add(
            MailboxConnection(
                organization_id=org.id, mailbox_address="reports@example.com", consent_status=ConsentStatus.granted,
                consent_granted_at=now - timedelta(days=connected_days_ago), last_sync_at=now,
                last_sync_status=SyncStatus.success,
            )
        )
        await db.commit()


async def test_a_new_mailbox_isnt_reported_as_stopped(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    await _connect_mailbox(owner_factory, org, connected_days_ago=1)

    titles = [i["title"] for i in (await client.get("/api/action-queue")).json()]
    assert not any("no reports in" in t for t in titles)


async def test_a_mailbox_without_reports_for_long_is_reported(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    await _connect_mailbox(owner_factory, org, connected_days_ago=30)

    titles = [i["title"] for i in (await client.get("/api/action-queue")).json()]
    assert any("no reports in" in t for t in titles)


async def test_action_queue_scoped_to_one_domain(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name="example.com")
        db.add(domain)
        await db.flush()
        await db.refresh(domain)
        await db.commit()
    await login_as(client, owner_factory, user)

    response = await client.get("/api/action-queue", params={"domain_id": str(domain.id)})

    assert response.status_code == 200


async def test_action_queue_unknown_domain_404s(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    response = await client.get("/api/action-queue", params={"domain_id": "00000000-0000-0000-0000-000000000000"})

    assert response.status_code == 404


async def test_action_queue_flags_unreviewed_senders_across_multiple_domains(api):
    """Regression coverage for the N+1 fix: unknown_sender_above_threshold
    used to be driven by a per-domain service_breakdown call inside the
    router's loop; now it's driven by service_breakdown_multi's batched
    result, keyed back out per domain. This proves that re-keying didn't
    lose or cross-wire any domain's data."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain_a = await _add_domain(owner_factory, org, name="a.example.com", verification_status=DomainVerificationStatus.verified)
    domain_b = await _add_domain(owner_factory, org, name="b.example.com", verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain_a, source_ip="203.0.113.10", count=60)
    await _add_sender(owner_factory, org, domain_b, source_ip="203.0.113.20", count=75)

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    unreviewed = {i["domain_id"]: i for i in response.json() if "unreviewed sender" in i["title"]}
    assert set(unreviewed.keys()) == {str(domain_a.id), str(domain_b.id)}
    assert "60" in unreviewed[str(domain_a.id)]["title"]
    assert "75" in unreviewed[str(domain_b.id)]["title"]


async def test_action_queue_items_link_to_their_specific_subject_not_the_domain_page(api):
    """Regression coverage for the "everything links to the general domain
    page" finding: an unreviewed-sender item must deep-link to that exact
    sender on the Senders tab, not just /domains/{id}."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.10", count=60)

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    item = next(i for i in response.json() if "unreviewed sender" in i["title"])
    assert item["link_path"] == f"/domains/{domain.id}/senders?highlight=203.0.113.10"


async def test_action_queue_low_compliance_cites_the_worst_check_finding_as_evidence(api):
    """Regression coverage for the "generic Fixes message" finding: a
    low-compliance item must cite the actual DNS check finding driving the
    score down (e.g. a specific SPF failure reason), not just the generic
    "Open DNS/authentication checks" hint alone."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await login_as(client, owner_factory, user)

    # Mostly-failing traffic pushes the dmarc_pass_rate factor low, and the
    # failing SPF check pushes the spf factor to 0 — between them the score
    # drops below LOW_COMPLIANCE_SERIOUS_BELOW (70%).
    await _add_sender(
        owner_factory,
        org,
        domain,
        source_ip="203.0.113.50",
        count=100,
        disposition=Disposition.reject,
        dkim_result=AuthResult.fail,
        spf_result=AuthResult.fail,
    )
    async with owner_factory() as db:
        db.add(
            DnsCheckResult(
                organization_id=org.id,
                domain_id=domain.id,
                check_type=CheckType.spf,
                status=CheckStatus.fail,
                summary="Too many DNS lookups in SPF record (12/10) — senders may see a permerror",
                details={},
                checked_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    item = next(i for i in response.json() if "compliance" in i["title"])
    assert item["evidence"] == "Too many DNS lookups in SPF record (12/10) — senders may see a permerror"
    assert item["link_path"] == f"/domains/{domain.id}/dns"


async def test_action_queue_batches_service_breakdown_across_domains(api, monkeypatch):
    """The router should call service_breakdown_multi once for the whole
    request, not once per domain — this is the actual N+1 fix; the
    previous test only proves the output is still correct, not that the
    query count improved."""
    import app.routers.action_queue as action_queue_module

    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain_a = await _add_domain(owner_factory, org, name="a.example.com", verification_status=DomainVerificationStatus.verified)
    domain_b = await _add_domain(owner_factory, org, name="b.example.com", verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain_a, source_ip="203.0.113.10", count=60)
    await _add_sender(owner_factory, org, domain_b, source_ip="203.0.113.20", count=75)

    calls = []
    real_service_breakdown_multi = action_queue_module.service_breakdown_multi

    async def _spy(db, domain_ids, **kwargs):
        calls.append(list(domain_ids))
        return await real_service_breakdown_multi(db, domain_ids, **kwargs)

    monkeypatch.setattr(action_queue_module, "service_breakdown_multi", _spy)

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    assert len(calls) == 1
    assert set(calls[0]) == {domain_a.id, domain_b.id}


async def test_action_queue_fetches_reviewed_labels_once_per_domain(api, monkeypatch):
    """unknown_sender_above_threshold and likely_spoofed_sender used to each
    independently call reviewed_service_labels, double-querying it per
    domain. The router now fetches it once per domain and shares it."""
    import app.routers.action_queue as action_queue_module

    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)
    domain_a = await _add_domain(owner_factory, org, name="a.example.com", verification_status=DomainVerificationStatus.verified)
    domain_b = await _add_domain(owner_factory, org, name="b.example.com", verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain_a, source_ip="203.0.113.10", count=60)
    await _add_sender(owner_factory, org, domain_b, source_ip="203.0.113.20", count=75)

    calls = []
    real_reviewed_service_labels = action_queue_module.reviewed_service_labels

    async def _spy(db, domain_id):
        calls.append(domain_id)
        return await real_reviewed_service_labels(db, domain_id)

    monkeypatch.setattr(action_queue_module, "reviewed_service_labels", _spy)

    response = await client.get("/api/action-queue")

    assert response.status_code == 200
    assert sorted(calls) == sorted([domain_a.id, domain_b.id])


async def test_action_queue_not_ready_to_tighten_names_the_domain_and_blocker(api):
    """Regression: this used to be one org-wide "N domains could tighten
    policy" item linking to the general Domains page, which said neither
    which domain nor what was in the way."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.60", count=49)
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.61", count=40,
        dkim_result=AuthResult.fail, spf_result=AuthResult.fail,
    )

    items = (await client.get("/api/action-queue")).json()

    item = next(i for i in items if "not ready" in i["title"])
    assert item["title"] == "example.com: not ready for p=reject yet"
    assert item["action_hint"].startswith("55.1% pass rate, needs 98%")
    assert item["link_path"] == f"/domains/{domain.id}/dns?open=policy-builder"
    assert not any("could tighten" in i["title"] for i in items)


async def test_action_queue_not_ready_to_tighten_on_low_volume(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.70", count=10)

    items = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()

    item = next(i for i in items if "not ready" in i["title"])
    assert "10 of 50" in item["action_hint"]


async def test_failing_sender_gets_one_item_not_two(api):
    """Regression: a domain whose failures come from one misaligned sender
    showed two items, "N failing messages (x%)" and "sender: y% SPF / z% DKIM",
    over different windows (90 days vs all time) and with different links.
    Now one item names the sender, carries its alignment and links to it."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.80", count=100)
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.81", count=100,
        disposition=Disposition.reject, dkim_result=AuthResult.fail, spf_result=AuthResult.fail,
    )
    # Only seen 120 days ago: outside the 90-day window, so no item of its own.
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.82", count=100,
        dkim_result=AuthResult.fail, spf_result=AuthResult.fail, days_ago=120,
    )

    items = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()

    about_failing_sender = [i for i in items if "203.0.113.81" in i["title"] or "203.0.113.81" in (i["link_path"] or "")]
    assert len(about_failing_sender) == 1
    [item] = about_failing_sender
    assert "100 failing messages (50.0%)" in item["title"]
    assert "0.0% SPF / 0.0% DKIM" in item["action_hint"]
    assert item["link_path"] == f"/domains/{domain.id}/senders?highlight=203.0.113.81"
    assert not any("203.0.113.82" in i["title"] for i in items)


async def test_failing_count_follows_the_org_rating_window(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.90", count=100, days_ago=2)
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.91", count=100,
        dkim_result=AuthResult.fail, spf_result=AuthResult.fail, days_ago=45,
    )

    def failing(items):
        return [i for i in items if "failing messages" in i["title"]]

    at_90 = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()
    assert len(failing(at_90)) == 1

    assert (await client.patch("/api/organizations/current", json={"name": "Org", "rating_window_days": 30})).status_code == 200
    at_30 = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()
    assert failing(at_30) == []


async def _store_trend(owner_factory, org, domain, state: str, recent: float, baseline: float) -> None:
    from app.models.domain_trend import DomainTrend

    async with owner_factory() as db:
        db.add(
            DomainTrend(
                domain_id=domain.id, organization_id=org.id, state=state, recent_pass_pct=recent,
                baseline_pass_pct=baseline, recent_messages=500, baseline_messages=2000, days_below=4,
                days_above=0, computed_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()


async def test_trending_down_adds_an_item(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _store_trend(owner_factory, org, domain, "down", 91.2, 99.1)

    items = (await client.get("/api/action-queue")).json()

    [item] = [i for i in items if "pass rate down" in i["title"]]
    assert item["title"] == "example.com: pass rate down from 99.1% to 91.2% this week"
    assert item["severity"] == "serious"
    assert item["link_path"] == f"/domains/{domain.id}/senders"


async def test_stable_trend_adds_nothing(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _store_trend(owner_factory, org, domain, "stable", 99.0, 99.1)

    assert not any("pass rate" in i["title"] for i in (await client.get("/api/action-queue")).json())


async def test_trend_endpoint_is_org_scoped(api):
    client, owner_factory = api
    from app.models.enums import OrganizationStatus
    from app.models.organization import Organization

    org, user = await seed_org_and_user(owner_factory, role=UserRole.member)
    async with owner_factory() as db:
        other_org = Organization(name="Other Org", status=OrganizationStatus.active)
        db.add(other_org)
        await db.commit()
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    other = await _add_domain(owner_factory, other_org, name="other.example", verification_status=DomainVerificationStatus.verified)
    await _store_trend(owner_factory, org, domain, "down", 91.2, 99.1)
    await login_as(client, owner_factory, user)

    body = (await client.get(f"/api/domains/{domain.id}/trend")).json()
    assert (body["state"], body["recent_pass_pct"], body["baseline_pass_pct"]) == ("down", 91.2, 99.1)
    assert (await client.get(f"/api/domains/{other.id}/trend")).status_code == 404


async def test_unverified_domain_shows_no_senders_yet(api):
    """Senders (and the Action queue's sender items) wait until the domain is
    verified, like its grade and DNS checks already do."""
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org)  # pending verification
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.95", count=100,
        disposition=Disposition.reject, dkim_result=AuthResult.fail, spf_result=AuthResult.fail,
    )

    assert (await client.get(f"/api/domains/{domain.id}/dmarc/sender-inventory")).json() == []
    assert (await client.get("/api/dmarc/sender-inventory", params={"domain_ids": [str(domain.id)]})).json() == {}
    items = (await client.get("/api/action-queue")).json()
    assert not any("203.0.113.95" in (i["title"] + (i["link_path"] or "")) for i in items)
    assert not any("failing messages" in i["title"] for i in items)


async def test_messages_needed_follows_the_org_setting_and_the_domain_override(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.95", count=20, policy_p="none")

    async def policy_titles():
        items = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()
        return [(i["title"], i["action_hint"]) for i in items if "p=quarantine" in i["title"]]

    assert (await policy_titles())[0][1].startswith("20 of 50 messages in the last 90 days")

    assert (await client.patch("/api/organizations/current", json={"name": "Org", "min_messages_to_enforce": 10})).status_code == 200
    assert (await policy_titles())[0][0] == "example.com: ready for p=quarantine"

    response = await client.patch(f"/api/domains/{domain.id}", json={"min_messages_to_enforce": 25})
    assert response.json()["min_messages_to_enforce"] == 25
    assert (await policy_titles())[0][1].startswith("20 of 25 messages in the last 90 days")
    builder = (await client.get(f"/api/domains/{domain.id}/dmarc/policy-builder")).json()
    assert builder["min_messages"] == {"value": 25, "total": 20, "domain_override": 25, "organization_default": 10}

    await client.patch(f"/api/domains/{domain.id}", json={"min_messages_to_enforce": None})
    assert (await policy_titles())[0][0] == "example.com: ready for p=quarantine"
    assert (await client.patch(f"/api/domains/{domain.id}", json={"min_messages_to_enforce": 30})).status_code == 422


async def _fixes_and_builder(client, domain) -> tuple[dict, dict]:
    items = (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()
    fix = next(i for i in items if "ready for p=" in i["title"])
    builder = (await client.get(f"/api/domains/{domain.id}/dmarc/policy-builder")).json()
    return fix, builder["recommendation"]


async def test_quiet_domain_with_steady_reports_is_ready_in_fixes_and_builder(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    for day in range(1, 7):
        await _add_sender(owner_factory, org, domain, source_ip="203.0.113.150", count=2, days_ago=day, policy_p="none")

    fix, rec = await _fixes_and_builder(client, domain)
    assert fix["title"] == "example.com: not ready for p=quarantine yet"
    assert fix["action_hint"].startswith(
        "12 of 50 messages in the last 90 days, or for a quiet domain: reports on 6 of 7 days, 1 of 2 receivers"
    )
    assert rec["policy"] == "none"
    assert "reports on 6 of 7 days, 1 of 2 receivers" in rec["reasoning"]

    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.150", count=1, days_ago=7,
        org_name="Outlook.com", policy_p="none",
    )

    fix, rec = await _fixes_and_builder(client, domain)
    assert fix["title"] == "example.com: ready for p=quarantine"
    assert fix["action_hint"].startswith("100.0% pass rate over 13 msgs on 7 days from 2 receivers")
    assert rec["policy"] == "quarantine"
    assert "Quiet but steady: 13 messages on 7 days from 2 receivers" in rec["reasoning"]


async def test_quiet_domain_waits_while_a_sender_never_passes(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(
        owner_factory, org, verification_status=DomainVerificationStatus.verified, min_messages_to_enforce=100
    )
    for day in range(1, 8):
        await _add_sender(
            owner_factory, org, domain, source_ip=f"203.0.113.{160 + day}", count=8, days_ago=day,
            org_name="google.com" if day % 2 else "outlook.com", policy_p="none",
        )
    await _add_sender(
        owner_factory, org, domain, source_ip="203.0.113.170", count=1, policy_p="none",
        dkim_result=AuthResult.fail, spf_result=AuthResult.fail,
    )

    fix, rec = await _fixes_and_builder(client, domain)
    assert fix["title"] == "example.com: not ready for p=quarantine yet"
    assert fix["action_hint"].startswith('Sender "203.0.113.170" has no messages passing DMARC')
    assert rec["policy"] == "none"
    assert rec["blocked"] is True
    assert "203.0.113.170" in rec["blocking_reason"]


async def test_fixes_waits_for_quarantine_to_settle_like_the_builder(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    for day in range(1, 4):
        await _add_sender(owner_factory, org, domain, source_ip=f"203.0.113.{180 + day}", count=20, days_ago=day)

    fix, rec = await _fixes_and_builder(client, domain)
    assert fix["title"] == "example.com: not ready for p=reject yet"
    assert fix["action_hint"].startswith("p=quarantine for 3 of 14 days")
    assert rec["policy"] == "quarantine"
    assert "only been stable for 3 day(s)" in rec["reasoning"]


async def test_unreviewed_sender_holds_back_fixes_like_the_builder(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(owner_factory, org, verification_status=DomainVerificationStatus.verified)
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.190", count=80, policy_p="none")

    fix, rec = await _fixes_and_builder(client, domain)
    assert fix["title"] == "example.com: not ready for p=quarantine yet"
    assert fix["action_hint"].startswith('80 messages from unreviewed sender "203.0.113.190"')
    assert rec["blocked"] is True
    assert "203.0.113.190" in rec["blocking_reason"]


async def test_domain_without_mail_only_gets_the_lock_down_item(api, monkeypatch):
    from app.models.enums import DomainMailProfile
    from app.services.action_queue import rules

    async def _no_record(name):
        return None

    monkeypatch.setattr(rules, "fetch_current_dmarc_record", _no_record)
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)
    domain = await _add_domain(
        owner_factory, org, verification_status=DomainVerificationStatus.verified, mail_profile=DomainMailProfile.parked
    )
    await _add_sender(owner_factory, org, domain, source_ip="203.0.113.195", count=3, policy_p="none")

    titles = [i["title"] for i in (await client.get("/api/action-queue", params={"domain_id": str(domain.id)})).json()]
    assert "example.com: marked not used for mail but not locked to p=reject" in titles
    assert not any("ready for p=" in t for t in titles)
