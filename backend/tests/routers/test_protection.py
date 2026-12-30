import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text

from app.config import settings
from app.models.domain import Domain
from app.models.enums import AuthMethod, ProtectionMode, UserRole, UserStatus
from app.models.msp_log import MspEvent
from app.models.organization import Organization
from app.models.protection import PolicyChange
from app.models.user import User
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import login_as, login_as_platform_admin, seed_org_and_user

CONNECTIONS = "/api/dns-connections"
CURRENT = "/api/organizations/current"
TOKEN = "cf-secret-token-123"
CLOUDFLARE = {"provider": "cloudflare", "zone_name": "example.nl", "credential": TOKEN}


@pytest.fixture(autouse=True)
def _fernet_key(monkeypatch):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def _domain(owner_factory, org, name="shop.example.nl", **fields):
    async with owner_factory() as db:
        domain = Domain(organization_id=org.id, name=name, **fields)
        db.add(domain)
        await db.commit()
        return domain


async def _switch_on(owner_factory, org):
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).dns_changes_enabled = True
        await db.commit()


async def _mode(owner_factory, domain):
    async with owner_factory() as db:
        return (await db.get(Domain, domain.id)).protection_mode.value


async def _signed_in(api, role=UserRole.org_admin):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory, role=role)
    await login_as(client, owner_factory, user)
    return client, owner_factory, org, user


async def test_connecting_listing_and_removing_a_dns_provider(api):
    client, owner_factory, org, user = await _signed_in(api)
    assert (await client.get(CONNECTIONS)).json() == []

    saved = await client.put(CONNECTIONS, json={**CLOUDFLARE, "zone_name": " Example.NL. "})
    assert saved.status_code == 200
    assert saved.json()["zone_name"] == "example.nl" and saved.json()["provider"] == "cloudflare"
    again = await client.put(CONNECTIONS, json={**CLOUDFLARE, "zone_ref": "zone-1"})
    assert again.json()["id"] == saved.json()["id"] and again.json()["zone_ref"] == "zone-1"

    listed = await client.get(CONNECTIONS)
    assert [c["zone_name"] for c in listed.json()] == ["example.nl"]
    for response in (saved, again, listed):
        assert TOKEN not in response.text and "credential" not in response.text
    async with owner_factory() as db:
        stored, created_by = (await db.execute(text("SELECT credential, created_by FROM dns_connections"))).one()
    assert TOKEN not in stored and created_by == user.id

    assert (await client.delete(f"{CONNECTIONS}/{saved.json()['id']}")).status_code == 204
    assert (await client.delete(f"{CONNECTIONS}/{saved.json()['id']}")).status_code == 404
    assert (await client.get(CONNECTIONS)).json() == []


@pytest.mark.parametrize(
    "body",
    [
        {**CLOUDFLARE, "provider": "route53"},
        {**CLOUDFLARE, "zone_name": "not a zone"},
        {**CLOUDFLARE, "credential": "  "},
        {"provider": "cloudflare", "zone_name": "example.nl"},
    ],
)
async def test_a_dns_connection_that_makes_no_sense_is_refused(api, body):
    client, *_ = await _signed_in(api)
    refused = await client.put(CONNECTIONS, json=body)
    assert refused.status_code == 422 and TOKEN not in refused.text


async def test_members_cant_see_or_change_dns_connections(api):
    client, *_ = await _signed_in(api, role=UserRole.member)
    assert (await client.get(CONNECTIONS)).status_code == 403
    assert (await client.put(CONNECTIONS, json=CLOUDFLARE)).status_code == 403
    assert (await client.delete(f"{CONNECTIONS}/{uuid.uuid4()}")).status_code == 403


async def test_an_org_admin_cant_switch_dns_changes_on(api):
    client, owner_factory, org, _ = await _signed_in(api)
    assert (await client.get(CURRENT)).json()["dns_changes_enabled"] is False
    changed = await client.patch(CURRENT, json={"name": "Test Org", "dns_changes_enabled": True})
    assert changed.status_code == 200 and changed.json()["dns_changes_enabled"] is False
    assert (await client.patch(f"/api/admin/organizations/{org.id}", json={"dns_changes_enabled": True})).status_code in (401, 403)
    async with owner_factory() as db:
        assert (await db.get(Organization, org.id)).dns_changes_enabled is False


async def _delegated(owner_factory, domain, status="ok"):
    async with owner_factory() as db:
        (await db.get(Domain, domain.id)).hosted_dmarc_status = status
        await db.commit()


async def test_live_needs_the_switch_and_the_hosted_record(api):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    url = f"/api/domains/{domain.id}"
    assert (await client.get("/api/domains")).json()[0]["protection_mode"] == "off"

    shadow = await client.patch(url, json={"protection_mode": "shadow"})
    assert shadow.status_code == 200 and shadow.json()["protection_mode"] == "shadow"

    refused = await client.patch(url, json={"protection_mode": "live"})
    assert refused.status_code == 409
    assert refused.json()["detail"] == "DNS changes are not switched on for this organization."

    await _switch_on(owner_factory, org)
    refused = await client.patch(url, json={"protection_mode": "live"})
    assert refused.status_code == 409 and refused.json()["detail"] == "Create the CNAME for _dmarc first. See Hosted record on this page."

    # A DNS connection doesn't count, and neither does a CNAME that isn't right.
    await client.put(CONNECTIONS, json=CLOUDFLARE)
    await _delegated(owner_factory, domain, "wrong_target")
    assert (await client.patch(url, json={"protection_mode": "live"})).status_code == 409
    assert await _mode(owner_factory, domain) == "shadow"

    await _delegated(owner_factory, domain)
    live = await client.patch(url, json={"protection_mode": "live"})
    assert live.status_code == 200 and live.json()["protection_mode"] == "live"
    assert (await client.patch(url, json={"notes": "x"})).json()["protection_mode"] == "live"
    assert (await client.patch(url, json={"protection_mode": "paused"})).status_code == 422


async def test_members_cant_change_the_mode(api):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _domain(owner_factory, org)
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "shadow"})).status_code == 403


async def test_the_platform_admin_switches_dns_changes_on_and_off(api):
    client, owner_factory = api
    org, _ = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        other = Organization(name="Other")
        db.add(other)
        await db.commit()
    live = await _domain(owner_factory, org, "live.nl", protection_mode=ProtectionMode.live)
    shadow = await _domain(owner_factory, org, "shadow.nl", protection_mode=ProtectionMode.shadow)
    off = await _domain(owner_factory, org, "off.nl")
    others = await _domain(owner_factory, other, "live.nl", protection_mode=ProtectionMode.live)
    await login_as_platform_admin(client, owner_factory)
    url = f"/api/admin/organizations/{org.id}"

    on = await client.patch(url, json={"dns_changes_enabled": True})
    assert on.status_code == 200 and on.json()["dns_changes_enabled"] is True
    assert await _mode(owner_factory, live) == "live"
    # Another change leaves it alone.
    assert (await client.patch(url, json={"name": "Renamed"})).json()["dns_changes_enabled"] is True
    listed = (await client.get("/api/admin/organizations")).json()
    assert {o["name"]: o["dns_changes_enabled"] for o in listed["organizations"]} == {"Renamed": True, "Other": False}

    turned_off = await client.patch(url, json={"dns_changes_enabled": False})
    assert turned_off.status_code == 200 and turned_off.json()["dns_changes_enabled"] is False
    assert [await _mode(owner_factory, d) for d in (live, shadow, off)] == ["shadow", "shadow", "off"]
    assert await _mode(owner_factory, others) == "live"


async def _changes(owner_factory, domain, count):
    async with owner_factory() as db:
        for i in range(count):
            db.add(PolicyChange(
                organization_id=domain.organization_id, domain_id=domain.id, kind="step_up", mode="shadow",
                status="proposed", old_record=None, new_record=f"v=DMARC1; p=none; pct={i}", old_policy=None,
                new_policy="none", reasons=[f"reason {i}"], actor="engine",
                created_at=text(f"now() - interval '{count - i} hours'"),
            ))
        await db.commit()


async def test_the_change_history_of_a_domain(api):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _domain(owner_factory, org)
    url = f"/api/domains/{domain.id}/protection/changes"
    assert (await client.get(url)).json() == {"changes": [], "has_more": False}

    await _changes(owner_factory, domain, 3)
    first = (await client.get(url, params={"limit": 2})).json()
    assert [c["reasons"] for c in first["changes"]] == [["reason 2"], ["reason 1"]] and first["has_more"]
    newest = first["changes"][0]
    assert (newest["kind"], newest["mode"], newest["status"], newest["actor"]) == ("step_up", "shadow", "proposed", "engine")
    assert newest["old_record"] is None and newest["applied_at"] is None and newest["error"] is None
    rest = (await client.get(url, params={"limit": 2, "before_id": first["changes"][-1]["id"]})).json()
    assert [c["reasons"] for c in rest["changes"]] == [["reason 0"]] and not rest["has_more"]


async def test_another_organizations_rows_stay_out_of_reach(api):
    client, owner_factory, org, _ = await _signed_in(api)
    async with owner_factory() as db:
        other = Organization(name="Other", dns_changes_enabled=True)
        db.add(other)
        await db.flush()
        admin = User(
            organization_id=other.id, email="admin@other.example", role=UserRole.org_admin,
            status=UserStatus.active, auth_method=AuthMethod.local,
        )
        db.add(admin)
        await db.commit()
    mine = await _domain(owner_factory, org)
    await _changes(owner_factory, mine, 1)
    connection = (await client.put(CONNECTIONS, json=CLOUDFLARE)).json()

    await login_as(client, owner_factory, admin)
    theirs = await _domain(owner_factory, other)
    assert (await client.get(CONNECTIONS)).json() == []
    assert (await client.delete(f"{CONNECTIONS}/{connection['id']}")).status_code == 404
    assert (await client.get(f"/api/domains/{mine.id}/protection/changes")).status_code == 404
    # The first organization's connection for the same zone doesn't count here.
    refused = await client.patch(f"/api/domains/{theirs.id}", json={"protection_mode": "live"})
    assert refused.status_code == 409 and refused.json()["detail"] == "Create the CNAME for _dmarc first. See Hosted record on this page."
    # The same zone can be connected once per organization.
    assert (await client.put(CONNECTIONS, json=CLOUDFLARE)).json()["id"] != connection["id"]


@pytest.fixture
async def visit(api, monkeypatch):
    """Signs MSP staff in at a customer; returns (client, owner_factory, customer, open_as)."""
    monkeypatch.setattr(settings, "msp_mode", True)
    client, owner_factory = api
    async with owner_factory() as db:
        operator = Organization(name="Our MSP", is_operator=True)
        customer = Organization(name="Bakery", msp_access="always")
        db.add_all([operator, customer])
        await db.commit()

    async def open_as(msp_role):
        async with owner_factory() as db:
            user = User(
                organization_id=operator.id, email=f"{uuid.uuid4().hex[:8]}@example.com",
                role=UserRole.org_admin if msp_role == "admin" else UserRole.member,
                status=UserStatus.active, auth_method=AuthMethod.local,
                msp_role=None if msp_role == "admin" else msp_role,
            )
            db.add(user)
            await db.commit()
        await login_as(client, owner_factory, user)
        assert (await client.post(f"/api/msp/customers/{customer.id}/open")).status_code == 204
        return user

    return client, owner_factory, customer, open_as


async def test_the_msps_admin_manages_dns_connections_and_it_is_logged(visit):
    client, owner_factory, customer, open_as = visit
    await open_as("admin")
    saved = await client.put(CONNECTIONS, json=CLOUDFLARE)
    assert saved.status_code == 200
    assert (await client.get(CONNECTIONS)).status_code == 200
    assert (await client.delete(f"{CONNECTIONS}/{saved.json()['id']}")).status_code == 204
    async with owner_factory() as db:
        events = (await db.execute(select(MspEvent).order_by(MspEvent.created_at))).scalars().all()
        assert (await db.execute(text("SELECT count(*) FROM dns_connections"))).scalar_one() == 0
    logged = [(e.kind, e.action, e.result) for e in events if e.kind != "access"]
    assert logged == [
        ("change", "Connected a DNS provider", "ok"),
        ("view", "Protection", "ok"),
        ("change", "Removed a DNS provider", "ok"),
    ]
    # Which fields, never the token.
    assert all(TOKEN not in f"{e.subject}{e.details}" for e in events)


async def test_an_engineer_sets_the_mode_but_not_the_dns_connection(visit):
    client, owner_factory, customer, open_as = visit
    domain = await _domain(owner_factory, customer)
    await open_as("engineer")
    assert (await client.put(CONNECTIONS, json=CLOUDFLARE)).status_code == 403
    assert (await client.delete(f"{CONNECTIONS}/{uuid.uuid4()}")).status_code == 403
    assert (await client.get(CONNECTIONS)).status_code == 200
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "shadow"})).status_code == 200
    refused = await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "live"})
    assert refused.status_code == 409
    # Not theirs to switch on either.
    current = await client.patch(CURRENT, json={"name": "Bakery", "dns_changes_enabled": True})
    assert current.json()["dns_changes_enabled"] is False
    async with owner_factory() as db:
        results = [e.result for e in (await db.execute(select(MspEvent).where(MspEvent.action == "Connected a DNS provider"))).scalars()]
    assert results == ["refused"]


async def test_a_viewer_reads_the_history_and_changes_nothing(visit):
    client, owner_factory, customer, open_as = visit
    domain = await _domain(owner_factory, customer)
    await open_as("viewer")
    assert (await client.get(f"/api/domains/{domain.id}/protection/changes")).status_code == 200
    assert (await client.get(CONNECTIONS)).status_code == 403
    assert (await client.put(CONNECTIONS, json=CLOUDFLARE)).status_code == 403
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "shadow"})).status_code == 403


@pytest.fixture
def published(monkeypatch):
    """No DNS: the domain's record is what the test says."""
    from app.routers import protection as router_module
    from app.services.protection.service import Published
    from app.services.source_identification import service_identifier

    async def _none(ip):
        return None

    def use(raw, lookup_failed=False):
        async def _published(name):
            return Published(raw, lookup_failed)

        monkeypatch.setattr(router_module, "fetch_published", _published)

    monkeypatch.setattr(service_identifier, "resolve_ptr", _none)
    use("v=DMARC1; p=none; rua=mailto:dmarc@example.nl")
    return use


async def _mail(owner_factory, domain, *, count=20, passes=True, policy="none", days_ago=1):
    from tests.services.protection.dbdata import add_report, add_row, new_ip

    async with owner_factory() as db:
        report = await add_report(db, domain, policy=policy, days_ago=days_ago)
        add_row(db, report, new_ip(), count=count, dkim=passes)
        await db.commit()


async def test_protection_of_a_domain(api, published):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _domain(owner_factory, org, protection_mode=ProtectionMode.shadow)
    await _mail(owner_factory, domain, count=20)
    await _mail(owner_factory, domain, count=3, passes=False)

    response = await client.get(f"/api/domains/{domain.id}/protection")
    assert response.status_code == 200
    out = response.json()
    assert set(out) == {
        "domain", "today", "window_days", "current_policy", "policy_since", "counts", "senders", "policies",
        "decision", "mode", "dns_changes_enabled", "has_dns_connection", "published_record", "proposed_record",
        "computed_at", "delegation", "hosted_configured", "policy_source", "latest_change", "can_apply", "cannot_apply_reason", "can_step_back", "reviews",
        "new_senders", "attention",
    }
    # The engine's memory is stored, not sent.
    assert out["new_senders"] == [] and out["attention"] == []
    assert set(out["decision"]) == {"action", "policy", "reasons", "expected_loss", "loss_senders"}
    assert all("baseline_rate" in sender for sender in out["senders"])
    async with owner_factory() as db:
        stored = (await db.execute(text("SELECT result FROM protection_analyses"))).scalar_one()
    assert stored["memory"]["version"] == 2 and stored["memory"]["senders"]
    assert (out["domain"], out["mode"], out["current_policy"], out["window_days"]) == ("shop.example.nl", "shadow", "none", 90)
    assert out["dns_changes_enabled"] is False and out["has_dns_connection"] is False
    assert out["published_record"] == {
        "raw": "v=DMARC1; p=none; rua=mailto:dmarc@example.nl", "lookup_failed": False, "hosted_empty": False,
    }
    assert sum(s["volume"] for s in out["senders"]) == 23
    assert set(out["policies"]) == {"quarantine", "reject"}
    assert out["decision"]["action"] in ("hold", "step_up") and out["decision"]["reasons"]
    if out["decision"]["action"] == "hold":
        assert out["proposed_record"] is None
    if out["decision"]["action"] == "hold":
        assert (await client.get(f"/api/domains/{domain.id}/protection/changes")).json()["changes"] == []


async def test_the_record_in_dns_decides_the_current_policy(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain, policy="none")
    url = f"/api/domains/{domain.id}/protection"

    published("v=DMARC1; p=reject")
    out = (await client.get(url)).json()
    assert (out["current_policy"], out["policy_since"], out["decision"]["action"]) == ("reject", None, "hold")

    # The stored analysis is served until somebody asks for a new one.
    published(None, lookup_failed=True)
    assert (await client.get(url)).json()["current_policy"] == "reject"
    out = (await client.post(f"{url}/refresh")).json()
    assert out["current_policy"] == "none" and out["policy_since"] is not None
    assert out["published_record"] == {"raw": None, "lookup_failed": True, "hosted_empty": False} and out["proposed_record"] is None

    await _switch_on(owner_factory, org)
    await client.put(CONNECTIONS, json=CLOUDFLARE)
    out = (await client.get(url)).json()
    assert out["dns_changes_enabled"] is True and out["has_dns_connection"] is True


async def test_recent_reports_say_the_policy_when_dns_shows_no_record(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain, policy="quarantine", days_ago=2)
    url = f"/api/domains/{domain.id}/protection"

    published(None)
    out = (await client.get(url)).json()
    assert (out["current_policy"], out["policy_source"]) == ("quarantine", "reports")
    assert out["policy_since"] is not None
    assert out["published_record"] == {"raw": None, "lookup_failed": False, "hosted_empty": False}

    # The same when the lookup fails.
    published(None, lookup_failed=True)
    out = (await client.post(f"{url}/refresh")).json()
    assert (out["current_policy"], out["policy_source"]) == ("quarantine", "reports")

    # A record in DNS wins.
    published("v=DMARC1; p=none")
    out = (await client.post(f"{url}/refresh")).json()
    assert (out["current_policy"], out["policy_source"], out["policy_since"]) == ("none", "dns", None)


async def test_old_reports_dont_say_the_policy_when_dns_shows_no_record(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain, policy="quarantine", days_ago=9)
    url = f"/api/domains/{domain.id}/protection"

    published(None)
    out = (await client.get(url)).json()
    assert (out["current_policy"], out["policy_source"], out["policy_since"]) == (None, None, None)

    # A failed lookup says nothing about the record: the last report is all there is.
    published(None, lookup_failed=True)
    out = (await client.post(f"{url}/refresh")).json()
    assert (out["current_policy"], out["policy_source"]) == ("quarantine", "reports")


async def test_protection_of_another_organizations_domain(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    async with owner_factory() as db:
        other = Organization(name="Other")
        db.add(other)
        await db.commit()
    mine = await _domain(owner_factory, org)
    theirs = await _domain(owner_factory, other)
    await _mail(owner_factory, mine, count=5)
    await _mail(owner_factory, theirs, count=900)

    assert (await client.get(f"/api/domains/{theirs.id}/protection")).status_code == 404
    out = (await client.get(f"/api/domains/{mine.id}/protection")).json()
    assert sum(s["volume"] for s in out["senders"]) == 5


async def test_a_visitor_looking_at_protection_is_logged(visit, published):
    client, owner_factory, customer, open_as = visit
    domain = await _domain(owner_factory, customer)
    await open_as("viewer")
    assert (await client.get(f"/api/domains/{domain.id}/protection")).status_code == 200
    async with owner_factory() as db:
        views = (await db.execute(select(MspEvent).where(MspEvent.kind == "view"))).scalars().all()
    assert [(e.action, e.subject, e.result) for e in views] == [("Protection", "shop.example.nl", "ok")]


# --- stored analysis, reviews, the hosted record, applying and stepping back ---

from datetime import datetime, timedelta, timezone  # noqa: E402

from app.services.protection import service  # noqa: E402
from app.services.protection.types import Decision  # noqa: E402
from tests.services.protection.fakedns import dns  # noqa: E402, F401

NONE = "v=DMARC1; p=none; rua=mailto:dmarc@example.nl"
QUARANTINE = "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.nl"
NAME = "shop.example.nl"


@pytest.fixture
def hosted(dns, monkeypatch):
    """No DNS and no Cloudflare; the engine says: step up to quarantine."""
    import dataclasses

    from app.routers import protection as router_module

    real = service.analyse
    step_up = Decision("step_up", "quarantine", ("Every known sender passes.",))
    monkeypatch.setattr(service, "analyse", lambda **kw: dataclasses.replace(real(**kw), decision=step_up))
    monkeypatch.setattr(router_module, "fetch_published", dns.fetch_published)
    dns.shown[NAME] = NONE
    return dns


async def _ready(owner_factory, org, mode=ProtectionMode.shadow, **fields):
    """A verified domain with mail, DNS changes on, _dmarc pointed at the hosted record."""
    await _switch_on(owner_factory, org)
    domain = await _domain(owner_factory, org, protection_mode=mode, hosted_dmarc_status="ok", **fields)
    await _mail(owner_factory, domain)
    return domain


async def _rows(owner_factory):
    async with owner_factory() as db:
        return (await db.execute(select(PolicyChange).order_by(PolicyChange.created_at, PolicyChange.id))).scalars().all()


async def test_a_page_load_uses_the_stored_analysis(api, published, monkeypatch):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain)
    url = f"/api/domains/{domain.id}/protection"
    first = (await client.get(url)).json()
    assert first["computed_at"]

    def _never(**kwargs):
        raise AssertionError("the engine ran")

    real = service.analyse
    monkeypatch.setattr(service, "analyse", _never)
    again = await client.get(url)
    assert again.status_code == 200 and again.json()["computed_at"] == first["computed_at"]
    assert again.json()["senders"] == first["senders"]
    # Asking for a new one is for admins.
    assert (await client.post(f"{url}/refresh")).status_code == 403

    # Older than a day: worked out again.
    monkeypatch.setattr(service, "analyse", real)
    async with owner_factory() as db:
        await db.execute(text("UPDATE protection_analyses SET computed_at = now() - interval '25 hours'"))
        await db.commit()
    assert (await client.get(url)).json()["computed_at"] > first["computed_at"]


async def test_refresh_and_the_organizations_window(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain)
    url = f"/api/domains/{domain.id}/protection"
    first = (await client.get(url)).json()
    assert first["window_days"] == 90
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).rating_window_days = 30
        await db.commit()
    fresh = await client.post(f"{url}/refresh")
    assert fresh.status_code == 200
    assert fresh.json()["window_days"] == 30 and fresh.json()["computed_at"] > first["computed_at"]
    assert (await client.get(url)).json()["computed_at"] == fresh.json()["computed_at"]


async def test_reviewing_a_sender_by_its_key(api, published):
    client, owner_factory, org, user = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain, count=30, passes=False)
    url = f"/api/domains/{domain.id}/protection"
    before = (await client.get(url)).json()
    [sender] = before["senders"]
    assert before["reviews"] == {} and sender["verdict"] != "misconfigured"

    approved = await client.put(f"{url}/reviews", json={"sender_key": sender["key"], "status": "approved"})
    assert approved.status_code == 200
    out = approved.json()
    assert out["reviews"] == {sender["key"]: "approved"} and out["computed_at"] > before["computed_at"]
    assert out["senders"][0]["verdict"] == "misconfigured"
    async with owner_factory() as db:
        assert (await db.execute(text("SELECT reviewed_by, status FROM protection_reviews"))).one() == (user.id, "approved")

    blocked = (await client.put(f"{url}/reviews", json={"sender_key": sender["key"], "status": "blocked"})).json()
    assert blocked["reviews"] == {sender["key"]: "blocked"} and blocked["senders"][0]["verdict"] == "forged"
    cleared = (await client.put(f"{url}/reviews", json={"sender_key": sender["key"], "status": None})).json()
    assert cleared["reviews"] == {} and (await client.get(url)).json()["reviews"] == {}

    assert (await client.put(f"{url}/reviews", json={"sender_key": sender["key"], "status": "ignored"})).status_code == 422
    assert (await client.put(f"{url}/reviews", json={"sender_key": "", "status": "approved"})).status_code == 422
    assert (await client.put(f"/api/domains/{uuid.uuid4()}/protection/reviews", json={"sender_key": "x", "status": "approved"})).status_code == 404


async def test_approving_the_part_of_a_service_that_isnt_set_up(api, published):
    from tests.services.protection.dbdata import add_report, add_row, new_ip

    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    sendgrid = {"spf": [{"domain": "sendgrid.net", "scope": "mfrom", "result": "pass"}]}
    async with owner_factory() as db:
        ip = new_ip()
        for days_ago in (1, 2, 3):
            add_row(db, await add_report(db, domain, days_ago=days_ago), ip, count=30, auth=sendgrid)
        await db.commit()
    url = f"/api/domains/{domain.id}/protection"
    [sender] = (await client.get(url)).json()["senders"]
    assert sender["key"] == "svc:sendgrid/other" and sender["name"] == f"SendGrid (not set up for {domain.name})"
    assert any("confirm it is yours" in reason for reason in sender["reasons"]) and sender["fix"].startswith("If you send")

    out = (await client.put(f"{url}/reviews", json={"sender_key": sender["key"], "status": "approved"})).json()
    [sender] = out["senders"]
    assert out["reviews"] == {"svc:sendgrid/other": "approved"}
    assert sender["verdict"] == "misconfigured" and sender["reasons"][0] == "You approved this sender."
    assert sender["fix"].startswith("In SendGrid, turn on DKIM signing")
    assert "memory" not in out


async def test_members_change_nothing_about_protection(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _ready(owner_factory, org)
    url = f"/api/domains/{domain.id}/protection"
    change = (await client.get(url)).json()["latest_change"]
    assert (await client.put(f"{url}/reviews", json={"sender_key": "x", "status": "approved"})).status_code == 403
    assert (await client.post(f"{url}/delegation/check")).status_code == 403
    assert (await client.post(f"{url}/changes/{change['id']}/apply")).status_code == 403
    assert (await client.post(f"{url}/step-back")).status_code == 403
    assert (await client.post(f"{url}/refresh")).status_code == 403
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "off"})).status_code == 403
    assert hosted.writes == [] and hosted.checks == []
    # The analysis is theirs to read.
    out = (await client.get(url)).json()
    assert out["senders"] and out["decision"]["action"] == "step_up" and out["proposed_record"] == QUARANTINE
    assert (out["can_apply"], out["cannot_apply_reason"], out["can_step_back"]) == (False, "Only an admin can change DNS.", False)
    assert (await client.get(f"{url}/changes")).json()["changes"][0]["id"] == change["id"]


async def test_the_proposal_for_the_current_decision_is_there_on_a_page_load(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org, protection_mode=ProtectionMode.shadow)
    await _mail(owner_factory, domain)
    url = f"/api/domains/{domain.id}/protection"

    out = (await client.get(url)).json()
    change = out["latest_change"]
    assert (change["kind"], change["status"], change["mode"]) == ("step_up", "proposed", "shadow")
    assert (change["old_record"], change["new_record"]) == (NONE, QUARANTINE) == (NONE, out["proposed_record"])
    assert (out["can_apply"], out["cannot_apply_reason"]) == (False, "DNS changes are not switched on for this organization.")
    assert out["delegation"] == {
        "status": None, "target": f"{NAME}._dmarc.dmarc.operator.example", "checked_at": None, "detail": None,
        "instruction": out["delegation"]["instruction"],
        # Step 1 on the page: this record goes to the hosted record first.
        "copy_record": NONE, "copy_first": False, "copy_note": None, "copied": False,
    }
    assert "CNAME" in out["delegation"]["instruction"]
    # Not again on the next look.
    assert (await client.get(url)).json()["latest_change"]["id"] == change["id"]
    assert len(await _rows(owner_factory)) == 1

    # Refused while the switch is off, and nothing is written.
    refused = await client.post(f"{url}/changes/{change['id']}/apply")
    assert refused.status_code == 409 and "not switched on" in refused.json()["detail"]
    assert (await client.post(f"{url}/step-back")).status_code == 409
    assert hosted.writes == [] and [c.status for c in await _rows(owner_factory)] == ["proposed"]

    await _switch_on(owner_factory, org)
    out = (await client.get(url)).json()
    assert (out["can_apply"], out["cannot_apply_reason"]) == (False, "Create the CNAME for _dmarc first. See Hosted record on this page.")


async def test_a_first_record_always_has_a_report_address(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org, protection_mode=ProtectionMode.shadow)
    await _mail(owner_factory, domain)
    hosted.shown[NAME] = None
    hosted.status[NAME] = "missing"
    url = f"/api/domains/{domain.id}/protection"

    # No report address: no record is proposed.
    out = (await client.get(url)).json()
    assert out["decision"] == {
        "action": "hold", "policy": "none",
        "reasons": ["Set a report address first. A record without one would end the reports."],
        "expected_loss": out["decision"]["expected_loss"], "loss_senders": [],
    }
    assert out["proposed_record"] is None and out["latest_change"] is None and await _rows(owner_factory) == []

    async with owner_factory() as db:
        (await db.get(Domain, domain.id)).hosted_report_address = "abc+reports@hosted.example"
        await db.commit()
    out = (await client.post(f"{url}/refresh")).json()
    assert out["decision"]["action"] == "step_up"
    assert out["proposed_record"] == "v=DMARC1; p=quarantine; rua=mailto:abc+reports@hosted.example"


async def test_a_record_with_pct_is_kept_as_it_is_and_not_copied(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    await _switch_on(owner_factory, org)
    domain = await _domain(owner_factory, org, protection_mode=ProtectionMode.shadow)
    await _mail(owner_factory, domain)
    hosted.shown[NAME] = "v=DMARC1; p=none; pct=50; rua=mailto:dmarc@example.nl; fo=1"
    hosted.status[NAME] = "not_delegated"
    url = f"/api/domains/{domain.id}/protection"
    remove = (
        f"The record at _dmarc.{NAME} has pct=, which a hosted record cannot hold. "
        f"Remove pct= from that record in the DNS of {NAME} first."
    )

    # Only p= changes.
    out = (await client.get(url)).json()
    assert out["proposed_record"] == "v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.nl; fo=1"
    assert (out["can_apply"], out["cannot_apply_reason"]) == (False, remove)
    assert out["delegation"]["detail"] == f"{remove} Don't create the CNAME yet."

    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["prepared"] is False and hosted.prepared == [NAME] and hosted.writes == []
    assert out["delegation"]["detail"] == f"{remove} Don't create the CNAME yet."

    # Without pct= the record is copied.
    hosted.shown[NAME] = NONE
    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["prepared"] is True
    assert out["delegation"]["detail"] == "The current record was copied to the hosted record. You can create the CNAME now."
    out = (await client.post(f"{url}/refresh")).json()
    assert out["delegation"]["detail"] is None
    assert out["cannot_apply_reason"] == "Create the CNAME for _dmarc first. See Hosted record on this page."


async def test_the_page_is_told_when_the_server_has_no_hosted_record_settings(api, hosted, monkeypatch):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _ready(owner_factory, org)
    url = f"/api/domains/{domain.id}/protection"
    out = (await client.get(url)).json()
    assert (out["hosted_configured"], out["can_apply"]) == (True, True)

    monkeypatch.setattr(settings, "cloudflare_api_token", None)
    out = (await client.get(url)).json()
    assert out["hosted_configured"] is False
    assert (out["can_apply"], out["cannot_apply_reason"]) == (False, "Hosted records are not set up on this server.")


async def test_with_protection_off_a_look_proposes_nothing(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain)
    out = (await client.get(f"/api/domains/{domain.id}/protection")).json()
    assert out["decision"]["action"] == "step_up" and out["latest_change"] is None and out["can_apply"] is False
    assert await _rows(owner_factory) == []


async def test_checking_the_hosted_record(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org, protection_mode=ProtectionMode.shadow)
    await _mail(owner_factory, domain)
    url = f"/api/domains/{domain.id}/protection"
    hosted.status[NAME] = "not_delegated"

    # Switch off: checked, not copied.
    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["status"] == "not_delegated" and out["delegation"]["prepared"] is False
    assert "not switched on" in out["delegation"]["detail"] and hosted.prepared == []
    assert out["senders"] and out["decision"]

    await _switch_on(owner_factory, org)
    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["prepared"] is True and hosted.prepared == [NAME]
    assert out["delegation"]["target"] == f"{NAME}._dmarc.dmarc.operator.example" and out["delegation"]["instruction"]
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "live"})).status_code == 409

    hosted.status[NAME] = "ok"
    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["status"] == "ok" and out["delegation"]["checked_at"] and out["can_apply"] is True
    assert (await client.get(url)).json()["delegation"]["status"] == "ok"
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "live"})).status_code == 200
    assert hosted.writes == []


async def test_applying_a_change_and_stepping_back_by_hand(api, hosted):
    client, owner_factory, org, user = await _signed_in(api)
    domain = await _ready(owner_factory, org)
    url = f"/api/domains/{domain.id}/protection"
    out = (await client.get(url)).json()
    assert out["can_apply"] is True and out["cannot_apply_reason"] is None and out["can_step_back"] is False

    applied = await client.post(f"{url}/changes/{out['latest_change']['id']}/apply")
    assert applied.status_code == 200
    change = applied.json()
    assert (change["status"], change["mode"], change["actor"]) == ("verified", "live", str(user.id))
    assert change["applied_at"] and change["verified_at"] and change["error"] is None
    assert hosted.writes == [(NAME, QUARANTINE)]
    # A second time there is nothing to apply.
    assert (await client.post(f"{url}/changes/{change['id']}/apply")).status_code == 409
    assert (await client.post(f"{url}/changes/{uuid.uuid4()}/apply")).status_code == 404

    out = (await client.get(url)).json()
    assert (out["current_policy"], out["decision"]["action"]) == ("quarantine", "hold")
    assert out["latest_change"]["id"] == change["id"] and out["can_apply"] is False and out["can_step_back"] is True
    bell = (await client.get("/api/notifications")).json()
    assert [(n["kind"], n["title"], n["link_path"]) for n in bell if not n["resolved_at"]] == [
        ("policy_changed", f"{NAME} now publishes p=quarantine", f"/domains/{domain.id}/protection")
    ]

    back = await client.post(f"{url}/step-back")
    assert back.status_code == 200
    out = back.json()
    assert (out["change"]["kind"], out["change"]["status"], out["change"]["new_record"]) == ("step_back", "verified", NONE)
    assert out["latest_change"]["id"] == out["change"]["id"] and out["current_policy"] == "none"
    assert out["decision"]["action"] == "hold" and out["decision"]["reasons"][0].startswith("Stepped back to p=none")
    assert out["can_step_back"] is False and hosted.writes[-1] == (NAME, NONE)
    assert [c.status for c in await _rows(owner_factory)] == ["rolled_back", "verified"]
    assert (await client.post(f"{url}/step-back")).status_code == 409
    history = (await client.get(f"{url}/changes")).json()["changes"]
    assert [(c["kind"], c["status"], c["actor"]) for c in history] == [
        ("step_back", "verified", str(user.id)), ("step_up", "rolled_back", str(user.id)),
    ]


async def test_a_change_that_fails_comes_back_with_its_error(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _ready(owner_factory, org)
    url = f"/api/domains/{domain.id}/protection"
    change = (await client.get(url)).json()["latest_change"]

    hosted.write_status = "failed"
    failed = (await client.post(f"{url}/changes/{change['id']}/apply")).json()
    assert (failed["status"], failed["error"], failed["applied_at"]) == ("failed", "Cloudflare said no.", None)
    # The same step is proposed again and can be tried again.
    out = (await client.get(url)).json()
    assert out["latest_change"]["id"] != change["id"] and out["can_apply"] is True

    hosted.write_status = "written"
    hosted.shown[NAME] = "v=DMARC1; p=none"
    outside = (await client.post(f"{url}/changes/{out['latest_change']['id']}/apply")).json()
    assert (outside["status"], outside["error"]) == ("failed", "The record was changed outside YADT.")
    assert hosted.writes == [(NAME, QUARANTINE)]  # the failed one only
    # The next look starts from the record as it is now.
    out = (await client.get(url)).json()
    assert out["published_record"]["raw"] == "v=DMARC1; p=none"
    assert out["latest_change"]["new_record"] == "v=DMARC1; p=quarantine" and out["can_apply"] is True


async def test_another_organizations_change_cant_be_applied(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    async with owner_factory() as db:
        other = Organization(name="Other", dns_changes_enabled=True)
        db.add(other)
        await db.commit()
    mine = await _ready(owner_factory, org)
    theirs = await _ready(owner_factory, other, name="other.example.nl")
    async with owner_factory() as db:
        db.add(PolicyChange(
            organization_id=other.id, domain_id=theirs.id, kind="step_up", mode="shadow", status="proposed",
            old_record=NONE, new_record=QUARANTINE, old_policy="none", new_policy="quarantine", reasons=[], actor="engine",
        ))
        await db.commit()
    [their_change] = await _rows(owner_factory)
    assert (await client.post(f"/api/domains/{theirs.id}/protection/changes/{their_change.id}/apply")).status_code == 404
    assert (await client.post(f"/api/domains/{mine.id}/protection/changes/{their_change.id}/apply")).status_code == 404
    for path in ("step-back", "delegation/check", "refresh"):
        assert (await client.post(f"/api/domains/{theirs.id}/protection/{path}")).status_code == 404
    assert hosted.writes == [] and hosted.checks == []
    assert [c.status for c in await _rows(owner_factory)] == ["proposed"]


async def test_an_engineer_reviews_and_checks_but_only_the_msps_admin_changes_dns(visit, hosted):
    client, owner_factory, customer, open_as = visit
    domain = await _ready(owner_factory, customer)
    url = f"/api/domains/{domain.id}/protection"

    await open_as("engineer")
    out = (await client.get(url)).json()
    change = out["latest_change"]
    assert (out["can_apply"], out["cannot_apply_reason"]) == (False, "Only an admin of your provider can change DNS.")
    key = out["senders"][0]["key"]
    assert (await client.put(f"{url}/reviews", json={"sender_key": key, "status": "approved"})).status_code == 200
    assert (await client.post(f"{url}/refresh")).status_code == 200
    assert (await client.post(f"{url}/delegation/check")).status_code == 200
    assert (await client.post(f"{url}/changes/{change['id']}/apply")).status_code == 403
    assert (await client.post(f"{url}/step-back")).status_code == 403
    assert hosted.writes == []

    await open_as("viewer")
    assert (await client.get(url)).status_code == 200
    assert (await client.post(f"{url}/refresh")).status_code == 403
    assert (await client.put(f"{url}/reviews", json={"sender_key": key, "status": None})).status_code == 403

    await open_as("admin")
    out = (await client.get(url)).json()
    assert (out["can_apply"], out["can_step_back"]) == (True, False)
    applied = await client.post(f"{url}/changes/{out['latest_change']['id']}/apply")
    assert applied.status_code == 200 and applied.json()["status"] == "verified"
    assert (await client.get(url)).json()["can_step_back"] is True
    # The engineer still reads and reviews, and is offered no step back.
    await open_as("engineer")
    out = (await client.get(url)).json()
    assert out["senders"] and (out["can_apply"], out["can_step_back"]) == (False, False)
    await open_as("viewer")
    out = (await client.get(url)).json()
    assert out["senders"] and (out["can_apply"], out["can_step_back"]) == (False, False)
    await open_as("admin")
    assert (await client.post(f"{url}/step-back")).status_code == 200
    assert [record for _, record in hosted.writes] == [QUARANTINE, NONE]

    async with owner_factory() as db:
        events = (await db.execute(select(MspEvent).where(MspEvent.kind == "change").order_by(MspEvent.created_at))).scalars().all()
        reviewed_by = (await db.execute(text("SELECT reviewed_by FROM protection_reviews"))).scalar_one()
    assert reviewed_by is None
    assert [(e.action, e.result) for e in events] == [
        ("Reviewed a sender", "ok"),
        ("Ran the protection analysis", "ok"),
        ("Checked the hosted record", "ok"),
        ("Applied a policy change", "refused"),
        ("Stepped a policy back", "refused"),
        ("Ran the protection analysis", "refused"),
        ("Reviewed a sender", "refused"),
        ("Applied a policy change", "ok"),
        ("Stepped a policy back", "ok"),
    ]


# --- a hosted record that is empty under the CNAME ---

EMPTY = "The hosted record is empty: this domain has no DMARC record now. See Hosted record on this page."


async def _seen(owner_factory, domain, record):
    async with owner_factory() as db:
        (await db.get(Domain, domain.id)).last_dmarc_record = record
        await db.commit()


async def test_live_is_refused_while_the_hosted_record_is_empty(api):
    client, owner_factory, org, _ = await _signed_in(api)
    await _switch_on(owner_factory, org)
    domain = await _domain(owner_factory, org, hosted_dmarc_status="empty")
    refused = await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "live"})
    assert refused.status_code == 409 and refused.json()["detail"] == EMPTY
    assert (await client.patch(f"/api/domains/{domain.id}", json={"protection_mode": "shadow"})).status_code == 200


async def test_a_check_puts_the_last_record_back_and_shows_it_in_the_history(api, hosted):
    client, owner_factory, org, user = await _signed_in(api)
    domain = await _ready(owner_factory, org)
    await _seen(owner_factory, domain, QUARANTINE)
    hosted.shown.pop(NAME)
    url = f"/api/domains/{domain.id}/protection"

    out = (await client.post(f"{url}/delegation/check")).json()
    assert hosted.writes == [(NAME, QUARANTINE)]
    assert out["delegation"]["status"] == "ok"
    assert out["delegation"]["detail"] == "The hosted record was empty. YADT put back the last record it saw."
    # The analysis was worked out again, from the record that is back.
    assert out["current_policy"] == "quarantine" and out["published_record"]["raw"] == QUARANTINE
    # Beside the proposal of the fixture's step up.
    [change] = [c for c in (await client.get(f"{url}/changes")).json()["changes"] if c["kind"] == "restore"]
    assert (change["status"], change["actor"]) == ("verified", str(user.id))
    assert (change["old_record"], change["new_record"]) == (None, QUARANTINE)


async def test_the_page_says_the_domain_has_no_record_and_offers_the_one_to_publish(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api)
    await _switch_on(owner_factory, org)
    # Off: nothing is written by itself.
    domain = await _domain(owner_factory, org, hosted_dmarc_status="ok")
    await _mail(owner_factory, domain)
    await _seen(owner_factory, domain, QUARANTINE)
    hosted.shown.pop(NAME)
    url = f"/api/domains/{domain.id}/protection"

    # Recent reports don't say the policy: the record they show is gone.
    out = (await client.get(url)).json()
    assert (out["current_policy"], out["policy_source"]) == (None, None)
    assert out["published_record"] == {"raw": None, "lookup_failed": False, "hosted_empty": True}
    assert (out["decision"]["action"], out["decision"]["reasons"], out["proposed_record"]) == ("hold", [EMPTY], None)
    assert out["delegation"]["status"] == "empty" and out["delegation"]["instruction"] is None
    recovery = out["delegation"]["recovery"]
    assert (recovery["record"], recovery["source"], recovery["can_publish"]) == (QUARANTINE, "seen", True)

    out = (await client.post(f"{url}/delegation/check")).json()
    assert out["delegation"]["status"] == "empty" and out["delegation"]["recovery"]["record"] == QUARANTINE
    assert hosted.writes == []

    refused = await client.post(f"{url}/delegation/publish", json={"record": NONE})
    assert refused.status_code == 409 and "not the one shown" in refused.json()["detail"]
    out = (await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})).json()
    assert hosted.writes == [(NAME, QUARANTINE)] and out["change"]["status"] == "verified"
    assert out["delegation"]["status"] == "ok" and out["current_policy"] == "quarantine"
    again = await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})
    assert again.status_code == 409 and again.json()["detail"] == "The hosted record is not empty anymore."


async def test_only_those_who_change_dns_publish_at_an_empty_hosted_record(visit, hosted):
    client, owner_factory, customer, open_as = visit
    domain = await _ready(owner_factory, customer, mode=ProtectionMode.off)
    await _seen(owner_factory, domain, QUARANTINE)
    hosted.shown.pop(NAME)
    url = f"/api/domains/{domain.id}/protection"

    await open_as("engineer")
    out = (await client.post(f"{url}/delegation/check")).json()
    recovery = out["delegation"]["recovery"]
    assert (recovery["record"], recovery["can_publish"]) == (QUARANTINE, False)
    assert recovery["detail"] == "Only an admin of your provider can change DNS."
    assert (await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})).status_code == 403
    await open_as("viewer")
    assert (await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})).status_code == 403
    assert hosted.writes == []

    await open_as("admin")
    assert (await client.get(url)).json()["delegation"]["recovery"]["can_publish"] is True
    done = await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})
    assert done.status_code == 200 and hosted.writes == [(NAME, QUARANTINE)]
    async with owner_factory() as db:
        events = (await db.execute(select(MspEvent).where(MspEvent.kind == "change").order_by(MspEvent.created_at))).scalars().all()
    assert [(e.action, e.result) for e in events] == [
        ("Checked the hosted record", "ok"),
        ("Published a record at an empty hosted record", "refused"),
        ("Published a record at an empty hosted record", "refused"),
        ("Published a record at an empty hosted record", "ok"),
    ]


async def test_a_member_publishes_nothing_at_an_empty_hosted_record(api, hosted):
    client, owner_factory, org, _ = await _signed_in(api, role=UserRole.member)
    domain = await _ready(owner_factory, org)
    await _seen(owner_factory, domain, QUARANTINE)
    hosted.shown.pop(NAME)
    url = f"/api/domains/{domain.id}/protection"
    assert (await client.post(f"{url}/delegation/publish", json={"record": QUARANTINE})).status_code == 403
    out = (await client.get(url)).json()
    assert out["delegation"]["recovery"]["can_publish"] is False and hosted.writes == []
