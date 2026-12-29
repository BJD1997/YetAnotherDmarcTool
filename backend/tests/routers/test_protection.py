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


async def test_live_needs_the_switch_and_a_dns_connection(api):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    url = f"/api/domains/{domain.id}"
    assert (await client.get("/api/domains")).json()[0]["protection_mode"] == "off"

    shadow = await client.patch(url, json={"protection_mode": "shadow"})
    assert shadow.status_code == 200 and shadow.json()["protection_mode"] == "shadow"

    refused = await client.patch(url, json={"protection_mode": "live"})
    assert refused.status_code == 409
    assert refused.json()["detail"] == "DNS changes are not switched on for this organization"

    await _switch_on(owner_factory, org)
    refused = await client.patch(url, json={"protection_mode": "live"})
    assert refused.status_code == 409 and refused.json()["detail"] == "Connect a DNS provider first"

    # A connection for another zone doesn't count.
    await client.put(CONNECTIONS, json={**CLOUDFLARE, "zone_name": "other.nl"})
    assert (await client.patch(url, json={"protection_mode": "live"})).status_code == 409
    assert await _mode(owner_factory, domain) == "shadow"

    connection = (await client.put(CONNECTIONS, json=CLOUDFLARE)).json()
    live = await client.patch(url, json={"protection_mode": "live"})
    assert live.status_code == 200 and live.json()["protection_mode"] == "live"
    assert (await client.patch(url, json={"notes": "x"})).json()["protection_mode"] == "live"
    assert (await client.patch(url, json={"protection_mode": "paused"})).status_code == 422

    # Without its connection a domain can't stay live.
    assert (await client.delete(f"{CONNECTIONS}/{connection['id']}")).status_code == 204
    assert await _mode(owner_factory, domain) == "shadow"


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
    assert refused.status_code == 409 and refused.json()["detail"] == "Connect a DNS provider first"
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


async def _mail(owner_factory, domain, *, count=20, passes=True, policy="none"):
    from tests.services.protection.dbdata import add_report, add_row, new_ip

    async with owner_factory() as db:
        add_row(db, await add_report(db, domain, policy=policy), new_ip(), count=count, dkim=passes)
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
    }
    assert (out["domain"], out["mode"], out["current_policy"], out["window_days"]) == ("shop.example.nl", "shadow", "none", 90)
    assert out["dns_changes_enabled"] is False and out["has_dns_connection"] is False
    assert out["published_record"] == {"raw": "v=DMARC1; p=none; rua=mailto:dmarc@example.nl", "lookup_failed": False}
    assert sum(s["volume"] for s in out["senders"]) == 23
    assert set(out["policies"]) == {"quarantine", "reject"}
    assert out["decision"]["action"] in ("hold", "step_up") and out["decision"]["reasons"]
    if out["decision"]["action"] == "hold":
        assert out["proposed_record"] is None
    # Looking writes nothing.
    assert (await client.get(f"/api/domains/{domain.id}/protection/changes")).json()["changes"] == []


async def test_the_record_in_dns_decides_the_current_policy(api, published):
    client, owner_factory, org, _ = await _signed_in(api)
    domain = await _domain(owner_factory, org)
    await _mail(owner_factory, domain, policy="none")
    url = f"/api/domains/{domain.id}/protection"

    published("v=DMARC1; p=reject")
    out = (await client.get(url)).json()
    assert (out["current_policy"], out["policy_since"], out["decision"]["action"]) == ("reject", None, "hold")

    published(None, lookup_failed=True)
    out = (await client.get(url)).json()
    assert out["current_policy"] == "none" and out["policy_since"] is not None
    assert out["published_record"] == {"raw": None, "lookup_failed": True} and out["proposed_record"] is None

    await _switch_on(owner_factory, org)
    await client.put(CONNECTIONS, json=CLOUDFLARE)
    out = (await client.get(url)).json()
    assert out["dns_changes_enabled"] is True and out["has_dns_connection"] is True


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
