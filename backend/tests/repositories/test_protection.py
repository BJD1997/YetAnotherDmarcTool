from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.db.rls import set_org_context
from app.models.domain import Domain
from app.models.enums import ProtectionMode
from app.models.organization import Organization
from app.models.protection import DnsConnection, PolicyChange, ProtectionAnalysis, ProtectionReview
from app.repositories import protection as repo
from app.services.crypto import secrets as crypto_secrets


@pytest.fixture(autouse=True)
def _fernet_key(monkeypatch):
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode())
    crypto_secrets._fernet.cache_clear()
    yield
    crypto_secrets._fernet.cache_clear()


async def _two_orgs(owner, app):
    """Two organizations, each with the domain shop.example.nl."""
    orgs = [Organization(name="A"), Organization(name="B")]
    owner.add_all(orgs)
    await owner.commit()
    domains = []
    for org in orgs:
        await set_org_context(app, org.id)
        domain = Domain(organization_id=org.id, name="shop.example.nl")
        app.add(domain)
        await app.flush()
        await app.refresh(domain)
        await app.commit()
        domains.append(domain)
    return orgs, domains


def _change(domain, **fields):
    return {
        "organization_id": domain.organization_id, "domain_id": domain.id, "kind": "step_up", "mode": "live",
        "status": "applied", "old_record": "v=DMARC1; p=none", "new_record": "v=DMARC1; p=quarantine",
        "old_policy": "none", "new_policy": "quarantine", "reasons": ["every known sender passes"], "actor": "engine",
        **fields,
    }


async def test_a_domain_starts_with_protection_off(rls_sessions):
    owner, app = rls_sessions
    (org, _), (domain, _) = await _two_orgs(owner, app)
    assert domain.protection_mode == ProtectionMode.off
    assert (await owner.get(Organization, org.id)).dns_changes_enabled is False


async def test_the_credential_is_stored_encrypted(rls_sessions):
    owner, app = rls_sessions
    (org, _), _ = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    saved = await repo.upsert_dns_connection(
        app, organization_id=org.id, provider="cloudflare", zone_name="example.nl", credential="cf-token-1"
    )
    await app.commit()
    assert saved.credential == "cf-token-1" and saved.zone_ref is None
    stored = (await owner.execute(text("SELECT credential FROM dns_connections"))).scalar_one()
    assert "cf-token-1" not in stored
    assert crypto_secrets.decrypt_secret(stored.encode()) == "cf-token-1"


async def test_saving_a_zone_again_replaces_it(rls_sessions):
    owner, app = rls_sessions
    (org, _), _ = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    first = await repo.upsert_dns_connection(
        app, organization_id=org.id, provider="cloudflare", zone_name="example.nl", credential="old"
    )
    second = await repo.upsert_dns_connection(
        app, organization_id=org.id, provider="cloudflare", zone_name="example.nl", credential="new", zone_ref="z1"
    )
    assert second.id == first.id and (second.credential, second.zone_ref) == ("new", "z1")
    assert len(await repo.list_dns_connections(app, org.id)) == 1

    assert await repo.delete_dns_connection(app, org.id, first.id) is True
    assert await repo.delete_dns_connection(app, org.id, first.id) is False
    await app.rollback()


async def test_the_longest_matching_zone_wins(rls_sessions):
    owner, app = rls_sessions
    (org, _), _ = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    for zone in ("example.nl", "shop.example.nl", "other.nl"):
        await repo.upsert_dns_connection(app, organization_id=org.id, provider="cloudflare", zone_name=zone, credential="t")

    async def zone_for(name):
        found = await repo.dns_connection_for(app, org.id, name)
        return found.zone_name if found else None

    assert await zone_for("mail.shop.example.nl") == "shop.example.nl"
    assert await zone_for("Shop.Example.nl.") == "shop.example.nl"
    assert await zone_for("www.example.nl") == "example.nl"
    assert await zone_for("notexample.nl") is None
    assert await zone_for("nl") is None
    await app.rollback()


async def test_live_to_shadow(rls_sessions):
    owner, app = rls_sessions
    (org, other), (domain, others_domain) = await _two_orgs(owner, app)
    await owner.execute(text("UPDATE domains SET protection_mode = 'live'"))
    await owner.commit()
    await set_org_context(app, org.id)
    app.add(Domain(organization_id=org.id, name="elsewhere.nl", protection_mode=ProtectionMode.live))
    await repo.upsert_dns_connection(
        app, organization_id=org.id, provider="cloudflare", zone_name="example.nl", credential="t"
    )

    assert await repo.live_to_shadow(app, org.id, only_unconnected=True) == 1
    modes = dict((await app.execute(select(Domain.name, Domain.protection_mode))).all())
    assert modes == {"shop.example.nl": ProtectionMode.live, "elsewhere.nl": ProtectionMode.shadow}

    assert await repo.live_to_shadow(app, org.id) == 1
    await app.commit()
    modes = dict((await owner.execute(select(Domain.id, Domain.protection_mode))).all())
    assert modes[domain.id] == ProtectionMode.shadow and modes[others_domain.id] == ProtectionMode.live


async def test_policy_changes_newest_first_and_paged(rls_sessions):
    owner, app = rls_sessions
    (org, _), (domain, _) = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    assert await repo.latest_policy_change(app, domain.id) is None
    assert await repo.latest_applied_live_step_up(app, domain.id) is None

    start = datetime.now(timezone.utc) - timedelta(days=10)
    rows = [
        _change(domain, mode="shadow", status="proposed"),
        _change(domain, status="verified", new_policy="quarantine"),
        _change(domain, status="rolled_back", new_policy="reject"),
        _change(domain, status="failed", new_policy="reject", error="the provider said no"),
        _change(domain, kind="step_back", new_policy="none", old_record=None, old_policy=None),
    ]
    saved = [await repo.add_policy_change(app, created_at=start + timedelta(days=i), **row) for i, row in enumerate(rows)]
    await app.commit()

    await set_org_context(app, org.id)
    assert saved[0].reasons == ["every known sender passes"] and saved[0].applied_at is None
    assert (await repo.latest_policy_change(app, domain.id)).id == saved[4].id
    assert (await repo.latest_applied_live_step_up(app, domain.id)).id == saved[1].id

    page, more = await repo.list_policy_changes(app, domain.id, limit=2)
    assert [c.id for c in page] == [saved[4].id, saved[3].id] and more
    page, more = await repo.list_policy_changes(app, domain.id, limit=5, before_id=page[-1].id)
    assert [c.id for c in page] == [saved[2].id, saved[1].id, saved[0].id] and not more
    await app.rollback()


@pytest.mark.parametrize("field, value", [("kind", "sideways"), ("mode", "off"), ("status", "done")])
async def test_unknown_values_are_refused(rls_sessions, field, value):
    owner, app = rls_sessions
    (org, _), (domain, _) = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    with pytest.raises(DBAPIError):
        await repo.add_policy_change(app, **_change(domain, **{field: value}))
    await app.rollback()


async def test_policy_changes_go_with_the_domain(rls_sessions):
    owner, app = rls_sessions
    (org, _), (domain, _) = await _two_orgs(owner, app)
    await set_org_context(app, org.id)
    await repo.add_policy_change(app, **_change(domain))
    await app.execute(text("DELETE FROM domains WHERE id = :id"), {"id": domain.id})
    await app.commit()
    assert (await owner.execute(select(PolicyChange))).scalars().all() == []


async def test_organizations_dont_see_each_others_rows(rls_sessions):
    owner, app = rls_sessions
    (org_a, org_b), (domain_a, domain_b) = await _two_orgs(owner, app)
    for org, domain in ((org_a, domain_a), (org_b, domain_b)):
        await set_org_context(app, org.id)
        await repo.upsert_dns_connection(
            app, organization_id=org.id, provider="cloudflare", zone_name="example.nl", credential=org.name
        )
        await repo.add_policy_change(app, **_change(domain))
        await app.commit()

    await set_org_context(app, org_a.id)
    assert [c.organization_id for c in (await app.execute(select(DnsConnection))).scalars()] == [org_a.id]
    assert [c.organization_id for c in (await app.execute(select(PolicyChange))).scalars()] == [org_a.id]
    # Asking for the other organization's rows by its id finds nothing either.
    assert await repo.list_dns_connections(app, org_b.id) == []
    assert await repo.dns_connection_for(app, org_b.id, "shop.example.nl") is None
    assert await repo.latest_policy_change(app, domain_b.id) is None
    assert (await repo.list_policy_changes(app, domain_b.id, limit=10))[0] == []
    await app.rollback()

    assert (await app.execute(select(DnsConnection))).scalars().all() == []
    assert (await app.execute(select(PolicyChange))).scalars().all() == []
    await app.rollback()


@pytest.mark.parametrize("table", ["dns_connections", "policy_changes"])
async def test_writing_into_another_organization_is_refused(rls_sessions, table):
    owner, app = rls_sessions
    (org_a, org_b), (_, domain_b) = await _two_orgs(owner, app)
    await set_org_context(app, org_a.id)
    with pytest.raises(DBAPIError):
        if table == "dns_connections":
            await repo.upsert_dns_connection(
                app, organization_id=org_b.id, provider="cloudflare", zone_name="example.nl", credential="t"
            )
        else:
            await repo.add_policy_change(app, **_change(domain_b))
    await app.rollback()


async def test_analyses_and_reviews_stay_inside_their_organization(rls_sessions):
    owner, app = rls_sessions
    (org_a, org_b), (domain_a, domain_b) = await _two_orgs(owner, app)
    for org, domain in ((org_a, domain_a), (org_b, domain_b)):
        await set_org_context(app, org.id)
        await repo.store_analysis(app, organization_id=org.id, domain_id=domain.id, result={"of": org.name})
        await repo.store_analysis(app, organization_id=org.id, domain_id=domain.id, result={"of": org.name, "n": 2})
        await repo.set_review(
            app, organization_id=org.id, domain_id=domain.id, sender_key="sendgrid.net", status="approved", reviewed_by=None
        )
        await repo.set_review(
            app, organization_id=org.id, domain_id=domain.id, sender_key="sendgrid.net", status="blocked", reviewed_by=None
        )
        await app.commit()

    await set_org_context(app, org_a.id)
    assert [a.result for a in (await app.execute(select(ProtectionAnalysis))).scalars()] == [{"of": "A", "n": 2}]
    assert [r.organization_id for r in (await app.execute(select(ProtectionReview))).scalars()] == [org_a.id]
    assert await repo.reviews_by_key(app, domain_a.id) == {"sendgrid.net": "blocked"}
    assert await repo.stored_analysis(app, domain_b.id) is None
    assert await repo.reviews_by_key(app, domain_b.id) == {}
    # Neither can be changed or taken away from outside.
    await repo.set_review(
        app, organization_id=org_a.id, domain_id=domain_b.id, sender_key="sendgrid.net", status=None, reviewed_by=None
    )
    await repo.expire_analysis(app, domain_b.id)
    await app.commit()
    assert (await owner.execute(text("SELECT count(*) FROM protection_reviews"))).scalar_one() == 2
    assert (await owner.execute(text("SELECT count(*) FROM protection_analyses"))).scalar_one() == 2
    assert (await owner.execute(text("SELECT count(*) FROM protection_analyses WHERE computed_at < now() - interval '1 day'"))).scalar_one() == 0

    await set_org_context(app, org_a.id)
    await repo.set_review(
        app, organization_id=org_a.id, domain_id=domain_a.id, sender_key="sendgrid.net", status=None, reviewed_by=None
    )
    assert await repo.reviews_by_key(app, domain_a.id) == {}
    await app.rollback()
    # Without a context: nothing.
    assert (await app.execute(select(ProtectionAnalysis))).scalars().all() == []
    assert (await app.execute(select(ProtectionReview))).scalars().all() == []
    await app.rollback()


@pytest.mark.parametrize("table", ["protection_analyses", "protection_reviews"])
async def test_an_analysis_or_review_for_another_organization_is_refused(rls_sessions, table):
    owner, app = rls_sessions
    (org_a, org_b), (_, domain_b) = await _two_orgs(owner, app)
    await set_org_context(app, org_a.id)
    with pytest.raises(DBAPIError):
        if table == "protection_analyses":
            await repo.store_analysis(app, organization_id=org_b.id, domain_id=domain_b.id, result={})
        else:
            await repo.set_review(
                app, organization_id=org_b.id, domain_id=domain_b.id, sender_key="x", status="approved", reviewed_by=None
            )
    await app.rollback()


async def test_a_review_by_sender_key_wins_over_the_senders_page(rls_sessions):
    from app.models.enums import SenderReviewStatus
    from app.models.sender_review import SenderReview
    from app.services.protection import loader

    owner, app = rls_sessions
    (org_a, _), (domain_a, _) = await _two_orgs(owner, app)
    owner.add(SenderReview(
        organization_id=org_a.id, domain_id=domain_a.id, service_label="198.51.100.7", status=SenderReviewStatus.approved
    ))
    await owner.commit()
    await set_org_context(app, org_a.id)
    assert await loader.load_reviews(app, domain_a) == {"ip:198.51.100.0/24": "approved"}
    await repo.set_review(
        app, organization_id=org_a.id, domain_id=domain_a.id, sender_key="ip:198.51.100.0/24", status="blocked",
        reviewed_by=None,
    )
    await repo.set_review(
        app, organization_id=org_a.id, domain_id=domain_a.id, sender_key="mailchimp.com", status="approved",
        reviewed_by=None,
    )
    assert await loader.load_reviews(app, domain_a) == {"ip:198.51.100.0/24": "blocked", "mailchimp.com": "approved"}
    await app.rollback()


async def test_a_review_is_approved_or_blocked(rls_sessions):
    owner, app = rls_sessions
    (org_a, _), (domain_a, _) = await _two_orgs(owner, app)
    await set_org_context(app, org_a.id)
    with pytest.raises(DBAPIError):
        await repo.set_review(
            app, organization_id=org_a.id, domain_id=domain_a.id, sender_key="x", status="ignored", reviewed_by=None
        )
    await app.rollback()
