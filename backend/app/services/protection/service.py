"""Protection for one domain as the app shows it, and the daily job that
records what the engine would change."""

import logging
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import session as db_session
from app.db.rls import set_org_context, set_platform_admin_context
from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus, OrganizationStatus, ProtectionMode
from app.models.organization import Organization
from app.models.protection import PolicyChange
from app.repositories import protection as repo
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.organizations import get_organization
from app.services.dns_checks.dmarc_record import fetch_current_dmarc_record, parse_dmarc_tags
from app.services.dns_checks.resolver import DnsLookupError
from app.services.ingestion.clean_values import policy as clean_policy
from app.services.jobs.advisory_lock import try_advisory_lock
from app.services.protection import loader
from app.services.protection.engine import analyse, to_dict
from app.services.rating.domain_rating import min_messages_to_enforce
from app.services.report_destination import report_destination

logger = logging.getLogger(__name__)

WINDOW_DAYS = 90
PROTECTION_SHADOW_INTERVAL_SECONDS = 24 * 3600
_SHADOW_LOCK_KEY = 0x50524F54  # "PROT"
_P_TAG = re.compile(r"(?i)(^|;)(\s*p\s*=\s*)[^;]*")


@dataclass(frozen=True)
class Published:
    """The domain's own DMARC record in DNS right now."""

    raw: str | None  # None: it has none
    lookup_failed: bool = False


async def fetch_published(domain_name: str) -> Published:
    try:
        record = await fetch_current_dmarc_record(domain_name)
    except (DnsLookupError, TimeoutError):
        return Published(None, lookup_failed=True)
    return Published(record.raw if record is not None else None)


def with_policy(raw: str, policy: str) -> str:
    """The same record with another p=; every other tag stays as it is."""
    if _P_TAG.search(raw):
        return _P_TAG.sub(lambda m: f"{m.group(1)}{m.group(2)}{policy}", raw, count=1)
    version, _, rest = raw.partition(";")
    return f"{version.strip()}; p={policy};{rest}".rstrip("; ") if rest.strip() else f"{version.strip()}; p={policy}"


async def _new_record(db: AsyncSession, domain: Domain, policy: str) -> str:
    destination = report_destination(domain, await get_org_mailbox_connection(db, domain.organization_id))
    rua = f"; rua=mailto:{destination.address}" if destination is not None else ""
    return f"v=DMARC1; p={policy}{rua}"


async def analyse_domain(
    db: AsyncSession, domain: Domain, *, published: Published | None = None, today: date | None = None
) -> dict:
    """Needs the organization's context. Doesn't commit. `published` is
    looked up here when it isn't given."""
    if published is None:
        published = await fetch_published(domain.name)
    today = today or datetime.now(timezone.utc).date()

    policy, since = await loader.current_policy(db, domain)
    if not published.lookup_failed:
        in_dns = clean_policy(parse_dmarc_tags(published.raw).get("p")) if published.raw else None
        if in_dns != policy:
            # Changed after the last report: how long it has held isn't known.
            policy, since = in_dns, None

    analysis = analyse(
        domain=domain.name,
        records=await loader.load_records(db, domain, since=today - timedelta(days=WINDOW_DAYS)),
        reviews=await loader.load_reviews(db, domain),
        today=today,
        current_policy=policy,
        policy_since=since,
        window_days=WINDOW_DAYS,
        min_messages=await min_messages_to_enforce(db, domain),
    )

    proposed = None
    changes = analysis.decision.action != "hold"
    if changes and not published.lookup_failed:
        if published.raw:
            proposed = with_policy(published.raw, analysis.decision.policy)
        elif domain.parent_domain_id is None:
            proposed = await _new_record(db, domain, analysis.decision.policy)
        # A subdomain without a record follows its parent: nothing to publish.

    org = await get_organization(db, domain.organization_id)
    return {
        **to_dict(analysis),
        "policy_since": since.isoformat() if since else None,
        "mode": domain.protection_mode.value,
        "dns_changes_enabled": org.dns_changes_enabled,
        "has_dns_connection": await repo.dns_connection_for(db, domain.organization_id, domain.name) is not None,
        "published_record": {"raw": published.raw, "lookup_failed": published.lookup_failed},
        "proposed_record": proposed,
    }


async def record_proposal(db: AsyncSession, domain: Domain, analysis: dict) -> PolicyChange | None:
    """Writes what the engine would change, unless the newest row already says so."""
    decision = analysis["decision"]
    new_record = analysis["proposed_record"]
    if decision["action"] not in ("step_up", "step_back") or not new_record:
        return None
    old_record = analysis["published_record"]["raw"]
    latest = await repo.latest_policy_change(db, domain.id)
    if latest is not None and (latest.mode, latest.status, latest.kind, latest.old_record, latest.new_record) == (
        "shadow", "proposed", decision["action"], old_record, new_record,
    ):
        return None
    return await repo.add_policy_change(
        db, organization_id=domain.organization_id, domain_id=domain.id, kind=decision["action"], mode="shadow",
        status="proposed", old_record=old_record, new_record=new_record, old_policy=analysis["current_policy"],
        new_policy=decision["policy"], reasons=decision["reasons"], actor="engine",
    )


async def apply_change(db: AsyncSession, change: PolicyChange) -> None:
    """Publishes a change in DNS. Not built yet; nothing calls it."""
    raise NotImplementedError("changing DNS records is not built yet")


async def propose_for_all(db: AsyncSession) -> int:
    """Every domain in shadow or live, each in its own organization's
    context. Live domains get a proposal too, for now: nothing here changes
    DNS. Commits per domain."""
    await set_platform_admin_context(db, is_admin=True)
    domains = (
        await db.execute(
            select(Domain.id, Domain.organization_id, Domain.name)
            .join(Organization, Organization.id == Domain.organization_id)
            .where(
                Domain.protection_mode.in_([ProtectionMode.shadow, ProtectionMode.live]),
                Domain.verification_status == DomainVerificationStatus.verified,
                Domain.is_active.is_(True),
                Organization.status == OrganizationStatus.active,
            )
            .order_by(Domain.organization_id, Domain.name)
        )
    ).all()
    await db.commit()
    proposed = 0
    for domain_id, organization_id, name in domains:
        try:
            published = await fetch_published(name)
            await set_org_context(db, organization_id)
            domain = await db.get(Domain, domain_id)
            if domain is not None and domain.protection_mode != ProtectionMode.off:
                analysis = await analyse_domain(db, domain, published=published)
                if await record_proposal(db, domain, analysis) is not None:
                    proposed += 1
            await db.commit()
        except Exception:
            logger.exception("protection job failed for domain %s", domain_id)
            await db.rollback()
    return proposed


async def run_protection_shadow() -> None:
    async with try_advisory_lock(_SHADOW_LOCK_KEY) as acquired:
        if not acquired:
            logger.info("protection job already running elsewhere — skipping this trigger")
            return
        async with db_session.async_session_factory() as db:
            proposed = await propose_for_all(db)
        if proposed:
            logger.info("protection job: %d new proposal(s)", proposed)
