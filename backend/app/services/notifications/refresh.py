"""The notifications_refresh worker job: creates a notification for each
new domain or DKIM selector the reports turn up, and resolves each one once
it's handled. Every NOTIFICATIONS_REFRESH_INTERVAL_SECONDS, all
organizations, under the platform-admin RLS bypass like the DNS sweep."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_platform_admin_context
from app.db.session import async_session_factory
from app.models.domain import Domain
from app.models.enums import OrganizationStatus, SenderReviewStatus
from app.models.organization import Organization
from app.models.protection import PolicyChange
from app.models.sender_review import SenderReview
from app.repositories import dmarc_reports as dmarc_reports_repo
from app.repositories import protection as protection_repo
from app.repositories.msp import waiting_requests
from app.repositories.notifications import count_open, insert_if_new, open_notifications, resolve
from app.services.ingestion.clean_values import valid_selector
from app.repositories.selectors import known_selector_names_for_org
from app.services.jobs.advisory_lock import try_advisory_lock
from app.services.notifications.kinds import PROTECTION_KINDS, PROTECTION_PROPOSAL
from app.services.notifications.sources import detected_domain_items, new_selectors
from app.services.protection.service import attention_key, attention_prefix

logger = logging.getLogger(__name__)

NOTIFICATIONS_REFRESH_INTERVAL_SECONDS = 600
_NOTIFICATIONS_LOCK_KEY = 0x4E4F5446  # "NOTF"

DOMAIN_DETECTED = "domain_detected"
DKIM_SELECTOR_DETECTED = "dkim_selector_detected"
MSP_REQUEST = "msp_request"
# Names come from reports, which anyone can send.
MAX_OPEN_NOTIFICATIONS = 100


async def _blocked_senders(db: AsyncSession, organization_id: uuid.UUID) -> set[tuple[uuid.UUID, str]]:
    rows = await db.execute(
        select(SenderReview.domain_id, SenderReview.service_label).where(
            SenderReview.organization_id == organization_id, SenderReview.status == SenderReviewStatus.blocked
        )
    )
    return {(domain_id, label) for domain_id, label in rows.all()}


async def refresh_org_notifications(db: AsyncSession, organization_id: uuid.UUID) -> tuple[int, int]:
    """(created, resolved) for one organization."""
    blocked = await _blocked_senders(db, organization_id)
    created = 0
    room = MAX_OPEN_NOTIFICATIONS - await count_open(db, organization_id)

    for item in await detected_domain_items(db, organization_id):
        if created >= room:
            break
        # A subdomain of a detected domain is added with it.
        if item["relationship"] == "subdomain_of_detected":
            continue
        if await insert_if_new(
            db, organization_id, DOMAIN_DETECTED, item["name"], None,
            {"message_volume": item["message_volume"], "relationship": item["relationship"]},
        ):
            created += 1

    for finding in await new_selectors(db, organization_id):
        if created >= room:
            break
        if (finding.domain_id, finding.sender_label) in blocked:
            continue  # a rejected sender's selector isn't worth adding
        if not valid_selector(finding.selector):
            continue
        if await insert_if_new(
            db, organization_id, DKIM_SELECTOR_DETECTED, f"{finding.domain_id}:{finding.selector}", finding.domain_id,
            {
                "domain_name": finding.domain_name,
                "selector": finding.selector,
                "message_volume": finding.message_volume,
                "sender_label": finding.sender_label,
            },
        ):
            created += 1

    resolved = await resolve_handled(db, organization_id, blocked)
    return created, resolved


def _about_a_hit_sender(notification) -> bool:
    return notification.domain_id is not None and notification.subject_key.startswith(
        attention_prefix(notification.domain_id)
    )


async def _protection_open(db: AsyncSession, organization_id: uuid.UUID, notifications) -> set[uuid.UUID]:
    """The protection notifications that still say something: about a
    domain's newest policy change (a proposal only while it is one), a
    hosted record that still isn't pointed at or is still empty, a new sender nobody has
    reviewed yet, or a real sender the current policy still hits."""
    mine = [n for n in notifications if n.kind in PROTECTION_KINDS]
    if not mine:
        return set()
    newest = {
        str(change_id): status
        for change_id, status in (
            await db.execute(
                select(PolicyChange.id, PolicyChange.status)
                .where(PolicyChange.organization_id == organization_id, PolicyChange.kind != "restore")
                .distinct(PolicyChange.domain_id)
                .order_by(PolicyChange.domain_id, PolicyChange.created_at.desc(), PolicyChange.id.desc())
            )
        ).all()
    }
    hosted = (
        await db.execute(
            select(Domain.id, Domain.hosted_dmarc_status).where(
                Domain.organization_id == organization_id, Domain.hosted_dmarc_status.in_(("ok", "empty"))
            )
        )
    ).all()
    delegated = {domain_id for domain_id, status in hosted if status == "ok"}
    empty = {domain_id for domain_id, status in hosted if status == "empty"}
    hit_in = [n.domain_id for n in mine if _about_a_hit_sender(n)]
    hit = await protection_repo.listed_by_domain(db, hit_in, "attention")
    asked = [n.domain_id for n in mine if ":sender:" in n.subject_key]
    new_senders = await protection_repo.new_senders_by_domain(db, asked)
    still_open = set()
    for n in mine:
        if _about_a_hit_sender(n):
            # Until the current policy no longer hits the sender.
            keep = attention_key(n.subject_key) in hit.get(n.domain_id, ())
        elif ":delegation:" in n.subject_key:
            keep = n.domain_id not in delegated
        elif ":empty:" in n.subject_key:
            keep = n.domain_id in empty
        elif ":sender:" in n.subject_key:
            # Reviewed senders are not listed.
            keep = n.subject_key.partition(":sender:")[2] in new_senders.get(n.domain_id, ())
        elif n.subject_key.endswith(":step_back"):
            keep = newest.get(n.subject_key.removesuffix(":step_back")) == "proposed"
        elif n.kind == PROTECTION_PROPOSAL:
            keep = newest.get(n.subject_key) == "proposed"
        else:
            keep = n.subject_key in newest
        if keep:
            still_open.add(n.id)
    return still_open


async def resolve_handled(
    db: AsyncSession, organization_id: uuid.UUID, blocked: set[tuple[uuid.UUID, str]] | None = None
) -> int:
    """Resolves open notifications whose domain was added or dismissed, whose
    selector is now monitored, whose signing sender was blocked, or whose
    visit request was answered, and protection notifications that are out
    of date. Cheap
    (a few small lookups), so the API also runs it on read: the bell then
    updates as soon as something is handled, not only every 10 minutes."""
    if blocked is None:
        blocked = await _blocked_senders(db, organization_id)
    registered = set((await dmarc_reports_repo.registered_domains_by_name(db, organization_id)).keys())
    dismissed = await dmarc_reports_repo.dismissed_domain_names(db, organization_id)
    monitored = await known_selector_names_for_org(db, organization_id)
    waiting = {str(r.id) for r in await waiting_requests(db, organization_id)}
    resolved = 0
    notifications = await open_notifications(db, organization_id)
    protection_open = await _protection_open(db, organization_id, notifications)
    for notification in notifications:
        if notification.kind in PROTECTION_KINDS:
            handled = notification.id not in protection_open
        elif notification.kind == DOMAIN_DETECTED:
            handled = notification.subject_key in registered or notification.subject_key in dismissed
        elif notification.kind == MSP_REQUEST:
            handled = notification.subject_key not in waiting
        else:
            payload = notification.payload or {}
            handled = (notification.domain_id, payload.get("selector")) in monitored or (
                notification.domain_id, payload.get("sender_label")
            ) in blocked
        if handled:
            resolve(notification, "handled")
            resolved += 1
    await db.flush()
    return resolved


async def run_notifications_refresh() -> None:
    async with try_advisory_lock(_NOTIFICATIONS_LOCK_KEY) as acquired:
        if not acquired:
            logger.info("notifications refresh already running elsewhere — skipping this trigger")
            return
        async with async_session_factory() as db:
            await set_platform_admin_context(db, is_admin=True)
            org_ids = (
                await db.execute(select(Organization.id).where(Organization.status == OrganizationStatus.active))
            ).scalars().all()
            totals = [0, 0]
            for org_id in org_ids:
                try:
                    created, resolved = await refresh_org_notifications(db, org_id)
                    await db.commit()
                    await set_platform_admin_context(db, is_admin=True)
                    totals[0] += created
                    totals[1] += resolved
                except Exception:
                    logger.exception("notifications refresh failed for organization %s", org_id)
                    await db.rollback()
                    await set_platform_admin_context(db, is_admin=True)
        if any(totals):
            logger.info("notifications refresh: %d created, %d resolved", *totals)
