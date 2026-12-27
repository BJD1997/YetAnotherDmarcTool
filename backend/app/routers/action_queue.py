import dataclasses
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.middleware.tenant_context import get_current_user
from app.models.enums import DomainVerificationStatus
from app.models.user import User
from app.repositories.domains import get_owned_domain, list_domains_for_org
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.services.dmarc_analytics import service_breakdown_multi
from app.services.rating.domain_rating import rating_window_days
from app.services.outbound import outside_transaction
from app.services.action_queue.rules import (
    domain_ready_for_stricter_policy,
    high_volume_failure,
    likely_spoofed_sender,
    live_dmarc_for,
    low_compliance_domain,
    mailbox_stopped_receiving_reports,
    merge_sender_items,
    parked_domain_not_locked_down,
    reviewed_service_labels,
    rua_destination_broken,
    sender_alignment_issue,
    spf_lookup_limit_risk,
    trending_down,
    unknown_sender_above_threshold,
)

router = APIRouter(tags=["action-queue"])

_SEVERITY_ORDER = {"critical": 0, "serious": 1, "warning": 2, "good": 3, "neutral": 4}


@router.get("/action-queue")
async def action_queue(
    domain_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    if domain_id is not None:
        domains = [await get_owned_domain(db, domain_id, user.organization_id)]
    else:
        domains = await list_domains_for_org(db, user.organization_id)

    connection = await get_org_mailbox_connection(db, user.organization_id)
    async with outside_transaction(db, user.organization_id):
        live = await live_dmarc_for(domains, connection)

    items = list(await mailbox_stopped_receiving_reports(db, user.organization_id))

    # Computed once for every domain in one call rather than once per domain
    # in the loop below: service_breakdown's identify_many can burn several
    # seconds of DNS-bound work per domain while this request's one DB
    # connection sits held (see service_breakdown_multi's own docstring) —
    # looping it per domain here was the same shape of bug the sender-
    # inventory endpoint had before it got the same batching treatment.
    # The same 90 days the failing-messages count (and the domain rating)
    # use, and the Senders list's default window, so every number in the
    # queue describes the same mail.
    since = datetime.now(timezone.utc) - timedelta(days=await rating_window_days(db, user.organization_id))
    # Sender items wait until a domain is verified, like its senders list,
    # rating and DNS checks.
    verified = [d for d in domains if d.verification_status == DomainVerificationStatus.verified]
    services_by_domain = await service_breakdown_multi(db, [d.id for d in verified], since=since) if verified else {}

    for domain in domains:
        if domain.verification_status == DomainVerificationStatus.verified:
            services = services_by_domain.get(domain.id, [])
            # Also computed once per domain and shared by the two rules that
            # need it, rather than each independently re-querying it.
            reviewed_labels = await reviewed_service_labels(db, domain.id)
            items += unknown_sender_above_threshold(domain, services, reviewed_labels)
            items += likely_spoofed_sender(domain, services, reviewed_labels)
            items += sender_alignment_issue(domain, services)
            items += await high_volume_failure(db, domain, services)
            items += await trending_down(db, domain)
        items += await domain_ready_for_stricter_policy(db, domain, services_by_domain.get(domain.id, []))
        items += await low_compliance_domain(db, domain)
        items += await spf_lookup_limit_risk(db, domain)
        items += await rua_destination_broken(domain, live.get(domain.id))
        items += await parked_domain_not_locked_down(domain, live.get(domain.id))

    # service_breakdown_multi resolves any not-yet-cached source IPs as it
    # goes but never commits (see its docstring) — one commit here, after
    # every rule has run, persists those cache rows without dropping RLS
    # context mid-loop.
    await db.commit()

    # Category first (how urgent/high-signal the kind of problem is — see
    # CATEGORY_* in rules.py), severity second within a category. A
    # critical DNS-blocking item still sorts after a warning-level
    # high-volume-failure item, since the category itself already encodes
    # "this kind of problem matters more."
    items = merge_sender_items(items)
    items.sort(key=lambda i: (i.category, _SEVERITY_ORDER.get(i.severity, 5)))
    return [dataclasses.asdict(i) for i in items]
