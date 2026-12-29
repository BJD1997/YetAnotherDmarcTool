import functools
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.session import get_db
from app.middleware.tenant_context import get_current_user, require_org_admin
from app.models.domain import Domain
from app.models.enums import CheckType, DomainMailProfile, DomainVerificationStatus, ProtectionMode
from app.models.user import User
from app.repositories.dmarc_reports import (
    count_reports_for_domain,
    delete_reports_for_domain,
    last_report_received_at_for_domain,
)
from app.repositories.domains import count_subdomains, get_owned_domain, list_domains_for_org
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.organizations import get_organization
from app.schemas.domains import DetectedDomainAddRequest, DomainCreateRequest, DomainUpdateRequest
from app.services.auth.rate_limit import domain_add_limiter, enforce, hosted_address_limiter
from app.services.cloudflare.dns_provisioner import ensure_authorization_record, release_authorization_records
from app.services.dns_checks.dmarc_record import check_rua_destination
from app.services.dns_checks.domain_verification import (
    OWNERSHIP_RECHECK_GRACE,
    apply_domain_verification,
    verification_record_name,
)
from app.services.domain_setup import (
    DomainLimitReached,
    add_detected_domain,
    add_domain,
    attribute_reports,
    domain_limits,
    domain_usage,
)
from app.services.dmarc_analytics import service_breakdown_multi
from app.services.rating.domain_rating import (
    compute_domain_rating,
    domain_policy_readiness,
    latest_findings_by_type,
    rating_window_days,
)
from app.services.rating.score import tally_worst_status
from app.services.msp import verification_off_until
from app.services.outbound import gather_bounded, outside_transaction
from app.services.protection import service as protection_service
from app.services.report_destination import report_destination

router = APIRouter(prefix="/domains", tags=["domains"])


def _domain_out(domain: Domain) -> dict:
    return {
        "id": str(domain.id),
        "name": domain.name,
        "parent_domain_id": str(domain.parent_domain_id) if domain.parent_domain_id else None,
        "notes": domain.notes,
        "is_active": domain.is_active,
        "created_at": domain.created_at.isoformat(),
        "verification_status": domain.verification_status.value,
        "added_without_verification": domain.added_without_verification,
        "verified_at": domain.verified_at.isoformat() if domain.verified_at else None,
        # Set when the MX records changed and the verification record is gone:
        # the domain goes back to unverified on this date.
        "ownership_recheck_deadline": (
            (domain.ownership_recheck_since + OWNERSHIP_RECHECK_GRACE).isoformat()
            if domain.ownership_recheck_since
            else None
        ),
        # Only meaningful while pending, but harmless (and convenient for the
        # UI) to include once verified too, rather than making callers guess.
        "verification_token": domain.verification_token,
        "verification_record_name": verification_record_name(domain.name),
        "mail_profile": domain.mail_profile.value,
        "protection_mode": domain.protection_mode.value,
        "hosted_report_address": domain.hosted_report_address,
        "min_messages_to_enforce": domain.min_messages_to_enforce,
    }


@router.get("")
async def list_domains(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    domains = await list_domains_for_org(db, user.organization_id)
    return [_domain_out(d) for d in domains]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_domain(
    body: DomainCreateRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_org_admin),
) -> dict:
    await enforce(domain_add_limiter, str(user.organization_id), "too many domains added — please wait and try again")
    parent: Domain | None = None
    if body.parent_domain_id is not None:
        parent = await db.get(Domain, body.parent_domain_id)
        if parent is None or parent.organization_id != user.organization_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "parent_domain_id not found in your organization")
        if parent.parent_domain_id is not None:
            # Only one level of nesting: apex domain -> subdomains. Prevents
            # building arbitrarily deep/cyclic trees the UI isn't designed for.
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "parent_domain_id must itself be an apex domain, not a subdomain"
            )
        if not body.name.endswith(f".{parent.name}"):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, f"{body.name!r} is not a subdomain of {parent.name!r}"
            )

    try:
        domain = await add_domain(
            db, user.organization_id, body.name, parent=parent, notes=body.notes, mail_profile=body.mail_profile
        )
    except DomainLimitReached as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this domain is already registered")

    # Reports that arrived before this domain was added sit unmatched, and
    # this subdomain's mail may be counted under its parent: both move to it.
    attributed = await attribute_reports(db, user.organization_id, domain.name)

    await db.refresh(domain)
    await db.commit()
    return {
        **_domain_out(domain),
        "reattributed_reports": attributed["reports"],
        "reattributed_records": attributed["records"],
    }


@router.post("/detected", status_code=status.HTTP_201_CREATED)
async def add_detected(
    body: DetectedDomainAddRequest, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> dict:
    """Adds a domain from Detected domains with its family: its root domain
    first if needed, the root's other detected subdomains under it, and
    root-level domains that are really its subdomains moved under it."""
    await enforce(domain_add_limiter, str(user.organization_id), "too many domains added — please wait and try again")
    try:
        result = await add_detected_domain(db, user.organization_id, body.name)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this domain is already registered")
    await db.commit()
    return result


@router.get("/usage")
async def domain_usage_route(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    """How many domains the organization has, and may have."""
    total, pending = await domain_usage(db, user.organization_id)
    org = await get_organization(db, user.organization_id)
    max_domains, max_pending = domain_limits(org)
    return {
        "domains": total, "pending": pending, "max_domains": max_domains, "max_pending": max_pending,
        "verification_off_until": verification_off_until(org),
    }


@router.get("/ranked")
async def ranked_domains(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    """Every domain in the org with the operational summary the Domains
    list page and Overview's "needing attention" list both need — scored
    via compute_domain_rating, sorted worst-first. Registered before
    /{domain_id} below so "ranked" isn't swallowed by that route's
    uuid.UUID path converter (which would 422 rather than fall through).
    Unverified domains sort first — nothing has even been checked yet,
    which is a bigger unknown than a low score on a domain that has been
    checked. Verified-but-no-traffic domains sort last — nothing's wrong,
    there's just nothing to score yet."""
    domains = await list_domains_for_org(db, user.organization_id)

    # Fetched once, not per-domain — only actually used below for domains
    # that turn out to have no report data yet (see the no-data signals).
    connection = await get_org_mailbox_connection(db, user.organization_id)
    since = datetime.now(timezone.utc) - timedelta(days=await rating_window_days(db, user.organization_id))
    verified_ids = [d.id for d in domains if d.verification_status == DomainVerificationStatus.verified]
    services_by_domain = await service_breakdown_multi(db, verified_ids, since=since) if verified_ids else {}

    items = []
    rua_calls = {}
    for domain in domains:
        not_verified = domain.verification_status != DomainVerificationStatus.verified
        score: float | None = None
        grade: str | None = None
        insufficient_data = True
        message_volume = 0
        failed_volume = 0
        check_status_counts = {"pass": 0, "warn": 0, "fail": 0, "error": 0}
        ready_to_enforce = False
        current_policy: str | None = None
        # A domain with no report data yet may be fine (just not sending
        # mail), misconfigured (no DMARC record, or rua= pointed wrong), or
        # simply not checked yet — these three signals let the UI tell
        # those apart instead of a bare "no data yet." Only computed for
        # verified-but-no-data domains (see below); a not_verified domain
        # already gets its own, more directly actionable "verify first" UI.
        dmarc_configured: bool | None = None
        rua_status: str | None = None
        last_dns_check_at = None
        setup_grade: str | None = None
        delivery_grade: str | None = None

        if not not_verified:
            findings_by_type = await latest_findings_by_type(db, domain.id)
            check_status_counts = tally_worst_status(findings_by_type)
            rating, message_volume, failed_volume = await compute_domain_rating(db, domain, findings_by_type=findings_by_type)
            score = rating.score
            grade = rating.grade
            setup_grade = rating.setup.grade if rating.setup else None
            delivery_grade = rating.delivery.grade if rating.delivery else None
            insufficient_data = rating.insufficient_data

            readiness = await domain_policy_readiness(
                db, domain, rating=rating, total_volume=message_volume, services=services_by_domain.get(domain.id, [])
            )
            current_policy = readiness.latest_policy
            ready_to_enforce = readiness.ready

            if insufficient_data:
                dmarc_findings = findings_by_type.get(CheckType.dmarc, [])
                if dmarc_findings:
                    dmarc_configured = not (
                        len(dmarc_findings) == 1 and dmarc_findings[0].summary.startswith("No DMARC record")
                    )
                    last_dns_check_at = dmarc_findings[0].checked_at
                elif findings_by_type:
                    last_dns_check_at = next(iter(findings_by_type.values()))[0].checked_at

                destination = report_destination(domain, connection)
                if destination is not None:
                    # Looked up after the loop, outside the transaction.
                    rua_calls[str(domain.id)] = functools.partial(check_rua_destination, domain.name, destination)

        last_report_at = await last_report_received_at_for_domain(db, domain.id)
        # failed_volume comes from compute_domain_rating above, NOT a
        # separate all-time query — it used to be failed_message_volume_
        # for_domain(db, domain.id), which is unwindowed and doesn't
        # exclude blocked-sender traffic like message_volume does. Two
        # different populations shown in the same row is how "491 messages,
        # 9,102 failed" (failed > total) could happen at all.

        items.append(
            {
                "domain_id": str(domain.id),
                "name": domain.name,
                "not_verified": not_verified,
                "insufficient_data": insufficient_data,
                "score": score,
                "grade": grade,
                "setup_grade": setup_grade,
                "delivery_grade": delivery_grade,
                "message_volume": message_volume,
                "failed_volume": int(failed_volume),
                "current_policy": current_policy,
                "last_report_at": last_report_at.isoformat() if last_report_at else None,
                "check_status_counts": check_status_counts,
                "ready_to_enforce": ready_to_enforce,
                "dmarc_configured": dmarc_configured,
                "rua_status": rua_status,
                "last_dns_check_at": last_dns_check_at.isoformat() if last_dns_check_at else None,
                "mail_profile": domain.mail_profile.value,
                "protection_mode": domain.protection_mode.value,
            }
        )

    if rua_calls:
        async with outside_transaction(db, user.organization_id):
            rua_results = await gather_bounded(rua_calls)
        for item in items:
            result = rua_results.get(item["domain_id"])
            if result is not None:
                item["rua_status"] = "lookup_error" if isinstance(result, BaseException) else result.status

    def sort_key(item: dict) -> tuple:
        if item["not_verified"]:
            return (0, 0.0)
        if item["insufficient_data"]:
            return (2, 0.0)
        return (1, item["score"])

    items.sort(key=sort_key)
    return items


@router.get("/{domain_id}")
async def get_domain(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    return _domain_out(domain)


@router.post("/{domain_id}/verify")
async def verify_domain(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> dict:
    domain = await get_owned_domain(db, domain_id, user.organization_id)

    ok = await apply_domain_verification(db, domain)
    if not ok:
        return {"verified": False, "domain": _domain_out(domain)}

    await db.flush()
    await db.refresh(domain)
    await db.commit()
    return {"verified": True, "domain": _domain_out(domain)}


@router.patch("/{domain_id}")
async def update_domain(
    domain_id: uuid.UUID,
    body: DomainUpdateRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_org_admin),
) -> dict:
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    if body.notes is not None:
        domain.notes = body.notes
    if body.is_active is not None:
        domain.is_active = body.is_active
    if body.mail_profile is not None:
        domain.mail_profile = body.mail_profile
    if "min_messages_to_enforce" in body.model_fields_set:
        domain.min_messages_to_enforce = body.min_messages_to_enforce
    if body.protection_mode is not None and body.protection_mode != domain.protection_mode:
        if body.protection_mode == ProtectionMode.live:
            org = await get_organization(db, user.organization_id)
            if not org.dns_changes_enabled:
                raise HTTPException(status.HTTP_409_CONFLICT, protection_service.SWITCH_OFF)
            if domain.hosted_dmarc_status == "empty":
                raise HTTPException(status.HTTP_409_CONFLICT, protection_service.EMPTY_HOSTED)
            if domain.hosted_dmarc_status != "ok":
                raise HTTPException(status.HTTP_409_CONFLICT, protection_service.NOT_DELEGATED)
        domain.protection_mode = body.protection_mode
    await db.flush()
    await db.refresh(domain)
    await db.commit()
    return _domain_out(domain)


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_domain(
    domain_id: uuid.UUID,
    delete_reports: bool = False,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_org_admin),
) -> None:
    domain = await get_owned_domain(db, domain_id, user.organization_id)

    if await count_subdomains(db, domain_id) > 0:
        raise HTTPException(status.HTTP_409_CONFLICT, "This domain has subdomains. Remove those first.")

    # A verified domain's reports are its history: they only go when it's
    # archived and the caller asks for it. One that was never verified never
    # owned them: they go back to its parent, or to Detected domains (the
    # report tables set domain_id to NULL).
    verified = domain.verification_status == DomainVerificationStatus.verified
    if verified and delete_reports and not domain.is_active:
        await delete_reports_for_domain(db, domain_id)
    elif verified and await count_reports_for_domain(db, domain_id) > 0:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This domain has report history. Archive it first; an archived domain can be deleted with its reports.",
        )

    had_hosted_address = domain.hosted_report_address is not None
    name = domain.name
    await db.delete(domain)
    await db.flush()
    await attribute_reports(db, user.organization_id, name)
    await db.commit()
    if had_hosted_address:
        await release_authorization_records({domain.name})


# Each one adds a record to the operator's Cloudflare zone.
MAX_HOSTED_ADDRESSES_PER_ORG = 200


@router.post("/{domain_id}/hosted-report-address")
async def get_or_create_hosted_report_address(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> dict:
    """Generates (idempotently returns if already generated) an
    operator-hosted rua= address, for any organization, next to or instead
    of its own mailbox — see app/workers/jobs/hosted_reports_poll_job.py for
    how mail sent to it gets attributed back to this domain."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    # The address comes with a DNS record in the operator's own zone, so
    # only for domains this org has proven it controls.
    if domain.verification_status != DomainVerificationStatus.verified:
        raise HTTPException(status.HTTP_409_CONFLICT, "verify this domain before setting up a hosted reporting address")

    if not settings.hosted_reports_domain or not settings.hosted_reports_mailbox_address:
        raise HTTPException(status.HTTP_409_CONFLICT, "hosted reporting addresses aren't configured on this instance yet")

    await enforce(hosted_address_limiter, str(user.organization_id), "too many requests — please wait and try again")
    if domain.hosted_report_address is None:
        in_use = sum(1 for d in await list_domains_for_org(db, user.organization_id) if d.hosted_report_address)
        if in_use >= MAX_HOSTED_ADDRESSES_PER_ORG:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"an organization can have up to {MAX_HOSTED_ADDRESSES_PER_ORG} hosted reporting addresses",
            )
        # Plus-addressing, not a catch-all: most providers (Exchange Online
        # included) will only route mail-not-otherwise-deliverable to
        # <local>+<tag>@domain if <local>@domain is a real mailbox — an
        # address with an arbitrary random local part (the old scheme here)
        # never resolves anywhere without a domain-wide catch-all, which
        # isn't always available (see hosted_reports_poll_job.py, which
        # only ever reads hosted_reports_mailbox_address's own inbox). So
        # the local part before "+" must be that mailbox's own name, on the
        # mailbox's own domain (settings.hosted_reports_domain).
        mailbox_local_part = settings.hosted_reports_mailbox_address.split("@", 1)[0]
        domain.hosted_report_address = f"{mailbox_local_part}+{secrets.token_hex(6)}@{settings.hosted_reports_domain}"
        await db.flush()
        await db.refresh(domain)
        await db.commit()

    # Every call (not just first creation) — cheap and idempotent, so a
    # transient Cloudflare failure self-heals on the next call instead of
    # requiring separate retry UI.
    provision_result = await ensure_authorization_record(domain.name)

    return {
        "hosted_report_address": domain.hosted_report_address,
        "authorization_record_status": provision_result.status,
        "authorization_record_detail": provision_result.detail,
    }


@router.delete("/{domain_id}/hosted-report-address", status_code=status.HTTP_204_NO_CONTENT)
async def remove_hosted_report_address(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> None:
    """Only while the organization has its own mailbox, so a domain is never
    left without anywhere for its reports to go. Reports already received
    stay; later mail to the old address is skipped by the hosted poll."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    if await get_org_mailbox_connection(db, user.organization_id) is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "connect your own mailbox before removing the hosted address")
    if domain.hosted_report_address is None:
        return
    domain.hosted_report_address = None
    await db.commit()
    await release_authorization_records({domain.name})
