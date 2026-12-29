import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.middleware.tenant_context import get_current_user, require_org_admin
from app.models.enums import UserRole
from app.models.protection import DnsConnection, PolicyChange
from app.models.user import User
from app.repositories import protection as repo
from app.repositories.domains import get_owned_domain
from app.schemas.protection import DnsConnectionRequest, ProtectionReviewRequest, PublishRecordRequest
from app.services import msp
from app.services.auth.rate_limit import enforce, live_dns_limiter, recheck_limiter
from app.services.outbound import outside_transaction
from app.services.protection import service
from app.services.protection.service import fetch_published

router = APIRouter(tags=["protection"])


async def require_dns_admin(user: User = Depends(require_org_admin)) -> User:
    """Org admins, and of the MSP's staff only its admins."""
    if isinstance(user, msp.Visitor) and user.msp_role != msp.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, service.ADMIN_ONLY)
    return user


def _connection_out(connection: DnsConnection) -> dict:
    return {
        "id": str(connection.id),
        "provider": connection.provider,
        "zone_name": connection.zone_name,
        "zone_ref": connection.zone_ref,
        "created_at": connection.created_at.isoformat(),
        "updated_at": connection.updated_at.isoformat(),
    }


@router.get("/dns-connections")
async def list_dns_connections(db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)) -> list[dict]:
    return [_connection_out(c) for c in await repo.list_dns_connections(db, user.organization_id)]


@router.put("/dns-connections")
async def save_dns_connection(
    body: DnsConnectionRequest, db: AsyncSession = Depends(get_db), user: User = Depends(require_dns_admin)
) -> dict:
    connection = await repo.upsert_dns_connection(
        db, organization_id=user.organization_id, provider=body.provider, zone_name=body.zone_name,
        credential=body.credential, zone_ref=body.zone_ref,
        created_by=None if isinstance(user, msp.Visitor) else user.id,
    )
    out = _connection_out(connection)
    await db.commit()
    return out


@router.delete("/dns-connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_dns_connection(
    connection_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_dns_admin)
) -> None:
    if not await repo.delete_dns_connection(db, user.organization_id, connection_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS connection not found")
    await db.commit()


def _refusal(user: User) -> str | None:
    """Why this person may not change DNS; None when they may."""
    if user.role != UserRole.org_admin:
        return service.ORG_ADMIN_ONLY
    if isinstance(user, msp.Visitor) and user.msp_role != msp.ADMIN:
        return service.ADMIN_ONLY
    return None


async def _recomputed(db: AsyncSession, domain_id: uuid.UUID, user: User) -> dict:
    """Looks the record up, runs the engine, stores and returns the outcome. Commits."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    async with outside_transaction(db, user.organization_id):
        published = await fetch_published(domain.name)
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    result, computed_at = await service.refresh_analysis(db, domain, published=published)
    return await _shown(db, domain, user, result, computed_at)


async def _shown(db: AsyncSession, domain, user: User, result: dict | None = None, computed_at=None, **extra) -> dict:
    """The analysis as the page shows it, from the stored one when none is given. Commits."""
    if result is None:
        stored = await service.fresh_stored(db, domain)
        if stored is None:
            return {**await _recomputed(db, domain.id, user), **extra}
        result, computed_at = stored
    out = await service.view(db, domain, result, computed_at, refusal=_refusal(user))
    await db.commit()
    return {**out, **extra}


@router.get("/domains/{domain_id}/protection")
async def get_protection(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Senders with verdicts, the what-if per policy, the next step and the
    record it would publish. From the stored analysis when it is younger
    than a day."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    if await service.fresh_stored(db, domain) is None:
        await enforce(live_dns_limiter, str(user.id), "too many requests — please wait and try again")
    return await _shown(db, domain, user)


@router.post("/domains/{domain_id}/protection/refresh")
async def refresh_protection(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> dict:
    await get_owned_domain(db, domain_id, user.organization_id)
    await enforce(recheck_limiter, str(user.organization_id), "too many requests — please wait and try again")
    return await _recomputed(db, domain_id, user)


@router.put("/domains/{domain_id}/protection/reviews")
async def review_sender(
    domain_id: uuid.UUID,
    body: ProtectionReviewRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_org_admin),
) -> dict:
    """Approves or blocks a sender by its key; null takes the review away."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    await enforce(live_dns_limiter, str(user.id), "too many requests — please wait and try again")
    await repo.set_review(
        db, organization_id=domain.organization_id, domain_id=domain.id, sender_key=body.sender_key,
        status=body.status, reviewed_by=None if isinstance(user, msp.Visitor) else user.id,
    )
    return await _recomputed(db, domain_id, user)


@router.post("/domains/{domain_id}/protection/delegation/check")
async def check_delegation(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> dict:
    """Checks the CNAME at _dmarc; copies the current record to the hosted
    record, or puts the last record back when it is empty. Returns the
    analysis; its `delegation` also has what the check found (`detail`,
    `prepared`)."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    await enforce(recheck_limiter, str(user.organization_id), "too many requests — please wait and try again")
    checked = await service.check_delegation(db, domain, str(user.id), retries=service.CONFIRM_RETRIES)
    out = await _shown(db, domain, user)
    return {**out, "delegation": {**out["delegation"], **checked}}


@router.post("/domains/{domain_id}/protection/delegation/publish")
async def publish_hosted_record(
    domain_id: uuid.UUID,
    body: PublishRecordRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_dns_admin),
) -> dict:
    """Publishes the record the page showed at an empty hosted record.
    Returns the analysis, with what was done as `change`."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    await enforce(recheck_limiter, str(user.organization_id), "too many requests — please wait and try again")
    try:
        change = await service.publish_by_hand(db, domain, str(user.id), body.record, retries=service.CONFIRM_RETRIES)
    except service.Refused as exc:
        await db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    out = service.change_out(change)
    await db.flush()
    return await _shown(db, domain, user, change=out)


@router.post("/domains/{domain_id}/protection/changes/{change_id}/apply")
async def apply_policy_change(
    domain_id: uuid.UUID,
    change_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_dns_admin),
) -> dict:
    """Publishes a proposed record. The change comes back as it ended:
    verified, applied (not read back yet) or failed with `error`."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    change = await db.get(PolicyChange, change_id)
    if change is None or change.domain_id != domain.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "policy change not found")
    await enforce(recheck_limiter, str(user.organization_id), "too many requests — please wait and try again")
    try:
        change = await service.apply_change(db, change, str(user.id), retries=service.CONFIRM_RETRIES)
    except service.Refused as exc:
        await db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    out = service.change_out(change)
    await db.commit()
    return out


@router.post("/domains/{domain_id}/protection/step-back")
async def step_policy_back(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_dns_admin)
) -> dict:
    """Puts back the record from before the last step up. Returns the
    analysis, with the step back as `change`."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    await enforce(recheck_limiter, str(user.organization_id), "too many requests — please wait and try again")
    try:
        change = await service.step_back(
            db, domain, str(user.id), ["Stepped back by hand."], retries=service.CONFIRM_RETRIES
        )
    except service.Refused as exc:
        await db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    out = service.change_out(change)
    await db.flush()
    return await _shown(db, domain, user, change=out)


@router.get("/domains/{domain_id}/protection/changes")
async def list_policy_changes(
    domain_id: uuid.UUID,
    limit: int = Query(50, ge=1, le=200),
    before_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    changes, has_more = await repo.list_policy_changes(db, domain.id, limit=limit, before_id=before_id)
    return {"changes": [service.change_out(change) for change in changes], "has_more": has_more}
