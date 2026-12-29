import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.middleware.tenant_context import get_current_user, require_org_admin
from app.models.protection import DnsConnection, PolicyChange
from app.models.user import User
from app.repositories import protection as repo
from app.repositories.domains import get_owned_domain
from app.schemas.protection import DnsConnectionRequest
from app.services import msp
from app.services.auth.rate_limit import live_dns_limiter
from app.services.outbound import outside_transaction
from app.services.protection.service import analyse_domain, fetch_published

router = APIRouter(tags=["protection"])


async def require_dns_admin(user: User = Depends(require_org_admin)) -> User:
    """Org admins, and of the MSP's staff only its admins."""
    if isinstance(user, msp.Visitor) and user.msp_role != msp.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only an admin of the provider can change DNS connections")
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


def _change_out(change: PolicyChange) -> dict:
    return {
        "id": str(change.id),
        "created_at": change.created_at.isoformat(),
        "kind": change.kind,
        "mode": change.mode,
        "status": change.status,
        "old_record": change.old_record,
        "new_record": change.new_record,
        "old_policy": change.old_policy,
        "new_policy": change.new_policy,
        "reasons": change.reasons,
        "actor": change.actor,
        "error": change.error,
        "applied_at": change.applied_at.isoformat() if change.applied_at else None,
        "verified_at": change.verified_at.isoformat() if change.verified_at else None,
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
    # Live needs a connection.
    await repo.live_to_shadow(db, user.organization_id, only_unconnected=True)
    await db.commit()


@router.get("/domains/{domain_id}/protection")
async def get_protection(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Senders with verdicts, the what-if per policy, the next step and the
    record it would publish."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    async with outside_transaction(db, user.organization_id, limit=(live_dns_limiter, str(user.id))):
        published = await fetch_published(domain.name)
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    return await analyse_domain(db, domain, published=published)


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
    return {"changes": [_change_out(change) for change in changes], "has_more": has_more}
