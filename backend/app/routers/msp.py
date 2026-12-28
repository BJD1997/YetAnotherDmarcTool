"""MSP mode: opening customer organizations, and the customer's side of it."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_org_context
from app.db.session import get_db
from app.middleware.tenant_context import get_own_user, require_org_admin
from app.models.enums import UserRole
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.user import User
from app.repositories.organizations import get_organization
from app.repositories.users import get_user_in_org
from app.schemas.msp import MspAccessRequest, StaffRoleRequest
from app.services import msp
from app.services.auth import account_reset, session_manager
from app.services.auth.sign_in_log import client_network_info

router = APIRouter(prefix="/msp", tags=["msp"])


async def _staff_role(db: AsyncSession, user: User) -> tuple[str, Organization]:
    org = await get_organization(db, user.organization_id)
    role = msp.role_of(user, org)
    if role is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only for MSP staff")
    return role, org


async def _end_visit(request: Request, db: AsyncSession) -> None:
    """Leaves the session in the customer's context."""
    session = await session_manager.get_active_user_session(db, request.cookies[settings.session_cookie_name])
    if session.visit_id is None:
        return
    await set_org_context(db, session.visit_organization_id)
    await db.execute(
        update(MspVisit)
        .where(MspVisit.id == session.visit_id, MspVisit.ended_at.is_(None))
        .values(ended_at=func.least(func.now(), MspVisit.started_at + msp.VISIT_MAX))
    )
    session.visit_id = session.visit_organization_id = None
    await db.flush()


@router.get("/customers")
async def list_customers(db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user)) -> list[dict]:
    await _staff_role(db, user)
    rows = await db.execute(select(Organization).order_by(Organization.name))
    return [{"id": str(o.id), "name": o.name, "access": o.msp_access} for o in rows.scalars() if msp.can_be_visited(o)]


@router.post("/customers/{organization_id}/open", status_code=status.HTTP_204_NO_CONTENT)
async def open_customer(
    organization_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user)
) -> None:
    role, org = await _staff_role(db, user)
    customer = await get_organization(db, organization_id)
    if customer is None or not msp.can_be_visited(customer):
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if not customer.msp_access:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "this organization has turned access off")
    await _end_visit(request, db)
    ip_address, _ = client_network_info(request)
    await set_org_context(db, customer.id)
    visit = MspVisit(
        organization_id=customer.id, user_id=user.id, user_email=user.email, msp_name=org.name, role=role,
        ip_address=ip_address, started_at=datetime.now(timezone.utc),
    )
    db.add(visit)
    await db.flush()
    session = await session_manager.get_active_user_session(db, request.cookies[settings.session_cookie_name])
    session.visit_id = visit.id
    session.visit_organization_id = customer.id
    await db.commit()


@router.post("/leave", status_code=status.HTTP_204_NO_CONTENT)
async def leave(request: Request, db: AsyncSession = Depends(get_db), _user: User = Depends(get_own_user)) -> None:
    await _end_visit(request, db)
    await db.commit()


@router.put("/staff/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def set_staff_role(
    user_id: uuid.UUID, body: StaffRoleRequest, request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user),
) -> None:
    role, org = await _staff_role(db, user)
    if role != msp.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only an MSP admin can do this")
    member = await get_user_in_org(db, user_id, org.id)
    if member is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if member.role == UserRole.org_admin:
        raise HTTPException(status.HTTP_409_CONFLICT, "org admins are MSP admins already")
    if member.msp_role != body.role:
        member.msp_role = body.role
        await account_reset.log_account_change(
            db, request, member, f"msp_role_{body.role or 'none'}", actor_email=user.email
        )
    await db.commit()


# --- the customer's side ---


async def _own_admin(db: AsyncSession, user: User | msp.Visitor) -> Organization:
    org = await get_organization(db, user.organization_id)
    if not settings.msp_mode or org.is_operator:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return org


@router.get("/access")
async def get_access(db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)) -> dict:
    org = await _own_admin(db, user)
    visits = await db.execute(
        select(MspVisit).where(MspVisit.organization_id == org.id).order_by(MspVisit.started_at.desc()).limit(50)
    )
    return {
        "allowed": org.msp_access,
        "visits": [
            {
                "id": str(v.id),
                "email": v.user_email,
                "msp_name": v.msp_name,
                "role": v.role,
                "ip_address": v.ip_address,
                "started_at": v.started_at.isoformat(),
                "ended_at": None if msp.is_running(v) else (v.ended_at or v.started_at + msp.VISIT_MAX).isoformat(),
            }
            for v in visits.scalars()
        ],
    }


@router.put("/access", status_code=status.HTTP_204_NO_CONTENT)
async def set_access(
    body: MspAccessRequest, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> None:
    org = await _own_admin(db, user)
    if org.is_demo_read_only:
        raise HTTPException(status.HTTP_403_FORBIDDEN)
    if org.msp_access != body.allowed:
        org.msp_access = body.allowed
        if not body.allowed:
            await db.execute(
                update(MspVisit)
                .where(MspVisit.organization_id == org.id, MspVisit.ended_at.is_(None))
                .values(ended_at=datetime.now(timezone.utc))
            )
        await account_reset.log_account_change(db, request, user, f"msp_access_{'on' if body.allowed else 'off'}")
    await db.commit()
