"""MSP mode: opening customer organizations, and the customer's side of it."""

import csv
import io
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_org_context
from app.db.session import get_db
from app.middleware.tenant_context import get_own_user, require_org_admin
from app.models.enums import UserRole
from app.models.msp_log import MspEvent, MspRequest
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.session import UserSession
from app.models.user import User
from app.repositories import msp as msp_repo
from app.repositories.domains import accept_pending_domains
from app.repositories.notifications import insert_if_new
from app.repositories.organizations import get_organization
from app.repositories.users import get_user_in_org
from app.schemas.msp import MspAccessRequest, StaffRoleRequest, VerificationRequest, VisitDecision, VisitRequest
from app.services import msp
from app.services.auth import account_reset, session_manager
from app.services.auth.rate_limit import enforce, msp_request_limiter
from app.services.auth.sign_in_log import client_network_info
from app.services.notifications.refresh import MSP_REQUEST

router = APIRouter(prefix="/msp", tags=["msp"])


async def _staff_role(db: AsyncSession, user: User) -> tuple[str, Organization]:
    org = await get_organization(db, user.organization_id)
    role = msp.role_of(user, org)
    if role is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only for MSP staff")
    return role, org


async def _own_session(request: Request, db: AsyncSession) -> UserSession:
    return await session_manager.get_active_user_session(db, request.cookies[settings.session_cookie_name])


async def _customer(db: AsyncSession, organization_id: uuid.UUID) -> Organization:
    customer = await get_organization(db, organization_id)
    if customer is None or not msp.can_be_visited(customer):
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if customer.msp_access == "off":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "this organization has turned access off")
    return customer


def _request_state(request: MspRequest | None) -> str | None:
    if request is None:
        return None
    if msp.is_waiting(request):
        return "waiting"
    if msp.may_use(request):
        return "approved"
    recent = request.decided_at and request.decided_at > datetime.now(timezone.utc) - msp.APPROVAL_LASTS
    return "refused" if recent and not request.approved else None


@router.get("/customers")
async def list_customers(db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user)) -> list[dict]:
    await _staff_role(db, user)
    requests = await msp_repo.latest_requests(db, user.id)
    rows = await db.execute(select(Organization).order_by(Organization.name))
    return [
        {
            "id": str(o.id), "name": o.name, "access": o.msp_access, "request": _request_state(requests.get(o.id)),
            "verification_off_until": msp.verification_off_until(o),
        }
        for o in rows.scalars() if msp.can_be_visited(o)
    ]


@router.post("/customers/{organization_id}/request", status_code=status.HTTP_204_NO_CONTENT)
async def request_visit(
    organization_id: uuid.UUID, body: VisitRequest, request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user),
) -> None:
    """Ask a customer that approves each visit. One open request at a time."""
    _, org = await _staff_role(db, user)
    customer = await _customer(db, organization_id)
    if customer.msp_access != "ask":
        raise HTTPException(status.HTTP_409_CONFLICT, "this organization doesn't need to approve visits")
    if _request_state((await msp_repo.latest_requests(db, user.id)).get(customer.id)) in ("waiting", "approved"):
        raise HTTPException(status.HTTP_409_CONFLICT, "you already asked")
    await enforce(msp_request_limiter, str(user.id), "too many requests: please wait and try again")
    await set_org_context(db, customer.id)
    asked = MspRequest(
        organization_id=customer.id, msp_organization_id=org.id, user_id=user.id, user_email=user.email,
        msp_name=org.name, reason=body.reason.replace("\x00", ""),
    )
    db.add(asked)
    await db.flush()
    await insert_if_new(
        db, customer.id, MSP_REQUEST, str(asked.id), None, {"email": user.email, "msp_name": org.name}
    )
    await msp_repo.add_event(
        db, organization_id=customer.id, msp_organization_id=org.id, user_id=user.id, user_email=user.email,
        kind="access", action="Asked for access", details=asked.reason, ip_address=client_network_info(request)[0],
    )
    await db.commit()


@router.post("/customers/{organization_id}/open", status_code=status.HTTP_204_NO_CONTENT)
async def open_customer(
    organization_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user)
) -> None:
    role, org = await _staff_role(db, user)
    customer = await _customer(db, organization_id)
    ip_address, _ = client_network_info(request)
    session = await _own_session(request, db)
    await msp_repo.end_visit(db, session, ip_address)
    await set_org_context(db, customer.id)
    now = datetime.now(timezone.utc)
    if customer.msp_access == "ask":
        # In one statement, so two tabs can't both use it.
        used = await db.execute(
            update(MspRequest)
            .where(
                MspRequest.organization_id == customer.id, MspRequest.user_id == user.id,
                MspRequest.approved.is_(True), MspRequest.used_at.is_(None),
                MspRequest.decided_at > now - msp.APPROVAL_LASTS,
            )
            .values(used_at=now)
            .returning(MspRequest.id)
        )
        if not used.all():
            raise HTTPException(status.HTTP_403_FORBIDDEN, "this organization has to approve your visit first")
    visit = MspVisit(
        organization_id=customer.id, user_id=user.id, user_email=user.email, msp_name=org.name, role=role,
        ip_address=ip_address, started_at=now,
    )
    db.add(visit)
    await db.flush()
    session.visit_id = visit.id
    session.visit_organization_id = customer.id
    await msp_repo.add_event(
        db, organization_id=customer.id, msp_organization_id=org.id, user_id=user.id, user_email=user.email,
        visit_id=visit.id, kind="access", action=f"Opened as {role}", ip_address=ip_address,
    )
    await db.commit()


@router.put("/customers/{organization_id}/verification", status_code=status.HTTP_204_NO_CONTENT)
async def set_verification(
    organization_id: uuid.UUID, body: VerificationRequest, request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user),
) -> None:
    """Skip DNS verification for one customer for a while, or turn it back on."""
    role, org = await _staff_role(db, user)
    if role != msp.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only an MSP admin can do this")
    customer = await _customer(db, organization_id)
    await set_org_context(db, customer.id)
    details = ""
    if body.off_for_days is None:
        if not msp.verification_off(customer):
            return
        customer.verification_off_until = None
        action = "Turned DNS verification back on"
    else:
        until = datetime.now(timezone.utc) + timedelta(days=body.off_for_days)
        customer.verification_off_until = until
        action = f"Turned DNS verification off until {until:%Y-%m-%d %H:%M} UTC"
        if accepted := await accept_pending_domains(db, customer.id):
            details = f"{accepted} waiting domain{'s' if accepted > 1 else ''} added without verification"
    await msp_repo.add_event(
        db, organization_id=customer.id, msp_organization_id=org.id, user_id=user.id, user_email=user.email,
        kind="change", action=action, details=details, ip_address=client_network_info(request)[0],
    )
    await db.commit()


@router.post("/leave", status_code=status.HTTP_204_NO_CONTENT)
async def leave(request: Request, db: AsyncSession = Depends(get_db), _user: User = Depends(get_own_user)) -> None:
    await msp_repo.end_visit(db, await _own_session(request, db), client_network_info(request)[0])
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
        "access": org.msp_access,
        "verification_off_until": msp.verification_off_until(org),
        "requests": [
            {
                "id": str(r.id),
                "email": r.user_email,
                "msp_name": r.msp_name,
                "reason": r.reason,
                "created_at": r.created_at.isoformat(),
            }
            for r in await msp_repo.waiting_requests(db, org.id)
        ],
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
    if org.msp_access != body.access:
        org.msp_access = body.access
        if body.access == "off":
            org.verification_off_until = None
            await db.execute(
                update(MspVisit)
                .where(MspVisit.organization_id == org.id, MspVisit.ended_at.is_(None))
                .values(ended_at=datetime.now(timezone.utc))
            )
        await _log_by_customer(db, request, user, None, f"Set provider access to: {ACCESS_TEXT[body.access]}")
        await account_reset.log_account_change(db, request, user, f"msp_access_{body.access}")
    await db.commit()


ACCESS_TEXT = {"always": "always", "ask": "approve each visit", "off": "not at all"}


async def _log_by_customer(
    db: AsyncSession, request: Request, user: User, msp_organization_id: uuid.UUID | None, action: str, details: str = ""
) -> None:
    await msp_repo.add_event(
        db, organization_id=user.organization_id, msp_organization_id=msp_organization_id, user_id=user.id,
        user_email=user.email, kind="access", action=action, details=details,
        ip_address=client_network_info(request)[0],
    )


@router.post("/requests/{request_id}/decide", status_code=status.HTTP_204_NO_CONTENT)
async def decide_request(
    request_id: uuid.UUID, body: VisitDecision, request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin),
) -> None:
    org = await _own_admin(db, user)
    asked = await db.scalar(
        select(MspRequest).where(MspRequest.id == request_id, MspRequest.organization_id == org.id).with_for_update()
    )
    if asked is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if not msp.is_waiting(asked):
        raise HTTPException(status.HTTP_409_CONFLICT, "this request was already answered or is too old")
    asked.decided_at, asked.decided_by, asked.approved = datetime.now(timezone.utc), user.email, body.approve
    await _log_by_customer(
        db, request, user, asked.msp_organization_id,
        f"{'Approved' if body.approve else 'Refused'} a visit by {asked.user_email}"[:120], asked.reason,
    )
    await db.commit()


# --- the log, from both sides ---

EXPORT_MAX = 50_000


@dataclass
class LogFilters:
    created_from: datetime | None = Query(None, alias="from")
    created_to: datetime | None = Query(None, alias="to")
    user: str | None = Query(None, max_length=320)
    organization_id: uuid.UUID | None = Query(None)
    kind: Literal["access", "view", "change"] | None = Query(None)
    result: Literal["ok", "refused", "failed", "started"] | None = Query(None)


async def _msp_scope(db: AsyncSession = Depends(get_db), user: User = Depends(get_own_user)):
    """Everything this MSP's staff did, at every customer."""
    role, org = await _staff_role(db, user)
    if role != msp.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only an MSP admin can do this")
    return MspEvent.msp_organization_id == org.id


async def _customer_scope(db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)):
    org = await _own_admin(db, user)
    return MspEvent.organization_id == org.id


def _event_out(event: MspEvent, customer: str) -> dict:
    return {
        "id": str(event.id),
        "created_at": event.created_at.isoformat(),
        "customer": customer,
        "email": event.user_email,
        "kind": event.kind,
        "action": event.action,
        "subject": event.subject,
        "details": event.details,
        "result": event.result,
        "ip_address": event.ip_address,
    }


async def _page(db: AsyncSession, scope, filters: LogFilters, limit: int, before_id: uuid.UUID | None) -> dict:
    rows, has_more = await msp_repo.list_events(db, scope, limit=limit, before_id=before_id, **vars(filters))
    return {"events": [_event_out(event, name) for event, name in rows], "has_more": has_more}


def _cell(value: str | None) -> str:
    """Text a spreadsheet would run as a formula gets a leading '."""
    return f"'{value}" if value and value[0] in "=+-@\t\r" else value or ""


async def _csv(db: AsyncSession, scope, filters: LogFilters) -> Response:
    rows, _ = await msp_repo.list_events(db, scope, limit=EXPORT_MAX, **vars(filters))
    out = io.StringIO()
    writer = csv.writer(out)
    columns = ["created_at", "customer", "email", "kind", "action", "subject", "details", "result", "ip_address"]
    writer.writerow(columns)
    for event, name in rows:
        line = _event_out(event, name)
        writer.writerow([_cell(line[column]) for column in columns])
    return Response(
        out.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="provider-access-log.csv"'},
    )


@router.get("/log")
async def msp_log(
    filters: LogFilters = Depends(), limit: int = Query(50, ge=1, le=200), before_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db), scope=Depends(_msp_scope),
) -> dict:
    return await _page(db, scope, filters, limit, before_id)


@router.get("/log/export")
async def export_msp_log(
    filters: LogFilters = Depends(), db: AsyncSession = Depends(get_db), scope=Depends(_msp_scope)
) -> Response:
    return await _csv(db, scope, filters)


@router.get("/access/log")
async def customer_log(
    filters: LogFilters = Depends(), limit: int = Query(50, ge=1, le=200), before_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db), scope=Depends(_customer_scope),
) -> dict:
    return await _page(db, scope, filters, limit, before_id)


@router.get("/access/log/export")
async def export_customer_log(
    filters: LogFilters = Depends(), db: AsyncSession = Depends(get_db), scope=Depends(_customer_scope)
) -> Response:
    return await _csv(db, scope, filters)
