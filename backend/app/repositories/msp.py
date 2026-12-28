import uuid
from collections.abc import Sequence
from datetime import datetime, timezone

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_org_context
from app.models.msp_log import MspEvent, MspRequest
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.session import UserSession
from app.services import msp
from app.services.pagination import keyset_paginate


def _clean(value: object, limit: int) -> str:
    return str(value or "").replace("\x00", "")[:limit]


async def add_event(
    db: AsyncSession, *, organization_id: uuid.UUID, msp_organization_id: uuid.UUID | None, user_id: uuid.UUID,
    user_email: str, kind: str, action: str, visit_id: uuid.UUID | None = None, subject: str = "", details: str = "",
    result: str = "ok", ip_address: str | None = None,
) -> uuid.UUID:
    """In the customer's context. The same view again in one visit adds nothing."""
    event_id = uuid.uuid4()
    await db.execute(
        pg_insert(MspEvent)
        .values(
            id=event_id, organization_id=organization_id, msp_organization_id=msp_organization_id, user_id=user_id,
            user_email=user_email, visit_id=visit_id, kind=kind, action=_clean(action, 120),
            subject=_clean(subject, 255), details=_clean(details, 300), result=result, ip_address=ip_address,
        )
        .on_conflict_do_nothing(
            # Literal: with a bound value a cached plan no longer matches the index.
            index_elements=["visit_id", "action", "subject"], index_where=text("kind = 'view'")
        )
    )
    return event_id


async def end_visit(db: AsyncSession, session: UserSession, ip_address: str | None) -> None:
    """Ends the session's visit, if it has one, and leaves the transaction in
    the customer's context."""
    if session.visit_id is None:
        return
    await set_org_context(db, session.visit_organization_id)
    ended = await db.execute(
        update(MspVisit)
        .where(MspVisit.id == session.visit_id, MspVisit.ended_at.is_(None))
        .values(ended_at=func.least(func.now(), MspVisit.started_at + msp.VISIT_MAX))
        .returning(MspVisit.user_email)
    )
    if (email := ended.scalar_one_or_none()) is not None:
        await add_event(
            db, organization_id=session.visit_organization_id, msp_organization_id=session.organization_id,
            user_id=session.user_id, user_email=email, visit_id=session.visit_id, kind="access", action="Left",
            ip_address=ip_address,
        )
    session.visit_id = session.visit_organization_id = None
    await db.flush()


async def latest_requests(db: AsyncSession, user_id: uuid.UUID) -> dict[uuid.UUID, MspRequest]:
    """Per customer, this user's newest request."""
    rows = await db.execute(
        select(MspRequest)
        .where(MspRequest.user_id == user_id)
        .distinct(MspRequest.organization_id)
        .order_by(MspRequest.organization_id, MspRequest.created_at.desc())
    )
    return {r.organization_id: r for r in rows.scalars()}


async def waiting_requests(db: AsyncSession, organization_id: uuid.UUID) -> Sequence[MspRequest]:
    rows = await db.execute(
        select(MspRequest)
        .where(
            MspRequest.organization_id == organization_id, MspRequest.decided_at.is_(None),
            MspRequest.created_at > datetime.now(timezone.utc) - msp.REQUEST_WAITS,
        )
        .order_by(MspRequest.created_at)
    )
    return rows.scalars().all()


async def list_events(
    db: AsyncSession, scope, *, limit: int, before_id: uuid.UUID | None = None, created_from: datetime | None = None,
    created_to: datetime | None = None, user: str | None = None, organization_id: uuid.UUID | None = None,
    kind: str | None = None, result: str | None = None,
) -> tuple[Sequence, bool]:
    """(MspEvent, customer's name) rows, newest first."""
    query = select(MspEvent, Organization.name).join(Organization, Organization.id == MspEvent.organization_id).where(scope)
    if created_from is not None:
        query = query.where(MspEvent.created_at >= created_from)
    if created_to is not None:
        query = query.where(MspEvent.created_at < created_to)
    if user:
        query = query.where(MspEvent.user_email.icontains(user.strip(), autoescape=True))
    if organization_id is not None:
        query = query.where(MspEvent.organization_id == organization_id)
    if kind is not None:
        query = query.where(MspEvent.kind == kind)
    if result is not None:
        query = query.where(MspEvent.result == result)
    anchor = None
    if before_id is not None:
        anchor = select(MspEvent.created_at, MspEvent.id).where(MspEvent.id == before_id, scope)
    return await keyset_paginate(
        db, query, order_column=MspEvent.created_at, id_column=MspEvent.id, anchor_query=anchor, limit=limit, scalar=False
    )


async def delete_older_than(db: AsyncSession, cutoff: datetime) -> int:
    count = 0
    for model, column in (
        (MspEvent, MspEvent.created_at),
        (MspRequest, MspRequest.created_at),
        (MspVisit, MspVisit.started_at),
    ):
        count += (await db.execute(delete(model).where(column < cutoff))).rowcount
    return count
