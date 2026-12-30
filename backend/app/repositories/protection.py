from collections.abc import Sequence
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.domain import Domain
from app.models.enums import ProtectionMode
from app.models.protection import DnsConnection, PolicyChange, ProtectionAnalysis, ProtectionReview
from app.services.pagination import keyset_paginate


async def list_dns_connections(db: AsyncSession, organization_id: UUID) -> Sequence[DnsConnection]:
    result = await db.execute(
        select(DnsConnection).where(DnsConnection.organization_id == organization_id).order_by(DnsConnection.zone_name)
    )
    return result.scalars().all()


def _covers(zone: str, name: str) -> bool:
    return name == zone or name.endswith("." + zone)


async def dns_connection_for(db: AsyncSession, organization_id: UUID, domain_name: str) -> DnsConnection | None:
    """The connection whose zone holds this name; the longest zone wins."""
    name = domain_name.lower().rstrip(".")
    matches = [c for c in await list_dns_connections(db, organization_id) if _covers(c.zone_name, name)]
    return max(matches, key=lambda c: len(c.zone_name), default=None)


async def upsert_dns_connection(
    db: AsyncSession, *, organization_id: UUID, provider: str, zone_name: str, credential: str,
    zone_ref: str | None = None, created_by: UUID | None = None,
) -> DnsConnection:
    """One per zone: a second save replaces provider, credential and zone_ref."""
    new = {"provider": provider, "credential": credential, "zone_ref": zone_ref}
    statement = (
        pg_insert(DnsConnection)
        .values(organization_id=organization_id, zone_name=zone_name, created_by=created_by, **new)
        .on_conflict_do_update(constraint="uq_dns_connections_org_zone", set_={**new, "updated_at": func.now()})
        .returning(DnsConnection)
    )
    result = await db.execute(statement, execution_options={"populate_existing": True})
    return result.scalar_one()


async def delete_dns_connection(db: AsyncSession, organization_id: UUID, connection_id: UUID) -> bool:
    result = await db.execute(
        delete(DnsConnection).where(DnsConnection.id == connection_id, DnsConnection.organization_id == organization_id)
    )
    return result.rowcount > 0


async def live_to_shadow(db: AsyncSession, organization_id: UUID, *, only_unconnected: bool = False) -> int:
    """Every live domain of the organization goes back to shadow; with
    only_unconnected, just those no DNS connection covers anymore."""
    live = (Domain.organization_id == organization_id, Domain.protection_mode == ProtectionMode.live)
    if only_unconnected:
        zones = [c.zone_name for c in await list_dns_connections(db, organization_id)]
        domains = (await db.execute(select(Domain.id, Domain.name).where(*live))).all()
        ids = [d.id for d in domains if not any(_covers(zone, d.name) for zone in zones)]
        if not ids:
            return 0
        live = (*live, Domain.id.in_(ids))
    result = await db.execute(update(Domain).where(*live).values(protection_mode=ProtectionMode.shadow))
    return result.rowcount


async def add_policy_change(db: AsyncSession, **values) -> PolicyChange:
    change = PolicyChange(**values)
    db.add(change)
    await db.flush()
    await db.refresh(change)
    return change


def _newest_first(domain_id: UUID):
    return (
        select(PolicyChange)
        .where(PolicyChange.domain_id == domain_id)
        .order_by(PolicyChange.created_at.desc(), PolicyChange.id.desc())
    )


async def latest_policy_change(db: AsyncSession, domain_id: UUID) -> PolicyChange | None:
    """The newest step, proposed or made. A restore is no step."""
    query = _newest_first(domain_id).where(PolicyChange.kind != "restore")
    return (await db.execute(query.limit(1))).scalar_one_or_none()


async def latest_restore(db: AsyncSession, domain_id: UUID) -> PolicyChange | None:
    query = _newest_first(domain_id).where(PolicyChange.kind == "restore")
    return (await db.execute(query.limit(1).execution_options(populate_existing=True))).scalar_one_or_none()


async def latest_applied_live_step_up(db: AsyncSession, domain_id: UUID) -> PolicyChange | None:
    """The last step up that reached DNS and wasn't taken back."""
    query = _newest_first(domain_id).where(
        PolicyChange.kind == "step_up", PolicyChange.mode == "live", PolicyChange.status.in_(("applied", "verified"))
    )
    return (await db.execute(query.limit(1))).scalar_one_or_none()


async def live_steps_in_force(db: AsyncSession, domain_id: UUID) -> list[PolicyChange]:
    """The steps up made through YADT that still hold, newest first: each
    one started from the record the one before it published."""
    query = _newest_first(domain_id).where(
        PolicyChange.kind == "step_up", PolicyChange.mode == "live", PolicyChange.status.in_(("applied", "verified"))
    )
    chain: list[PolicyChange] = []
    for step in (await db.execute(query.execution_options(populate_existing=True))).scalars():
        if chain and chain[-1].old_record != step.new_record:
            break
        chain.append(step)
    return chain


async def list_policy_changes(
    db: AsyncSession, domain_id: UUID, *, limit: int, before_id: UUID | None = None
) -> tuple[Sequence[PolicyChange], bool]:
    anchor = None
    if before_id is not None:
        anchor = select(PolicyChange.created_at, PolicyChange.id).where(
            PolicyChange.id == before_id, PolicyChange.domain_id == domain_id
        )
    return await keyset_paginate(
        db, select(PolicyChange).where(PolicyChange.domain_id == domain_id),
        order_column=PolicyChange.created_at, id_column=PolicyChange.id, anchor_query=anchor, limit=limit,
    )


async def latest_step_back(db: AsyncSession, domain_id: UUID) -> PolicyChange | None:
    """The last step back that was made or proposed."""
    query = _newest_first(domain_id).where(
        PolicyChange.kind == "step_back", PolicyChange.status.in_(("proposed", "applied", "verified"))
    )
    return (await db.execute(query.limit(1))).scalar_one_or_none()


async def claim_policy_change(db: AsyncSession, change_id: UUID, *, actor: str, known_senders: dict | None) -> bool:
    """proposed -> applied, for whoever gets there first."""
    result = await db.execute(
        update(PolicyChange)
        .where(PolicyChange.id == change_id, PolicyChange.status == "proposed")
        .values(
            status="applied", mode="live", actor=actor, applied_at=datetime.now(timezone.utc), error=None,
            known_senders=known_senders,
        )
    )
    return result.rowcount > 0


async def stored_analysis(db: AsyncSession, domain_id: UUID) -> ProtectionAnalysis | None:
    query = select(ProtectionAnalysis).where(ProtectionAnalysis.domain_id == domain_id)
    return (await db.execute(query.execution_options(populate_existing=True))).scalar_one_or_none()


async def store_analysis(db: AsyncSession, *, organization_id: UUID, domain_id: UUID, result: dict) -> datetime:
    now = datetime.now(timezone.utc)
    await db.execute(
        pg_insert(ProtectionAnalysis)
        .values(organization_id=organization_id, domain_id=domain_id, computed_at=now, result=result)
        .on_conflict_do_update(constraint="uq_protection_analyses_domain", set_={"computed_at": now, "result": result})
    )
    return now


async def reviews_by_key(db: AsyncSession, domain_id: UUID) -> dict[str, str]:
    rows = await db.execute(
        select(ProtectionReview.sender_key, ProtectionReview.status).where(ProtectionReview.domain_id == domain_id)
    )
    return {key: status for key, status in rows.all()}


async def set_review(
    db: AsyncSession, *, organization_id: UUID, domain_id: UUID, sender_key: str, status: str | None,
    reviewed_by: UUID | None,
) -> None:
    """None takes the review away."""
    if status is None:
        await db.execute(
            delete(ProtectionReview).where(
                ProtectionReview.domain_id == domain_id, ProtectionReview.sender_key == sender_key
            )
        )
        return
    new = {"status": status, "reviewed_by": reviewed_by, "reviewed_at": datetime.now(timezone.utc)}
    await db.execute(
        pg_insert(ProtectionReview)
        .values(organization_id=organization_id, domain_id=domain_id, sender_key=sender_key, **new)
        .on_conflict_do_update(constraint="uq_protection_reviews_domain_sender", set_=new)
    )


async def expire_analysis(db: AsyncSession, domain_id: UUID) -> None:
    """The stored analysis is worked out again on the next look. The row
    stays: it holds the engine's memory."""
    await db.execute(
        update(ProtectionAnalysis)
        .where(ProtectionAnalysis.domain_id == domain_id)
        .values(computed_at=datetime(1970, 1, 1, tzinfo=timezone.utc))
    )


async def stored_memory(db: AsyncSession, domain_id: UUID) -> dict | None:
    """What the engine remembers of the domain, however old the analysis is."""
    query = select(ProtectionAnalysis.result["memory"]).where(ProtectionAnalysis.domain_id == domain_id)
    return (await db.execute(query)).scalar_one_or_none()


async def listed_by_domain(db: AsyncSession, domain_ids: Sequence[UUID], field: str) -> dict[UUID, set[str]]:
    """Keys of the senders the stored analysis of each domain lists under
    `field`: new_senders or attention."""
    if not domain_ids:
        return {}
    rows = await db.execute(
        select(ProtectionAnalysis.domain_id, ProtectionAnalysis.result[field]).where(
            ProtectionAnalysis.domain_id.in_(domain_ids)
        )
    )
    return {domain_id: {s["key"] for s in listed or []} for domain_id, listed in rows.all()}


async def new_senders_by_domain(db: AsyncSession, domain_ids: Sequence[UUID]) -> dict[UUID, set[str]]:
    """Keys of the new senders the stored analysis of each domain lists."""
    return await listed_by_domain(db, domain_ids, "new_senders")
