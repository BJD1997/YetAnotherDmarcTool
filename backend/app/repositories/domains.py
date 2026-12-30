from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus, OrganizationStatus
from app.models.organization import Organization


async def get_owned_domain(db: AsyncSession, domain_id: UUID, organization_id: UUID) -> Domain:
    domain = await db.get(Domain, domain_id)
    if domain is None or domain.organization_id != organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "domain not found")
    return domain


async def list_domains_for_org(db: AsyncSession, organization_id: UUID) -> Sequence[Domain]:
    result = await db.execute(
        select(Domain).where(Domain.organization_id == organization_id).order_by(Domain.name)
    )
    return result.scalars().all()


async def count_domains_for_org(db: AsyncSession, organization_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(Domain).where(Domain.organization_id == organization_id)
    )
    return result.scalar_one()


async def count_verified_domains_for_org(db: AsyncSession, organization_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(Domain).where(
            Domain.organization_id == organization_id,
            Domain.verification_status == DomainVerificationStatus.verified,
        )
    )
    return result.scalar_one()


async def count_hosted_domains_for_org(db: AsyncSession, organization_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(Domain).where(
            Domain.organization_id == organization_id, Domain.hosted_report_address.is_not(None)
        )
    )
    return result.scalar_one()


async def count_subdomains(db: AsyncSession, domain_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(Domain).where(Domain.parent_domain_id == domain_id)
    )
    return result.scalar_one()


async def get_domain_id_by_org_and_name(db: AsyncSession, organization_id: UUID, name: str) -> UUID | None:
    result = await db.execute(select(Domain.id).where(Domain.organization_id == organization_id, Domain.name == name))
    return result.scalar_one_or_none()


async def get_domain_by_org_and_name(db: AsyncSession, organization_id: UUID, name: str) -> Domain | None:
    result = await db.execute(select(Domain).where(Domain.organization_id == organization_id, Domain.name == name))
    return result.scalar_one_or_none()


async def list_domains_with_hosted_report_address(db: AsyncSession) -> Sequence[Domain]:
    result = await db.execute(select(Domain).where(Domain.hosted_report_address.is_not(None)))
    return result.scalars().all()


def take_turns(items, key) -> list:
    """Items grouped by key(item), then one from each group in turn: no
    organization goes first with all of its domains."""
    groups: dict = {}
    for item in items:
        groups.setdefault(key(item), []).append(item)
    queues = list(groups.values())
    ordered = []
    while queues:
        ordered += [queue.pop(0) for queue in queues]
        queues = [queue for queue in queues if queue]
    return ordered


def _unproven():
    return or_(Domain.verification_status == DomainVerificationStatus.pending, Domain.added_without_verification)


async def list_pending_domains(db: AsyncSession, changed_since: datetime | None = None) -> Sequence[Domain]:
    """Domains nobody proved control of yet, in active organizations."""
    query = (
        select(Domain)
        .join(Organization, Organization.id == Domain.organization_id)
        .where(_unproven(), Organization.status == OrganizationStatus.active)
    )
    if changed_since is not None:
        query = query.where(Domain.updated_at >= changed_since)
    result = await db.execute(query.order_by(Domain.created_at))
    return result.scalars().all()


async def mark_pending_subdomains_verified(db: AsyncSession, parent_domain_id: UUID, verified_at: datetime) -> None:
    """Propagates verification to any not yet proven subdomains of an apex
    that just got verified — see apply_domain_verification in
    app/services/dns_checks/domain_verification.py."""
    await db.execute(
        Domain.__table__.update()
        .where(Domain.parent_domain_id == parent_domain_id, _unproven())
        .values(
            verification_status=DomainVerificationStatus.verified, verified_at=verified_at,
            added_without_verification=False,
        )
    )


async def accept_pending_domains(db: AsyncSession, organization_id: UUID) -> int:
    """Lets the organization's waiting domains in without the DNS record."""
    result = await db.execute(
        Domain.__table__.update()
        .where(
            Domain.organization_id == organization_id,
            Domain.verification_status == DomainVerificationStatus.pending,
        )
        .values(verification_status=DomainVerificationStatus.verified, added_without_verification=True)
    )
    return result.rowcount


async def mark_subdomains_pending(db: AsyncSession, parent_domain_id: UUID) -> None:
    await db.execute(
        Domain.__table__.update()
        .where(Domain.parent_domain_id == parent_domain_id, Domain.verification_status == DomainVerificationStatus.verified)
        .values(
            verification_status=DomainVerificationStatus.pending, verified_at=None, added_without_verification=False
        )
    )


async def list_hosted_domain_names_for_org(db: AsyncSession, organization_id: UUID) -> set[str]:
    result = await db.execute(
        select(Domain.name).where(Domain.organization_id == organization_id, Domain.hosted_report_address.is_not(None))
    )
    return set(result.scalars())


async def verified_domain_names(db: AsyncSession, organization_id: UUID) -> list[str]:
    """Domains the organization proved it controls."""
    result = await db.execute(
        select(Domain.name).where(
            Domain.organization_id == organization_id,
            Domain.verification_status == DomainVerificationStatus.verified,
            Domain.added_without_verification.is_(False),
        )
    )
    return [name.lower() for name in result.scalars()]


def email_on_domains(email: str, domains: list[str]) -> bool:
    """Whether the address is on one of `domains` or a subdomain of one."""
    domain = email.rpartition("@")[2].strip().lower().rstrip(".")
    return bool(domain) and any(domain == d or domain.endswith("." + d) for d in domains)
