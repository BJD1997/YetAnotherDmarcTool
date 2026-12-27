import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.domain import Domain
from app.services.ingestion.parsedmarc_adapter import valid_domain_name


async def match_domain(db: AsyncSession, organization_id: uuid.UUID, published_domain: str) -> uuid.UUID | None:
    """Resolves a report's policy_published/reported domain to a registered
    Domain row: the exact name, else the closest registered ancestor (a report
    for "mail.sub.example.com" matches a registered "example.com"). Returns
    None if nothing matches; the caller stores the report as unmatched."""
    if not valid_domain_name(published_domain):
        return None
    labels = published_domain.strip().lower().rstrip(".").split(".")
    candidates = [".".join(labels[start:]) for start in range(len(labels) - 1)]
    if not candidates:
        return None
    result = await db.execute(
        select(Domain.id)
        .where(Domain.organization_id == organization_id, Domain.name.in_(candidates))
        .order_by(func.length(Domain.name).desc())
        .limit(1)
    )
    return result.scalar_one_or_none()
