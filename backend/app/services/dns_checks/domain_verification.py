import logging
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_platform_admin_context
from app.db.session import async_session_factory
from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus
from app.repositories.domains import list_pending_domains, mark_pending_subdomains_verified
from app.services.dns_checks.resolver import resolve_txt
from app.services.jobs.advisory_lock import try_advisory_lock

logger = logging.getLogger(__name__)

VERIFICATION_LABEL = "_yadt-verify"
# The name from before the rebrand. Only pending domains are checked (a
# verified domain is never re-checked), so this only matters for a domain
# whose record was published under the old name and isn't verified yet.
LEGACY_VERIFICATION_LABEL = "_dmarc-dashboard-verify"


def verification_record_name(domain_name: str) -> str:
    return f"{VERIFICATION_LABEL}.{domain_name}"


async def verify_domain_ownership(domain_name: str, token: str) -> bool:
    for label in (VERIFICATION_LABEL, LEGACY_VERIFICATION_LABEL):
        values = await resolve_txt(f"{label}.{domain_name}")
        if any(token in value for value in values):
            return True
    return False


async def apply_domain_verification(db: AsyncSession, domain: Domain) -> bool:
    """Runs the DNS TXT ownership check for one domain and, if it passes,
    marks it verified — propagating to any still-pending subdomains if this
    is an apex, same as before. Returns whether the domain ends this call
    verified. Does not commit — caller controls the transaction boundary.
    Shared by the manual POST /domains/{id}/verify endpoint and the
    background sweep below."""
    if domain.verification_status == DomainVerificationStatus.verified:
        return True
    if not await verify_domain_ownership(domain.name, domain.verification_token):
        return False

    now = datetime.now(timezone.utc)
    domain.verification_status = DomainVerificationStatus.verified
    domain.verified_at = now

    if domain.parent_domain_id is None:
        await mark_pending_subdomains_verified(db, domain.id, now)
    return True


_VERIFICATION_SWEEP_LOCK_KEY = 0x56455249  # "VERI"


async def run_domain_verification_sweep() -> None:
    # Same guard as run_dns_check_sweep: a stale-job reclaim must not start
    # a second copy of a sweep that's still running.
    async with try_advisory_lock(_VERIFICATION_SWEEP_LOCK_KEY) as acquired:
        if not acquired:
            logger.info("domain verification sweep already running elsewhere — skipping this trigger")
            return
        await _verify_pending_domains()


async def _verify_pending_domains() -> None:
    """Background counterpart to POST /domains/{id}/verify — DNS TXT
    propagation is often minutes to an hour, so most domains end up
    verified here rather than by the user clicking "Check now" at exactly
    the right moment. Cross-org in one sweep, same is_platform_admin
    bypass forensic_purge.run_retention_purge uses."""
    async with async_session_factory() as db:
        await set_platform_admin_context(db, is_admin=True)
        pending = await list_pending_domains(db)
        verified_count = 0
        for domain in pending:
            domain_id = domain.id
            try:
                async with db.begin_nested():
                    if await apply_domain_verification(db, domain):
                        verified_count += 1
            except Exception:
                logger.exception("domain verification sweep failed for domain %s", domain_id)
        if verified_count:
            await db.commit()
            logger.info("domain verification sweep: verified %d domain(s)", verified_count)
        else:
            await db.rollback()
