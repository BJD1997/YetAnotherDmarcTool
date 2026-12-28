import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_platform_admin_context
from app.db.session import async_session_factory
from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus
from app.models.organization import Organization
from app.repositories.domains import (
    list_pending_domains,
    mark_pending_subdomains_verified,
    mark_subdomains_pending,
    take_turns,
)
from app.services.dns_checks.resolver import DnsLookupError, resolve_mx, resolve_txt
from app.services.dns_checks.sweep_stats import SweepClock
from app.services.jobs.advisory_lock import try_advisory_lock

logger = logging.getLogger(__name__)

VERIFICATION_LABEL = "_yadt-verify"
# The name from before the rebrand.
LEGACY_VERIFICATION_LABEL = "_dmarc-dashboard-verify"
# After an MX change without the verification record, how long the domain
# stays verified (with a warning) before it goes back to pending.
OWNERSHIP_RECHECK_GRACE = timedelta(days=30)
# The hourly sweep checks a pending domain for this long after it was added
# or last changed; after that only "Check now" does.
PENDING_SWEEP_DAYS = timedelta(days=30)
VERIFY_TIMEOUT_SECONDS = 15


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
    marks it verified — propagating to any not yet proven subdomains if this
    is an apex, same as before. Returns whether control of the domain is
    proven at the end of this call. Does not commit — caller controls the transaction boundary.
    Shared by the manual POST /domains/{id}/verify endpoint and the
    background sweep below."""
    if domain.verification_status == DomainVerificationStatus.verified and not domain.added_without_verification:
        if domain.ownership_recheck_since is not None and await verify_domain_ownership(
            domain.name, domain.verification_token
        ):
            domain.ownership_recheck_since = None
            domain.verified_mx = None
        return True
    if not await verify_domain_ownership(domain.name, domain.verification_token):
        return False

    now = datetime.now(timezone.utc)
    domain.verification_status = DomainVerificationStatus.verified
    domain.verified_at = now
    domain.added_without_verification = False

    if domain.parent_domain_id is None:
        await mark_pending_subdomains_verified(db, domain.id, now)
    return True


def _mx_hosts(records: list[tuple[int, str]]) -> str:
    return ",".join(sorted({host.lower() for _preference, host in records}))


async def recheck_ownership(db: AsyncSession, domain: Domain, now: datetime | None = None) -> None:
    """For a verified top-level domain: when its MX records differ from the
    ones seen while verified, the verification record must still be there.
    Without it the domain shows a warning for OWNERSHIP_RECHECK_GRACE, then
    goes back to pending, with its subdomains. Does not commit."""
    if domain.verification_status != DomainVerificationStatus.verified or domain.parent_domain_id is not None:
        return
    if domain.added_without_verification:
        return
    now = now or datetime.now(timezone.utc)
    try:
        current = _mx_hosts(await resolve_mx(domain.name))
    except DnsLookupError:
        return
    if domain.verified_mx is None:
        domain.verified_mx = current
        return
    if current == domain.verified_mx:
        domain.ownership_recheck_since = None
        return
    if await verify_domain_ownership(domain.name, domain.verification_token):
        domain.verified_mx = current
        domain.ownership_recheck_since = None
        return
    if domain.ownership_recheck_since is None:
        domain.ownership_recheck_since = now
        logger.info("domain %s: MX changed and the verification record is missing", domain.id)
        return
    if now - domain.ownership_recheck_since < OWNERSHIP_RECHECK_GRACE:
        return
    logger.info("domain %s: back to pending, ownership not shown again after an MX change", domain.id)
    await mark_unverified(db, domain)


async def mark_unverified(db: AsyncSession, domain: Domain) -> None:
    domain.verification_status = DomainVerificationStatus.pending
    domain.verified_at = None
    domain.verified_mx = None
    domain.ownership_recheck_since = None
    await mark_subdomains_pending(db, domain.id)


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
        since = datetime.now(timezone.utc) - PENDING_SWEEP_DAYS
        pending = [
            (d.id, d.organization_id)
            for d in take_turns(await list_pending_domains(db, changed_since=since), key=lambda d: d.organization_id)
        ]
        budgets = {
            org.id: org.sweep_budget_minutes
            for org in (
                await db.execute(select(Organization).where(Organization.id.in_({o for _d, o in pending})))
            ).scalars()
        }
        await db.commit()
        clock = SweepClock()
        for org_id, minutes in budgets.items():
            clock.set_budget(org_id, minutes)
        verified_count = 0
        for domain_id, org_id in pending:
            if clock.over_budget(org_id):
                clock.defer(org_id)
                continue
            started = clock.start()
            try:
                await set_platform_admin_context(db, is_admin=True)
                domain = await db.get(Domain, domain_id)
                if domain is None or (
                    domain.verification_status == DomainVerificationStatus.verified
                    and not domain.added_without_verification
                ):
                    await db.rollback()
                    continue
                async with asyncio.timeout(VERIFY_TIMEOUT_SECONDS):
                    verified = await apply_domain_verification(db, domain)
                await db.commit()
                verified_count += verified
                clock.done(org_id, started)
            except Exception as exc:
                await db.rollback()
                logger.exception("domain verification sweep failed for domain %s", domain_id)
                clock.done(org_id, started, failed=True, timed_out=isinstance(exc, TimeoutError))
        await set_platform_admin_context(db, is_admin=True)
        await clock.save(db, "verify_sweep_stats")
        await db.commit()
        if verified_count:
            logger.info("domain verification sweep: verified %d domain(s)", verified_count)
