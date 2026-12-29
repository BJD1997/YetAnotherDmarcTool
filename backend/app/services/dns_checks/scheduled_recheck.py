"""Shared body for running the full best-practice check suite against one
already-verified domain and persisting the results — used by both the
manual "Recheck" button (POST /domains/{id}/checks/recheck) and the
periodic sweep (run_dns_check_sweep, wired up in app/workers/scheduler.py),
so the two can't drift apart. Caller owns the transaction boundary (flush
happens here so a batch of these can share one commit; nothing here calls
commit itself)."""

import asyncio
import dataclasses
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_platform_admin_context
from app.db.session import async_session_factory
from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.enums import CheckStatus, CheckType, JobStatus, JobType
from app.models.job_run import JobRun
from app.models.organization import Organization
from app.repositories.dns_checks import list_domains_due_for_check, prune_old_runs
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.selectors import list_selectors_for_domain
from app.services.dns_checks import starttls_tls_rpt
from app.services.dns_checks.dmarc_record import remember_record
from app.services.dns_checks.domain_verification import recheck_ownership
from app.services.dns_checks.registry import run_all
from app.services.dns_checks.sweep_stats import SweepClock
from app.services.dns_checks.tls_rpt_check import check_tls_rpt_rua_destination
from app.services.jobs.advisory_lock import try_advisory_lock
from app.services.report_destination import report_destination

logger = logging.getLogger(__name__)

# How stale a domain's last check has to be before the sweep re-runs it.
# Deliberately much coarser than the mailbox-poll interval (10 min): unlike
# new reports, DNS records rarely change, and several of these checks (the
# STARTTLS probe in particular) open a real SMTP connection to the domain's
# own MX hosts — polling every few minutes would mean repeatedly connecting
# to a customer's mail servers for no reason.
DNS_CHECK_STALE_AFTER = timedelta(hours=6)
# One domain can't hold up the sweep for the others.
DOMAIN_CHECK_TIMEOUT = 180
# How often the sweep itself wakes up to look for due domains — deliberately
# more frequent than the staleness window so a newly-verified domain (which
# has no prior check at all, so is always "due") gets its first check
# promptly rather than waiting up to 6h, mirroring domain_verification_sweep's
# own reasoning for onboarding responsiveness.
DNS_CHECK_SWEEP_TICK_SECONDS = 900


# The domain's DNS decides how many findings a check has.
MAX_FINDINGS_PER_TYPE = 50
# Only the latest run is shown; a few older ones are kept.
KEEP_RUNS = 10


def _clean(value):
    """DNS answers can carry NUL, which Postgres text and jsonb refuse."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


@dataclasses.dataclass
class CheckInputs:
    selector_id_by_name: dict
    destination: object
    tls_rpt_rua_status: str | None = None


async def check_inputs(db: AsyncSession, domain: Domain) -> CheckInputs:
    selectors = await list_selectors_for_domain(db, domain.id)
    # One rule for every place that needs it: see app/services/report_destination.py.
    connection = await get_org_mailbox_connection(db, domain.organization_id)
    return CheckInputs({s.selector: s.id for s in selectors}, report_destination(domain, connection))


async def run_checks(domain: Domain, org: Organization, inputs: CheckInputs) -> dict:
    """The DNS/SMTP/HTTPS part: no database."""
    if settings.effective_starttls_mode == "tls_rpt" and inputs.destination is not None:
        inputs.tls_rpt_rua_status = (
            await check_tls_rpt_rua_destination(domain.name, inputs.destination)
        ).status
    return await run_all(
        domain.name,
        list(inputs.selector_id_by_name),
        domain.mail_profile,
        org.spf_all_qualifier_mode,
        inputs.destination,
    )


async def run_and_persist_checks(db: AsyncSession, domain: Domain, org: Organization) -> list[DnsCheckResult]:
    inputs = await check_inputs(db, domain)
    return await persist_checks(db, domain, inputs, await run_checks(domain, org, inputs))


async def persist_checks(
    db: AsyncSession, domain: Domain, inputs: CheckInputs, findings_by_type: dict
) -> list[DnsCheckResult]:
    selector_id_by_name = inputs.selector_id_by_name
    # TLS-RPT mode needs the domain's reports, so it runs here rather than
    # in run_all (which has no DB session).
    if settings.effective_starttls_mode == "tls_rpt":
        findings_by_type[CheckType.starttls] = await starttls_tls_rpt.check(
            db, domain.id, domain.name, inputs.destination, rua_status=inputs.tls_rpt_rua_status
        )

    now = datetime.now(timezone.utc)
    rows = [
        DnsCheckResult(
            organization_id=domain.organization_id,
            domain_id=domain.id,
            check_type=check_type,
            dkim_selector_id=selector_id_by_name.get(finding.subject) if check_type == CheckType.dkim else None,
            subject=_clean(finding.subject)[:255] if finding.subject else finding.subject,
            status=CheckStatus(finding.status),
            summary=_clean(finding.summary),
            details=_clean(finding.details),
            rule_version=finding.rule_version,
            checked_at=now,
        )
        for check_type, findings in findings_by_type.items()
        for finding in findings[:MAX_FINDINGS_PER_TYPE]
    ]
    db.add_all(rows)
    # The check history is pruned; the record itself stays on the domain.
    record = next(
        (f.details["record"] for f in findings_by_type.get(CheckType.dmarc, []) if f.details.get("record")), None
    )
    if record:
        remember_record(domain, record)
    await db.flush()
    if record:
        await db.refresh(domain)
    await prune_old_runs(db, domain.id, KEEP_RUNS)
    return rows


async def _due_domain_ids(db: AsyncSession, cutoff: datetime) -> list[uuid.UUID]:
    return list(await list_domains_due_for_check(db, cutoff))


_DNS_CHECK_SWEEP_LOCK_KEY = 0x444E5343  # "DNSC"


async def run_dns_check_sweep() -> None:
    # The job queue's stale-job reclaim can't tell a crashed sweep from a
    # slow one, so a long sweep can get re-queued while still running. This
    # sweep opens real SMTP connections to customers' mail servers — a
    # second concurrent copy would duplicate every one of those probes.
    async with try_advisory_lock(_DNS_CHECK_SWEEP_LOCK_KEY) as acquired:
        if not acquired:
            logger.info("dns check sweep already running elsewhere — skipping this trigger")
            return
        await _sweep_due_domains()


async def _sweep_due_domains() -> None:
    """Background counterpart to POST /domains/{id}/checks/recheck — runs
    the best-practice check suite for every verified, active domain across
    every org whose latest results are older than DNS_CHECK_STALE_AFTER (or
    that have never been checked at all). Cross-org in one sweep, same
    is_platform_admin bypass run_domain_verification_sweep/
    run_retention_purge use. One domain's checker crashing (e.g. a
    transient DNS timeout) is logged and skipped rather than aborting the
    rest of the sweep.

    Writes one JobRun per tick (job_type=dns_check — see the platform-admin
    "Job runs" page/filter), even on ticks where nothing was due, so that
    view shows the sweep is alive rather than looking dead between
    genuinely-due runs. organization_id/domain_id are left null, same as
    JobRun's own docstring anticipates for this exact sweep — it's a
    cross-org tick, not one org's activity."""
    started_at = datetime.now(timezone.utc)
    checked_count = 0
    failed_count = 0
    error_message: str | None = None

    try:
        async with async_session_factory() as db:
            await set_platform_admin_context(db, is_admin=True)
            cutoff = started_at - DNS_CHECK_STALE_AFTER
            domain_ids = await _due_domain_ids(db, cutoff)
            clock = SweepClock()

            for domain_id in domain_ids:
                domain = await db.get(Domain, domain_id)
                if domain is None:
                    continue
                org = await db.get(Organization, domain.organization_id)
                if org is None:
                    continue
                org_id = org.id
                clock.set_budget(org_id, org.sweep_budget_minutes)
                if clock.over_budget(org_id):
                    # Still due, and among the longest waiting next run.
                    clock.defer(org_id)
                    continue
                started = clock.start()
                try:
                    async with asyncio.timeout(DOMAIN_CHECK_TIMEOUT):
                        await run_and_persist_checks(db, domain, org)
                        await recheck_ownership(db, domain)
                    await db.commit()
                    checked_count += 1
                    clock.done(org_id, started)
                except Exception as exc:
                    logger.exception("dns check sweep failed for domain %s", domain_id)
                    await db.rollback()
                    failed_count += 1
                    clock.done(org_id, started, failed=True, timed_out=isinstance(exc, TimeoutError))
                    await set_platform_admin_context(db, is_admin=True)
                    await db.execute(
                        update(Domain)
                        .where(Domain.id == domain_id)
                        .values(dns_check_failed_at=datetime.now(timezone.utc))
                    )
                    await db.commit()
                await set_platform_admin_context(db, is_admin=True)

            if checked_count:
                logger.info("dns check sweep: checked %d domain(s)", checked_count)
            await set_platform_admin_context(db, is_admin=True)
            await clock.save(db, "dns_sweep_stats")
            await db.commit()
    except Exception as exc:
        logger.exception("dns check sweep crashed")
        error_message = str(exc)[:2000]

    async with async_session_factory() as db:
        await set_platform_admin_context(db, is_admin=True)
        db.add(
            JobRun(
                job_type=JobType.dns_check,
                status=JobStatus.failure if error_message else JobStatus.success,
                started_at=started_at,
                finished_at=datetime.now(timezone.utc),
                error_message=error_message,
                stats={"domains_checked": checked_count, "domains_failed": failed_count},
            )
        )
        await db.commit()
