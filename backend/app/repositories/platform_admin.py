"""Platform-admin repository functions — every function below is
cross-tenant by design (no organization_id filter of its own) and assumes
the caller has already established the platform-admin RLS bypass via
get_current_platform_admin (sets app.is_platform_admin=true on the
transaction) before calling. None of these functions are safe to call
from a regular org-scoped request context."""

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import case, exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dmarc_aggregate import DmarcAggregateReport
from app.models.domain import Domain
from app.models.enums import JobStatus, JobType, OrganizationStatus
from app.models.job_run import JobRun
from app.models.organization import Organization
from app.models.platform_admin import PlatformAdmin
from app.models.platform_admin_mfa_pending_challenge import PlatformAdminMfaPendingChallenge
from app.models.platform_admin_recovery_code import PlatformAdminRecoveryCode
from app.services.pagination import keyset_paginate

JOB_ERROR_WINDOW_DAYS = 7


async def get_platform_admin_by_email(db: AsyncSession, email: str) -> PlatformAdmin | None:
    result = await db.execute(select(PlatformAdmin).where(func.lower(PlatformAdmin.email) == email.strip().lower()))
    return result.scalars().first()


async def get_admin_mfa_pending_challenge(db: AsyncSession, token_hash: str) -> PlatformAdminMfaPendingChallenge | None:
    result = await db.execute(
        select(PlatformAdminMfaPendingChallenge).where(PlatformAdminMfaPendingChallenge.token_hash == token_hash)
    )
    return result.scalar_one_or_none()


async def get_unused_admin_recovery_code(
    db: AsyncSession, platform_admin_id: UUID, code_hash: str
) -> PlatformAdminRecoveryCode | None:
    result = await db.execute(
        select(PlatformAdminRecoveryCode).where(
            PlatformAdminRecoveryCode.platform_admin_id == platform_admin_id,
            PlatformAdminRecoveryCode.code_hash == code_hash,
            PlatformAdminRecoveryCode.used_at.is_(None),
        )
    )
    return result.scalar_one_or_none()


async def list_all_organizations(
    db: AsyncSession, *, limit: int, before_id: UUID | None, search: str | None
) -> tuple[Sequence[Organization], bool]:
    """Keyset-paginated ascending by (name, id) — alphabetical, matching
    how an admin scans for a specific org by name, rather than
    newest-first (which would bury most orgs behind whichever were most
    recently created)."""
    query = select(Organization)
    if search:
        query = query.where(Organization.name.ilike(f"%{search}%"))

    anchor_query = None
    if before_id is not None:
        anchor_query = select(Organization.name, Organization.id).where(Organization.id == before_id)

    return await keyset_paginate(
        db, query, order_column=Organization.name, id_column=Organization.id,
        anchor_query=anchor_query, limit=limit, descending=False,
    )


async def list_all_organization_names(db: AsyncSession) -> Sequence:
    """Lightweight, deliberately unpaginated id+name listing for
    picker/lookup UI (e.g. Admin Job Runs' organization filter and name
    lookup) — unlike list_all_organizations, this always returns every
    organization regardless of count, since a picker needs the complete
    set to be useful, not one page of it. Real-world org counts are in
    the hundreds, not large enough to justify pagination for a plain
    id+name projection."""
    result = await db.execute(select(Organization.id, Organization.name).order_by(Organization.name))
    return result.all()


async def org_aggregates(db: AsyncSession, org_ids: list[UUID]) -> dict[UUID, dict]:
    """Batched per-org rollups for the admin organizations list — one GROUP
    BY query per metric across every org at once, not N queries per org.
    RLS is bypassed here because the caller must have already run
    `get_current_platform_admin` (see the module docstring above), which is
    what lets a query with no organization_id filter of its own see rows
    across every tenant."""
    if not org_ids:
        return {}

    domain_counts = dict(
        (
            await db.execute(
                select(Domain.organization_id, func.count())
                .where(Domain.organization_id.in_(org_ids))
                .group_by(Domain.organization_id)
            )
        ).all()
    )

    error_cutoff = datetime.now(timezone.utc) - timedelta(days=JOB_ERROR_WINDOW_DAYS)
    job_error_counts = dict(
        (
            await db.execute(
                select(JobRun.organization_id, func.count())
                .where(
                    JobRun.organization_id.in_(org_ids),
                    JobRun.status == JobStatus.failure,
                    JobRun.started_at >= error_cutoff,
                )
                .group_by(JobRun.organization_id)
            )
        ).all()
    )

    last_report_ats = dict(
        (
            await db.execute(
                select(DmarcAggregateReport.organization_id, func.max(DmarcAggregateReport.received_at))
                .where(DmarcAggregateReport.organization_id.in_(org_ids))
                .group_by(DmarcAggregateReport.organization_id)
            )
        ).all()
    )

    return {
        org_id: {
            "domain_count": domain_counts.get(org_id, 0),
            "job_error_count_7d": job_error_counts.get(org_id, 0),
            "last_report_at": (last_report_ats[org_id].isoformat() if last_report_ats.get(org_id) else None),
        }
        for org_id in org_ids
    }


async def org_summary_stats(db: AsyncSession, *, search: str | None) -> dict:
    """Total/active/suspended counts + how many orgs have a job error in
    the last JOB_ERROR_WINDOW_DAYS days, for the Admin Organizations
    glanceable summary bar — computed once over the whole filtered set,
    not per page."""
    name_filter = Organization.name.ilike(f"%{search}%") if search else None

    status_query = select(Organization.status, func.count()).group_by(Organization.status)
    if name_filter is not None:
        status_query = status_query.where(name_filter)
    status_counts = dict((await db.execute(status_query)).all())
    total = sum(status_counts.values())
    active = status_counts.get(OrganizationStatus.active, 0)
    suspended = status_counts.get(OrganizationStatus.suspended, 0)

    error_cutoff = datetime.now(timezone.utc) - timedelta(days=JOB_ERROR_WINDOW_DAYS)
    orgs_with_errors_query = select(func.count(func.distinct(JobRun.organization_id))).where(
        JobRun.status == JobStatus.failure, JobRun.started_at >= error_cutoff,
    )
    if name_filter is not None:
        orgs_with_errors_query = orgs_with_errors_query.join(
            Organization, Organization.id == JobRun.organization_id
        ).where(name_filter)
    orgs_with_errors = (await db.execute(orgs_with_errors_query)).scalar_one()

    return {"total": total, "active": active, "suspended": suspended, "orgs_with_job_errors_7d": orgs_with_errors}


async def list_job_runs(
    db: AsyncSession,
    *,
    limit: int,
    before_id: UUID | None,
    organization_id: UUID | None,
    job_type: JobType | None,
    status_filter: JobStatus | None,
    since_days: int | None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
) -> tuple[Sequence[JobRun], bool]:
    query = select(JobRun)
    if organization_id is not None:
        query = query.where(JobRun.organization_id == organization_id)
    if job_type is not None:
        query = query.where(JobRun.job_type == job_type)
    if status_filter is not None:
        query = query.where(JobRun.status == status_filter)
    if since_days is not None:
        query = query.where(JobRun.started_at >= datetime.now(timezone.utc) - timedelta(days=since_days))
    if created_from is not None:
        query = query.where(JobRun.started_at >= created_from)
    if created_to is not None:
        query = query.where(JobRun.started_at < created_to)

    anchor_query = None
    if before_id is not None:
        anchor_query = select(JobRun.started_at, JobRun.id).where(JobRun.id == before_id)

    return await keyset_paginate(
        db, query, order_column=JobRun.started_at, id_column=JobRun.id,
        anchor_query=anchor_query, limit=limit,
    )


async def count_platform_admins(db: AsyncSession) -> int:
    result = await db.execute(select(func.count()).select_from(PlatformAdmin))
    return result.scalar_one()


async def dns_sweep_seconds_since(db: AsyncSession, since: datetime) -> float:
    """Time the DNS check sweep ran since `since`, all runs together."""
    seconds = (
        await db.execute(
            select(func.coalesce(func.sum(func.extract("epoch", JobRun.finished_at - JobRun.started_at)), 0)).where(
                JobRun.job_type == JobType.dns_check, JobRun.started_at >= since, JobRun.finished_at.is_not(None)
            )
        )
    ).scalar_one()
    return float(seconds)


async def job_runs_summary_stats(db: AsyncSession) -> dict:
    """Bundles the /job-runs/summary dashboard-card stats in one call,
    matching this codebase's existing pattern of bundling multi-stat
    dashboard endpoints (see dmarc_reports.py's dmarc_posture) rather than
    one repository function per stat. Returns raw ORM objects/numbers —
    the router still shapes the JSON response."""
    last_failure = (
        await db.execute(
            select(JobRun).where(JobRun.status == JobStatus.failure).order_by(JobRun.started_at.desc()).limit(1)
        )
    ).scalar_one_or_none()

    # Recovered: a later run of the same job (org, domain) succeeded.
    last_failure_recovered = False
    if last_failure is not None:
        last_failure_recovered = (
            await db.execute(
                select(
                    exists().where(
                        JobRun.job_type == last_failure.job_type,
                        JobRun.organization_id.is_not_distinct_from(last_failure.organization_id),
                        JobRun.domain_id.is_not_distinct_from(last_failure.domain_id),
                        JobRun.status == JobStatus.success,
                        JobRun.started_at > last_failure.started_at,
                    )
                )
            )
        ).scalar_one()

    since_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    total_24h, success_24h = (
        await db.execute(
            select(
                func.count(),
                func.coalesce(func.sum(case((JobRun.status == JobStatus.success, 1), else_=0)), 0),
            ).where(JobRun.started_at >= since_24h)
        )
    ).one()

    latest_mailbox_poll_at = (
        await db.execute(select(func.max(JobRun.started_at)).where(JobRun.job_type == JobType.mailbox_poll))
    ).scalar_one_or_none()

    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    reports_today = (
        await db.execute(
            select(func.count()).select_from(DmarcAggregateReport).where(DmarcAggregateReport.received_at >= today_start)
        )
    ).scalar_one()

    return {
        "last_failure": last_failure,
        "last_failure_recovered": last_failure_recovered,
        "total_24h": total_24h,
        "success_24h": success_24h,
        "latest_mailbox_poll_at": latest_mailbox_poll_at,
        "reports_today": reports_today,
    }
