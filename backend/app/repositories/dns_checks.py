from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.enums import CheckType, DomainVerificationStatus, OrganizationStatus
from app.models.organization import Organization
from app.models.tls_rpt import TlsRptReport
from app.repositories.domains import take_turns
from app.services.pagination import keyset_paginate


async def count_dns_checks_for_org(db: AsyncSession, organization_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(DnsCheckResult).where(DnsCheckResult.organization_id == organization_id)
    )
    return result.scalar_one()


async def list_latest_check_results(db: AsyncSession, domain_id: UUID) -> Sequence[DnsCheckResult]:
    latest_ts = (
        select(func.max(DnsCheckResult.checked_at))
        .where(DnsCheckResult.domain_id == domain_id)
        .scalar_subquery()
    )
    # NOT distinct-on (check_type, subject): a single check_type routinely
    # produces several findings sharing the same subject (SPF's lookup-count
    # finding and its 'all'-qualifier finding both have subject=NULL, same
    # for DMARC's several structural notes) — DISTINCT ON would silently
    # collapse those down to one row each. Every row from one recheck() call
    # shares the exact same checked_at (set once per call, see
    # recheck_domain in app/routers/dns_checks.py), so "the latest run's
    # results" is simply every row at the max checked_at for this domain.
    result = await db.execute(
        select(DnsCheckResult)
        .where(DnsCheckResult.domain_id == domain_id, DnsCheckResult.checked_at == latest_ts)
        .order_by(DnsCheckResult.check_type, DnsCheckResult.subject.nulls_first())
    )
    return result.scalars().all()


async def list_dns_check_results_at_latest_run(db: AsyncSession, domain_id: UUID) -> dict[CheckType, list[DnsCheckResult]]:
    """Every DnsCheckResult row from the domain's most recent recheck,
    grouped by check_type. Used by domain_rating.py's
    latest_findings_by_type (in turn called from compute_domain_rating),
    not by app/routers/domains.py directly.

    Reuses list_latest_check_results for the actual query rather than
    re-running the same max(checked_at) lookup, so there's exactly one
    query for "every row from the domain's latest recheck" — this just
    regroups its flat, ordered result into a dict."""
    check_rows = await list_latest_check_results(db, domain_id)
    findings_by_type: dict[CheckType, list[DnsCheckResult]] = {}
    for row in check_rows:
        findings_by_type.setdefault(row.check_type, []).append(row)
    return findings_by_type


async def latest_dns_check_results_of_type_for_domain(
    db: AsyncSession, domain_id: UUID, check_type: CheckType
) -> Sequence[DnsCheckResult]:
    """Directly surfaces the existing finding for one check_type from the
    last check run — used by action_queue/rules.py's spf_lookup_limit_risk.
    Deliberately narrower than list_dns_check_results_at_latest_run (which
    returns every check_type): that function's other caller
    (domain_rating.py, and via it app/routers/domains.py) genuinely needs
    every type at once, but this caller only ever wants one, so a separate
    narrow query avoids fetching and discarding unrelated check types on
    every action-queue evaluation (which runs per-domain, potentially in a
    loop over every domain in an org)."""
    latest_ts = (
        select(func.max(DnsCheckResult.checked_at))
        .where(DnsCheckResult.domain_id == domain_id, DnsCheckResult.check_type == check_type)
        .scalar_subquery()
    )
    result = await db.execute(
        select(DnsCheckResult).where(
            DnsCheckResult.domain_id == domain_id,
            DnsCheckResult.check_type == check_type,
            DnsCheckResult.checked_at == latest_ts,
        )
    )
    return result.scalars().all()


def _apply_tls_rpt_filters(
    query, *, since: datetime | None, until: datetime | None, org_name: str | None, failures_only: bool
):
    """Shared filter-building for both list_tls_rpt_reports_for_domain and
    its paginated sibling — extracted so /summary, /by-sender, and
    /reports can never silently disagree about what "matching" means.

    `until` is exclusive (`date_range_begin < until`), same semantics as
    dmarc_reports.py's _apply_report_filters — the router computes it as
    "the day after date_to, at 00:00:00 UTC" so the whole of date_to is
    included."""
    if since is not None:
        query = query.where(TlsRptReport.date_range_begin >= since)
    if until is not None:
        query = query.where(TlsRptReport.date_range_begin < until)
    if org_name is not None:
        query = query.where(TlsRptReport.org_name.ilike(f"%{org_name}%"))
    if failures_only:
        query = query.where(TlsRptReport.summary_failure_count > 0)
    return query


async def list_tls_rpt_reports_for_domain(
    db: AsyncSession,
    domain_id: UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    org_name: str | None,
    failures_only: bool,
) -> Sequence[TlsRptReport]:
    """Shared query for all three /dmarc/tls-rpt/* endpoints in
    app/routers/dns_checks.py — result_type filtering happens in Python
    there, not here, since failure_details is a JSONB array and this
    domain's real data volume (hundreds of rows over years, not raw
    message counts) doesn't justify jsonb_array_elements. Returns
    newest-first."""
    query = select(TlsRptReport).where(TlsRptReport.domain_id == domain_id)
    query = _apply_tls_rpt_filters(query, since=since, until=until, org_name=org_name, failures_only=failures_only)
    query = query.order_by(TlsRptReport.date_range_begin.desc())
    result = await db.execute(query)
    return result.scalars().all()


async def list_tls_rpt_reports_for_domain_page(
    db: AsyncSession,
    domain_id: UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    org_name: str | None,
    failures_only: bool,
    limit: int,
    before_id: UUID | None,
) -> tuple[Sequence[TlsRptReport], bool]:
    """Paginated sibling of list_tls_rpt_reports_for_domain, used only by
    the /reports row-by-row list. /summary and /by-sender need the
    complete result set to compute correct totals/aggregates and must
    keep calling the unpaginated function above — do not repoint them at
    this one."""
    query = select(TlsRptReport).where(TlsRptReport.domain_id == domain_id)
    query = _apply_tls_rpt_filters(query, since=since, until=until, org_name=org_name, failures_only=failures_only)

    anchor_query = None
    if before_id is not None:
        anchor_query = select(TlsRptReport.date_range_begin, TlsRptReport.id).where(
            TlsRptReport.id == before_id, TlsRptReport.domain_id == domain_id
        )

    return await keyset_paginate(
        db, query, order_column=TlsRptReport.date_range_begin, id_column=TlsRptReport.id,
        anchor_query=anchor_query, limit=limit,
    )


async def list_domains_due_for_check(db: AsyncSession, cutoff: datetime) -> Sequence[UUID]:
    """Verified, active domains whose latest DnsCheckResult is older than
    `cutoff`, or that have never been checked at all, and whose last failed
    check is older than `cutoff` too, in active organizations. Longest
    waiting first, organizations taking turns. See app/services/dns_checks/scheduled_recheck.py's
    run_dns_check_sweep."""
    latest_checked = (
        select(DnsCheckResult.domain_id, func.max(DnsCheckResult.checked_at).label("latest"))
        .group_by(DnsCheckResult.domain_id)
        .subquery()
    )
    rows = await db.execute(
        select(Domain.id, Domain.organization_id)
        .outerjoin(latest_checked, latest_checked.c.domain_id == Domain.id)
        .join(Organization, Organization.id == Domain.organization_id)
        .where(
            Organization.status == OrganizationStatus.active,
            Domain.verification_status == DomainVerificationStatus.verified,
            Domain.is_active.is_(True),
            (latest_checked.c.latest.is_(None)) | (latest_checked.c.latest < cutoff),
            Domain.dns_check_failed_at.is_(None) | (Domain.dns_check_failed_at < cutoff),
        )
        .order_by(latest_checked.c.latest.asc().nulls_first())
    )
    return [domain_id for domain_id, _org in take_turns(rows.all(), key=lambda row: row[1])]


async def prune_old_runs(db: AsyncSession, domain_id: UUID, keep: int) -> None:
    """Deletes the domain's check results older than its `keep` latest runs."""
    oldest_kept = (
        await db.execute(
            select(DnsCheckResult.checked_at)
            .where(DnsCheckResult.domain_id == domain_id)
            .distinct()
            .order_by(DnsCheckResult.checked_at.desc())
            .offset(keep - 1)
            .limit(1)
        )
    ).scalar_one_or_none()
    if oldest_kept is not None:
        await db.execute(
            delete(DnsCheckResult).where(DnsCheckResult.domain_id == domain_id, DnsCheckResult.checked_at < oldest_kept)
        )
