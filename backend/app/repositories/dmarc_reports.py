import dataclasses
from collections.abc import Sequence
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, and_, any_, case, cast, column, delete, exists, func, or_, select, true, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dismissed_detected_domain import DismissedDetectedDomain
from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dmarc_forensic import DmarcForensicReport
from app.db.arrays import INSERT_CHUNK, inet_array
from app.models.domain import Domain
from app.models.enums import AuthResult, Disposition, DomainVerificationStatus, ReportSenderCheck, SenderReviewStatus
from app.models.sender_review import SenderReview
from app.models.source_ip_identity import SourceIpIdentity
from app.models.tls_rpt import TlsRptReport
from app.models.trusted_reporter import TrustedReporter
from app.services.ingestion.clean_values import policy as clean_policy
from app.services.ingestion.sender_auth import PASSING_DMARC, decide_sql
from app.services.pagination import keyset_paginate


def _apply_report_filters(
    query,
    *,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
):
    """Shared WHERE-clause vocabulary for the reports/by-day, /summary and
    /grouped endpoints, applied to a query already joined to both
    DmarcAggregateReport and DmarcAggregateRecord."""
    if since is not None:
        query = query.where(DmarcAggregateReport.date_range_begin >= since)
    if until is not None:
        query = query.where(DmarcAggregateReport.date_range_begin < until)
    if disposition is not None:
        query = query.where(DmarcAggregateRecord.disposition == disposition)
    if spf_result is not None:
        query = query.where(DmarcAggregateRecord.spf_result == spf_result)
    if dkim_result is not None:
        query = query.where(DmarcAggregateRecord.dkim_result == dkim_result)
    if reporter is not None:
        query = query.where(DmarcAggregateReport.org_name.ilike(f"%{reporter}%"))
    if source_ip is not None:
        query = query.where(func.host(DmarcAggregateRecord.source_ip) == source_ip)
    return query


async def list_report_records_by_day(
    db: AsyncSession,
    domain_id: UUID,
    *,
    limit: int,
    before_id: UUID | None,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
) -> Sequence:
    """Row granularity is one DmarcAggregateRecord (one sending host within
    one report), not one whole report — a report with several source IPs
    shows as several rows on its day. Keyset-paginated on
    (date_range_begin, record id) rather than offset, so pages stay stable
    as new reports keep arriving between requests. Filters apply to the
    keyset query itself, not after the fact, since a busy domain can have
    thousands of records."""
    query = (
        select(
            DmarcAggregateRecord.id,
            DmarcAggregateReport.id.label("report_pk"),
            DmarcAggregateReport.org_name,
            DmarcAggregateReport.date_range_begin,
            DmarcAggregateRecord.source_ip,
            DmarcAggregateRecord.count,
            DmarcAggregateRecord.disposition,
            DmarcAggregateRecord.spf_result,
            DmarcAggregateRecord.dkim_result,
        )
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
    )
    query = _apply_report_filters(
        query, since=since, until=until, disposition=disposition, spf_result=spf_result, dkim_result=dkim_result,
        reporter=reporter, source_ip=source_ip,
    )

    anchor_query = None
    if before_id is not None:
        anchor_query = (
            select(DmarcAggregateReport.date_range_begin, DmarcAggregateRecord.id)
            .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .where(DmarcAggregateRecord.id == before_id, DmarcAggregateRecord.domain_id == domain_id)
        )

    rows, _has_more = await keyset_paginate(
        db, query, order_column=DmarcAggregateReport.date_range_begin, id_column=DmarcAggregateRecord.id,
        anchor_query=anchor_query, limit=limit, scalar=False,
    )
    return rows


async def count_report_records_by_day(
    db: AsyncSession,
    domain_id: UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
) -> int:
    """Unpaginated COUNT(*) at the same row granularity as
    list_report_records_by_day (one DmarcAggregateRecord per row) — the
    "Showing X of Y" total for the /reports/by-day endpoint. Callers should
    only invoke this on the first page (before_id is None): computing a
    filtered COUNT(*) again on every "Load more" click is wasted work once
    the total for this filter set is already known client-side, same
    first-page-only guard as Admin Organizations' org_summary_stats (see
    its call site in app/routers/platform_admin.py)."""
    query = (
        select(func.count())
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
    )
    query = _apply_report_filters(
        query, since=since, until=until, disposition=disposition, spf_result=spf_result, dkim_result=dkim_result,
        reporter=reporter, source_ip=source_ip,
    )
    return (await db.execute(query)).scalar_one()


async def get_record_detail(
    db: AsyncSession, domain_id: UUID, record_id: UUID
) -> tuple[DmarcAggregateRecord, DmarcAggregateReport] | None:
    return (
        await db.execute(
            select(DmarcAggregateRecord, DmarcAggregateReport)
            .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .where(DmarcAggregateRecord.id == record_id, DmarcAggregateRecord.domain_id == domain_id)
        )
    ).first()


async def count_reports_for_org(db: AsyncSession, organization_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(DmarcAggregateReport).where(
            DmarcAggregateReport.organization_id == organization_id
        )
    )
    return result.scalar_one()


async def count_reports_for_domain(db: AsyncSession, domain_id: UUID) -> int:
    result = await db.execute(
        select(func.count()).select_from(DmarcAggregateReport).where(DmarcAggregateReport.domain_id == domain_id)
    )
    return result.scalar_one()


async def delete_reports_for_domain(db: AsyncSession, domain_id: UUID) -> None:
    """Deletes a domain's reports. One that also holds another added domain's
    mail stays, without this domain's records."""
    for_other_domain = exists().where(
        DmarcAggregateRecord.report_id == DmarcAggregateReport.id, DmarcAggregateRecord.domain_id != domain_id
    )
    await db.execute(
        delete(DmarcAggregateReport).where(DmarcAggregateReport.domain_id == domain_id, ~for_other_domain)
    )
    left = select(DmarcAggregateReport.id).where(DmarcAggregateReport.domain_id == domain_id)
    await db.execute(
        delete(DmarcAggregateRecord).where(
            DmarcAggregateRecord.domain_id == domain_id, DmarcAggregateRecord.report_id.in_(left)
        )
    )
    await db.execute(delete(DmarcForensicReport).where(DmarcForensicReport.domain_id == domain_id))
    await db.execute(delete(TlsRptReport).where(TlsRptReport.domain_id == domain_id))


async def last_report_received_at_for_domain(db: AsyncSession, domain_id: UUID) -> datetime | None:
    result = await db.execute(
        select(func.max(DmarcAggregateReport.received_at)).where(DmarcAggregateReport.domain_id == domain_id)
    )
    return result.scalar_one_or_none()


def verified_domain_ids(organization_id: UUID):
    """The organization's verified domains: what the Overview's "All
    domains" means, the same list as its domain picker. Reports for domains
    that aren't added (they share the mailbox) or aren't verified yet don't
    count there."""
    return select(Domain.id).where(
        Domain.organization_id == organization_id, Domain.verification_status == DomainVerificationStatus.verified
    )


async def last_report_received_at_for_verified_domains(db: AsyncSession, organization_id: UUID) -> datetime | None:
    result = await db.execute(
        select(func.max(DmarcAggregateReport.received_at)).where(
            DmarcAggregateReport.organization_id == organization_id,
            DmarcAggregateReport.domain_id.in_(verified_domain_ids(organization_id)),
        )
    )
    return result.scalar_one_or_none()


async def last_report_received_at_for_org(db: AsyncSession, organization_id: UUID) -> datetime | None:
    result = await db.execute(
        select(func.max(DmarcAggregateReport.received_at)).where(
            DmarcAggregateReport.organization_id == organization_id
        )
    )
    return result.scalar_one_or_none()


def _blocked_source_ips(domain_id: UUID):
    """Source IPs whose sender is reviewed as blocked for this domain — a
    plain SQL join (SourceIpIdentity's service_label against SenderReview),
    so an IP with no cached identity yet is never treated as blocked."""
    return (
        select(SourceIpIdentity.source_ip)
        .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
        .where(SenderReview.domain_id == domain_id, SenderReview.status == SenderReviewStatus.blocked)
    )


async def list_auth_results_for_domain(db: AsyncSession, domain_id: UUID) -> Sequence[tuple]:
    """For the detected DKIM selectors. Mail from blocked senders is left
    out: a selector only they sign with isn't one to add."""
    result = await db.execute(
        select(DmarcAggregateRecord.auth_results, DmarcAggregateRecord.report_id, DmarcAggregateRecord.count).where(
            DmarcAggregateRecord.domain_id == domain_id,
            DmarcAggregateRecord.source_ip.not_in(_blocked_source_ips(domain_id)),
        )
    )
    return result.all()


async def recent_dkim_selectors_for_org(db: AsyncSession, organization_id: UUID, since: datetime) -> Sequence[tuple]:
    """(domain_id, selector, dkim_domain, source_ip, message_volume) for every
    DKIM signature in the org's aggregate records since `since`, in one
    grouped query (jsonb_array_elements over auth_results.dkim) rather than
    reading every record per domain like GET /domains/{id}/selectors/detected
    does. For the selector notifications. ORM, not text(), so the
    unverified-report filter still applies."""
    dkim = DmarcAggregateRecord.auth_results["dkim"]
    entries = (
        func.jsonb_array_elements(case((func.jsonb_typeof(dkim) == "array", dkim), else_=func.jsonb_build_array()))
        .table_valued(column("value", JSONB))
        .lateral("dkim_entry")
    )
    # Labelled once and grouped by label: repeating the expressions would
    # give each its own bind parameters, which Postgres can't match up.
    selector = entries.c.value["selector"].astext.label("selector")
    dkim_domain = entries.c.value["domain"].astext.label("dkim_domain")
    result = await db.execute(
        select(
            DmarcAggregateRecord.domain_id,
            selector,
            dkim_domain,
            DmarcAggregateRecord.source_ip,
            func.sum(DmarcAggregateRecord.count),
        )
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .join(entries, true())
        .where(
            DmarcAggregateRecord.organization_id == organization_id,
            DmarcAggregateRecord.domain_id.is_not(None),
            DmarcAggregateReport.date_range_begin >= since,
            # A failed signature can name any selector.
            entries.c.value["result"].astext == "pass",
            # Mail from senders blocked for that domain doesn't suggest selectors.
            ~exists(
                select(SourceIpIdentity.source_ip)
                .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
                .where(
                    SourceIpIdentity.source_ip == DmarcAggregateRecord.source_ip,
                    SenderReview.domain_id == DmarcAggregateRecord.domain_id,
                    SenderReview.status == SenderReviewStatus.blocked,
                )
            ),
        )
        .group_by(DmarcAggregateRecord.domain_id, selector, dkim_domain, DmarcAggregateRecord.source_ip)
    )
    return result.all()


async def dmarc_summary_totals(db: AsyncSession, domain_id: UUID) -> tuple[int, int]:
    """(total_message_count, dmarc_pass_count) for one domain, all-time. A
    message passes DMARC if EITHER SPF or DKIM is aligned-pass (RFC 7489) —
    policy_evaluated.{dkim,spf} in the aggregate report already reflect the
    receiver's own alignment-aware judgement, so no separate "alignment"
    bookkeeping is needed beyond what's already stored."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    total_count, pass_count = (
        await db.execute(
            select(
                func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
                func.coalesce(func.sum(case((dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0),
            ).where(DmarcAggregateRecord.domain_id == domain_id)
        )
    ).one()
    return int(total_count), int(pass_count)


async def dmarc_disposition_breakdown(db: AsyncSession, domain_id: UUID) -> dict[str, int]:
    rows = await db.execute(
        select(DmarcAggregateRecord.disposition, func.sum(DmarcAggregateRecord.count))
        .where(DmarcAggregateRecord.domain_id == domain_id)
        .group_by(DmarcAggregateRecord.disposition)
    )
    return {disposition.value: count for disposition, count in rows.all()}


@dataclasses.dataclass(frozen=True)
class AuthCounts:
    total: int
    dmarc_pass: int
    spf_pass: int
    dkim_pass: int


async def windowed_auth_counts_excluding_blocked(db: AsyncSession, domain_id: UUID, since: datetime) -> AuthCounts:
    """Message counts (total, DMARC/SPF/DKIM pass) over the window starting at `since`,
    excluding traffic from senders explicitly marked blocked (SenderReview)
    — confirmed spoofing/abuse a domain owner has already dealt with
    shouldn't keep dragging the rating down forever. Pending/unreviewed
    traffic still counts normally (only an explicit "blocked" excludes).

    Windowed on DmarcAggregateReport.date_range_begin (the report's mail
    period), not DmarcAggregateRecord.created_at (ingestion time) — same
    join/filter idiom dmarc_trend/_apply_report_filters/policy_stability_days
    already use.

    The blocked-sender exclusion is a pure SQL join — source_ip (INET) on
    both DmarcAggregateRecord and the global SourceIpIdentity cache, then
    SourceIpIdentity.service_label against SenderReview.service_label — no
    identify_many() round-trip and no commit needed. A source_ip with no
    cached identity yet simply can't match a blocked service_label, so it's
    conservatively still counted (correct default: only proven-blocked
    traffic drops out)."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    blocked_source_ips = (
        select(SourceIpIdentity.source_ip)
        .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
        .where(SenderReview.domain_id == domain_id, SenderReview.status == SenderReviewStatus.blocked)
    )
    total_count, pass_count, spf_count, dkim_count = (
        await db.execute(
            select(
                func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
                func.coalesce(func.sum(case((dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0),
                func.coalesce(func.sum(case((DmarcAggregateRecord.spf_result == AuthResult.pass_, DmarcAggregateRecord.count), else_=0)), 0),
                func.coalesce(func.sum(case((DmarcAggregateRecord.dkim_result == AuthResult.pass_, DmarcAggregateRecord.count), else_=0)), 0),
            )
            .select_from(DmarcAggregateRecord)
            .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .where(
                DmarcAggregateRecord.domain_id == domain_id,
                DmarcAggregateReport.date_range_begin >= since,
                DmarcAggregateRecord.source_ip.not_in(blocked_source_ips),
            )
        )
    ).one()
    return AuthCounts(int(total_count), int(pass_count), int(spf_count), int(dkim_count))


async def report_spread_excluding_blocked(db: AsyncSession, domain_id: UUID, since: datetime) -> tuple[int, int]:
    """(days with reports, reporting organizations) since `since`, blocked senders left out."""
    blocked_source_ips = (
        select(SourceIpIdentity.source_ip)
        .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
        .where(SenderReview.domain_id == domain_id, SenderReview.status == SenderReviewStatus.blocked)
    )
    days, reporters = (
        await db.execute(
            select(
                func.count(func.distinct(func.date(DmarcAggregateReport.date_range_begin))),
                func.count(func.distinct(func.lower(DmarcAggregateReport.org_name))),
            )
            .select_from(DmarcAggregateRecord)
            .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .where(
                DmarcAggregateRecord.domain_id == domain_id,
                DmarcAggregateReport.date_range_begin >= since,
                DmarcAggregateRecord.source_ip.not_in(blocked_source_ips),
            )
        )
    ).one()
    return int(days), int(reporters)


async def windowed_totals_excluding_blocked(db: AsyncSession, domain_id: UUID, since: datetime) -> tuple[int, int]:
    """(total_count, dmarc_pass_count): see windowed_auth_counts_excluding_blocked."""
    counts = await windowed_auth_counts_excluding_blocked(db, domain_id, since)
    return counts.total, counts.dmarc_pass


async def daily_totals_excluding_blocked(db: AsyncSession, domain_id: UUID, since: datetime) -> list[tuple]:
    """(day, total_count, dmarc_pass_count) per day since `since` — the same
    population windowed_totals_excluding_blocked rates (blocked senders out,
    unverified reports out via the ORM filter), bucketed on the report's
    date_range_begin. For the per-domain trend."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    blocked_source_ips = (
        select(SourceIpIdentity.source_ip)
        .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
        .where(SenderReview.domain_id == domain_id, SenderReview.status == SenderReviewStatus.blocked)
    )
    day = func.date_trunc("day", DmarcAggregateReport.date_range_begin).label("day")
    rows = await db.execute(
        select(
            day,
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
            func.coalesce(func.sum(case((dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0),
        )
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(
            DmarcAggregateRecord.domain_id == domain_id,
            DmarcAggregateReport.date_range_begin >= since,
            DmarcAggregateRecord.source_ip.not_in(blocked_source_ips),
        )
        .group_by(day)
    )
    return [(d.date(), int(total), int(passed)) for d, total, passed in rows]


async def sender_auth_details(db: AsyncSession, domain_id: UUID, ips: list[str], since: datetime) -> dict:
    """How a sender's mail (from `ips`, since `since`) authenticated, from
    the reports' auth_results, for Ask AI's sender questions:
    {"spf_domains": {domain: messages}, "dkim_domains": {domain: messages},
     "dkim_selectors": {(domain, selector): {"pass": n, "fail": n}},
     "reporters": {reporting organization: messages}}."""
    rows = await db.execute(
        select(DmarcAggregateRecord.auth_results, DmarcAggregateRecord.count, DmarcAggregateReport.org_name)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(
            DmarcAggregateRecord.domain_id == domain_id,
            DmarcAggregateRecord.source_ip == any_(inet_array(ips)),
            DmarcAggregateReport.date_range_begin >= since,
        )
    )
    out: dict = {"spf_domains": {}, "dkim_domains": {}, "dkim_selectors": {}, "reporters": {}}
    for auth_results, count, reporter in rows:
        auth_results = auth_results or {}
        for entry in auth_results.get("spf") or []:
            name = (entry.get("domain") or "").lower()
            if name:
                out["spf_domains"][name] = out["spf_domains"].get(name, 0) + count
        for entry in auth_results.get("dkim") or []:
            name = (entry.get("domain") or "").lower()
            if not name:
                continue
            out["dkim_domains"][name] = out["dkim_domains"].get(name, 0) + count
            key = (name, entry.get("selector") or "?")
            tally = out["dkim_selectors"].setdefault(key, {"pass": 0, "fail": 0})
            tally["pass" if (entry.get("result") or "").lower() == "pass" else "fail"] += count
        if reporter:
            out["reporters"][reporter] = out["reporters"].get(reporter, 0) + count
    return out


def _about_the_domain_itself():
    """Reports about the domain's own record: a report on a subdomain that
    has none is matched to its parent, but its policy isn't the parent's."""
    return func.lower(DmarcAggregateReport.policy_published_domain) == func.lower(Domain.name)


async def latest_published_policy_for_domain(db: AsyncSession, domain_id: UUID) -> str | None:
    value = (
        await db.execute(
            select(DmarcAggregateReport.policy_p)
            .join(Domain, Domain.id == DmarcAggregateReport.domain_id)
            .where(DmarcAggregateReport.domain_id == domain_id, _about_the_domain_itself())
            .order_by(DmarcAggregateReport.received_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return clean_policy(value)


async def latest_published_tags_for_domain(db: AsyncSession, domain_id: UUID) -> dict[str, str | None] | None:
    """p, sp, adkim and aspf as the newest report about the domain's own record gives them."""
    row = (
        await db.execute(
            select(
                DmarcAggregateReport.policy_p, DmarcAggregateReport.policy_sp,
                DmarcAggregateReport.policy_adkim, DmarcAggregateReport.policy_aspf,
            )
            .join(Domain, Domain.id == DmarcAggregateReport.domain_id)
            .where(DmarcAggregateReport.domain_id == domain_id, _about_the_domain_itself())
            .order_by(DmarcAggregateReport.received_at.desc())
            .limit(1)
        )
    ).first()
    if row is None:
        return None
    return {"p": row.policy_p, "sp": row.policy_sp, "adkim": row.policy_adkim, "aspf": row.policy_aspf}


async def policy_p_by_day_since(db: AsyncSession, domain_id: UUID, since: datetime) -> Sequence:
    """(day, policy_p) for every distinct day+policy combination reported
    in the window — the raw material for policy_stability_days' streak
    count, which lives in domain_rating.py (that's business logic, not a
    query). Ordered newest-day-first."""
    day_col = func.date_trunc("day", DmarcAggregateReport.date_range_begin)
    return (
        await db.execute(
            select(day_col, DmarcAggregateReport.policy_p)
            .join(Domain, Domain.id == DmarcAggregateReport.domain_id)
            .where(
                DmarcAggregateReport.domain_id == domain_id,
                DmarcAggregateReport.date_range_begin >= since,
                _about_the_domain_itself(),
            )
            .distinct()
            .order_by(day_col.desc())
        )
    ).all()


async def list_sender_reviews_for_domain(db: AsyncSession, domain_id: UUID) -> Sequence[SenderReview]:
    result = await db.execute(select(SenderReview).where(SenderReview.domain_id == domain_id))
    return result.scalars().all()


async def list_sender_reviews_for_domains(db: AsyncSession, domain_ids: Sequence[UUID]) -> Sequence[SenderReview]:
    result = await db.execute(select(SenderReview).where(SenderReview.domain_id.in_(domain_ids)))
    return result.scalars().all()


async def list_reviewed_service_labels_for_domain(db: AsyncSession, domain_id: UUID) -> set[str]:
    """service_labels with an explicit approved/ignored/blocked review row
    for this domain — a service is "unreviewed" if it's missing here
    entirely (no sender_reviews row at all) or the row is still pending,
    both read the same way by callers so this doesn't depend on the
    lazy-create-on-read timing of the sender-inventory endpoint having
    already run for this domain."""
    result = await db.execute(
        select(SenderReview.service_label).where(
            SenderReview.domain_id == domain_id,
            SenderReview.status.in_(
                [SenderReviewStatus.approved, SenderReviewStatus.ignored, SenderReviewStatus.blocked]
            ),
        )
    )
    return {row[0] for row in result.all()}


async def upsert_missing_sender_reviews_multi(
    db: AsyncSession, organization_id: UUID, missing: list[tuple[UUID, str]]
) -> None:
    """Creates a pending SenderReview row for every (domain_id, label) pair
    without one. ON CONFLICT DO NOTHING, so two page loads racing on the
    same pair don't fail on the unique constraint."""
    if not missing:
        return
    for start in range(0, len(missing), INSERT_CHUNK):
        stmt = pg_insert(SenderReview).values(
            [
                {
                    "id": uuid4(),
                    "organization_id": organization_id,
                    "domain_id": domain_id,
                    "service_label": label,
                    "status": SenderReviewStatus.pending.value,
                }
                for domain_id, label in missing[start:start + INSERT_CHUNK]
            ]
        )
        stmt = stmt.on_conflict_do_nothing(index_elements=["domain_id", "service_label"])
        await db.execute(stmt)
    await db.flush()


async def get_sender_review(db: AsyncSession, domain_id: UUID, service_label: str) -> SenderReview | None:
    result = await db.execute(
        select(SenderReview).where(SenderReview.domain_id == domain_id, SenderReview.service_label == service_label)
    )
    return result.scalar_one_or_none()


async def create_sender_review(db: AsyncSession, *, organization_id: UUID, domain_id: UUID, service_label: str) -> SenderReview:
    review = SenderReview(organization_id=organization_id, domain_id=domain_id, service_label=service_label)
    db.add(review)
    return review


async def dmarc_trend_by_day(
    db: AsyncSession, organization_id: UUID, *, domain_id: UUID | None, since: datetime
) -> Sequence:
    """One row per calendar day: total volume, dmarc-pass volume, spf-aligned
    volume, dkim-aligned volume, rejected volume — the /dmarc/trend chart's
    entire data source in one grouped query."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )

    def _sum_where(condition):
        return func.coalesce(func.sum(case((condition, DmarcAggregateRecord.count), else_=0)), 0)

    day = func.date_trunc("day", DmarcAggregateReport.date_range_begin)
    query = (
        select(
            day.label("day"),
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
            _sum_where(dmarc_pass),
            _sum_where(DmarcAggregateRecord.spf_result == AuthResult.pass_),
            _sum_where(DmarcAggregateRecord.dkim_result == AuthResult.pass_),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.reject),
        )
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(
            DmarcAggregateRecord.organization_id == organization_id,
            DmarcAggregateReport.date_range_begin >= since,
        )
        .group_by(day)
        .order_by(day)
    )
    if domain_id is not None:
        query = query.where(DmarcAggregateRecord.domain_id == domain_id)
    else:
        query = query.where(DmarcAggregateRecord.domain_id.in_(verified_domain_ids(organization_id)))
    return (await db.execute(query)).all()


async def message_volume_for_org_since(
    db: AsyncSession, organization_id: UUID, since: datetime, *, domain_id: UUID | None = None
) -> tuple[int, int]:
    """(total, failed) messages in the window, org-wide or for one domain —
    for /dmarc/posture's compliance and failed-volume tiles, so both follow
    the selected range and describe the same messages. (The Domains list's
    grade is a different, fixed-window score: see compute_domain_rating.)"""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    query = (
        select(
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
            func.coalesce(func.sum(case((~dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0),
        )
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.organization_id == organization_id, DmarcAggregateReport.date_range_begin >= since)
    )
    if domain_id is not None:
        query = query.where(DmarcAggregateRecord.domain_id == domain_id)
    else:
        query = query.where(DmarcAggregateRecord.domain_id.in_(verified_domain_ids(organization_id)))
    total, failed = (await db.execute(query)).one()
    return int(total), int(failed)


async def count_new_pending_senders_since(
    db: AsyncSession, organization_id: UUID, since: datetime, *, domain_id: UUID | None = None
) -> int:
    query = select(func.count()).select_from(SenderReview).where(
        SenderReview.organization_id == organization_id,
        SenderReview.status == SenderReviewStatus.pending,
        SenderReview.created_at >= since,
    )
    if domain_id is not None:
        query = query.where(SenderReview.domain_id == domain_id)
    else:
        query = query.where(SenderReview.domain_id.in_(verified_domain_ids(organization_id)))
    return (await db.execute(query)).scalar_one()


async def report_totals(
    db: AsyncSession,
    domain_id: UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
):
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    query = (
        select(
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
            func.coalesce(func.sum(case((dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0),
            func.coalesce(
                func.sum(case((DmarcAggregateRecord.disposition == Disposition.none, DmarcAggregateRecord.count), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(
                    case((DmarcAggregateRecord.disposition == Disposition.quarantine, DmarcAggregateRecord.count), else_=0)
                ),
                0,
            ),
            func.coalesce(
                func.sum(case((DmarcAggregateRecord.disposition == Disposition.reject, DmarcAggregateRecord.count), else_=0)),
                0,
            ),
            func.count(func.distinct(DmarcAggregateRecord.report_id)),
            func.max(DmarcAggregateReport.received_at),
        )
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
    )
    query = _apply_report_filters(
        query, since=since, until=until, disposition=disposition, spf_result=spf_result, dkim_result=dkim_result,
        reporter=reporter, source_ip=source_ip,
    )
    return (await db.execute(query)).one()


async def top_failing_source_row(
    db: AsyncSession,
    domain_id: UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
):
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    failed_sum = func.coalesce(func.sum(case((~dmarc_pass, DmarcAggregateRecord.count), else_=0)), 0)
    query = (
        select(DmarcAggregateRecord.source_ip, failed_sum.label("failed"))
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
        .group_by(DmarcAggregateRecord.source_ip)
        .having(failed_sum > 0)
        .order_by(failed_sum.desc())
        .limit(1)
    )
    query = _apply_report_filters(
        query, since=since, until=until, disposition=disposition, spf_result=spf_result, dkim_result=dkim_result,
        reporter=reporter, source_ip=source_ip,
    )
    return (await db.execute(query)).first()


_GROUPED_BY_COLUMNS = {
    "source": DmarcAggregateRecord.source_ip,
    "reporter": DmarcAggregateReport.org_name,
    "disposition": DmarcAggregateRecord.disposition,
}


async def report_records_grouped(
    db: AsyncSession,
    domain_id: UUID,
    by: str,
    *,
    since: datetime | None,
    until: datetime | None,
    disposition: Disposition | None,
    spf_result: AuthResult | None,
    dkim_result: AuthResult | None,
    reporter: str | None,
    source_ip: str | None,
) -> Sequence:
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )
    group_col = _GROUPED_BY_COLUMNS[by]

    def _sum_where(condition):
        return func.coalesce(func.sum(case((condition, DmarcAggregateRecord.count), else_=0)), 0)

    query = (
        select(
            group_col,
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
            func.count(func.distinct(DmarcAggregateRecord.report_id)),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.none),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.quarantine),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.reject),
            _sum_where(dmarc_pass),
        )
        .select_from(DmarcAggregateRecord)
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
        .group_by(group_col)
    )
    query = _apply_report_filters(
        query, since=since, until=until, disposition=disposition, spf_result=spf_result, dkim_result=dkim_result,
        reporter=reporter, source_ip=source_ip,
    )
    return (await db.execute(query)).all()


async def list_unmatched_aggregate_reports(
    db: AsyncSession, organization_id: UUID, limit: int | None = None
) -> Sequence[DmarcAggregateReport]:
    """Aggregate reports whose policy_published domain didn't match any
    registered Domain in this org — surfaced rather than silently dropped
    (see domain_matcher.py)."""
    query = (
        select(DmarcAggregateReport)
        .where(DmarcAggregateReport.organization_id == organization_id, DmarcAggregateReport.domain_id.is_(None))
        .order_by(DmarcAggregateReport.received_at.desc())
    )
    if limit is not None:
        query = query.limit(limit)
    result = await db.execute(query)
    return result.scalars().all()


async def registered_domains_by_name(db: AsyncSession, organization_id: UUID) -> dict[str, UUID]:
    result = await db.execute(select(Domain.id, Domain.name).where(Domain.organization_id == organization_id))
    return {name: domain_id for domain_id, name in result.all()}


async def apex_domains_by_name(db: AsyncSession, organization_id: UUID) -> dict[str, UUID]:
    """Registered top-level domains (no parent), lower-cased name -> id."""
    result = await db.execute(
        select(Domain.id, Domain.name).where(Domain.organization_id == organization_id, Domain.parent_domain_id.is_(None))
    )
    return {name.lower(): domain_id for domain_id, name in result.all()}


async def dismissed_domain_names(db: AsyncSession, organization_id: UUID) -> set[str]:
    result = await db.execute(
        select(DismissedDetectedDomain.name).where(DismissedDetectedDomain.organization_id == organization_id)
    )
    return set(result.scalars().all())


async def unmatched_aggregate_domain_counts(db: AsyncSession, organization_id: UUID) -> Sequence:
    result = await db.execute(
        select(
            DmarcAggregateReport.policy_published_domain,
            func.count(func.distinct(DmarcAggregateReport.id)),
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
        )
        .outerjoin(DmarcAggregateRecord, DmarcAggregateRecord.report_id == DmarcAggregateReport.id)
        .where(DmarcAggregateReport.organization_id == organization_id, DmarcAggregateReport.domain_id.is_(None))
        .group_by(DmarcAggregateReport.policy_published_domain)
    )
    return result.all()


async def unmatched_record_header_from_counts(db: AsyncSession, organization_id: UUID) -> Sequence:
    """A report can match a registered domain (policy_published/domain — e.g.
    the organizational domain, whose policy a subdomain's mail is
    evaluated under) while individual records within it don't — RFC 7489
    §7.2 keeps header_from separate per record for exactly this reason.
    Not filtering by domain_id here (unlike the sibling functions above):
    match_domain's ancestor walk means a record's header_from almost always
    resolves to *some* domain_id once its parent is registered, even though
    header_from itself was never registered — so domain_id IS NULL would
    systematically miss this case. The caller filters out exact registered
    names instead, which is what actually catches it.

    Also excludes records whose source_ip is already reviewed and marked
    "blocked" for the domain_id they resolved to — same idiom
    domain_rating.py's _windowed_totals uses for the rating itself, just
    correlated per-row instead of pinned to one domain_id, since each
    header_from here can resolve to a different ancestor. A sender the org
    has already dealt with (confirmed spoofing/abuse) shouldn't keep
    prompting "add this domain" forever."""
    blocked_source_ips_for_row = (
        select(SourceIpIdentity.source_ip)
        .join(SenderReview, SenderReview.service_label == SourceIpIdentity.service_label)
        .where(
            SenderReview.domain_id == DmarcAggregateRecord.domain_id,
            SenderReview.status == SenderReviewStatus.blocked,
        )
        .correlate(DmarcAggregateRecord)
    )
    result = await db.execute(
        select(
            DmarcAggregateRecord.header_from,
            func.count(func.distinct(DmarcAggregateRecord.report_id)),
            func.coalesce(func.sum(DmarcAggregateRecord.count), 0),
        )
        .where(
            DmarcAggregateRecord.organization_id == organization_id,
            DmarcAggregateRecord.source_ip.not_in(blocked_source_ips_for_row),
        )
        .group_by(DmarcAggregateRecord.header_from)
    )
    return result.all()


async def tls_rpt_session_totals_for_domain(
    db: AsyncSession, domain_id: UUID, since: datetime
) -> tuple[int, int, list[dict]]:
    """(successful sessions, failed sessions, failure detail items) over the
    domain's TLS-RPT reports since `since` — for the STARTTLS check in
    tls_rpt mode. ORM, so unverified reports stay out."""
    rows = (
        await db.execute(
            select(
                TlsRptReport.summary_success_count, TlsRptReport.summary_failure_count, TlsRptReport.failure_details
            ).where(TlsRptReport.domain_id == domain_id, TlsRptReport.date_range_begin >= since)
        )
    ).all()
    details = [item for _success, _failure, items in rows for item in (items or [])]
    return sum(r[0] for r in rows), sum(r[1] for r in rows), details


async def unmatched_tls_rpt_domain_counts(db: AsyncSession, organization_id: UUID) -> Sequence:
    result = await db.execute(
        select(
            TlsRptReport.policy_domain,
            func.count(func.distinct(TlsRptReport.id)),
            func.coalesce(func.sum(cast(TlsRptReport.summary_success_count, BigInteger) + cast(TlsRptReport.summary_failure_count, BigInteger)), 0),
        )
        .where(TlsRptReport.organization_id == organization_id, TlsRptReport.domain_id.is_(None))
        .group_by(TlsRptReport.policy_domain)
    )
    return result.all()


async def unmatched_forensic_domain_counts(db: AsyncSession, organization_id: UUID) -> Sequence:
    result = await db.execute(
        select(DmarcForensicReport.reported_domain, func.count())
        .where(
            DmarcForensicReport.organization_id == organization_id,
            DmarcForensicReport.domain_id.is_(None),
            DmarcForensicReport.reported_domain.is_not(None),
            DmarcForensicReport.reported_domain != "",
        )
        .group_by(DmarcForensicReport.reported_domain)
    )
    return result.all()


def _enforcing_policy():
    """Whether the DMARC policy that applied to a record told receivers to
    quarantine or reject: the published p= for the domain itself, sp= (when
    set) for a subdomain's mail. Under p=none receivers deliver as told, so
    their disposition says nothing about whether the mail was trusted."""
    applied = case(
        (
            func.lower(DmarcAggregateRecord.header_from) == func.lower(DmarcAggregateReport.policy_published_domain),
            DmarcAggregateReport.policy_p,
        ),
        else_=func.coalesce(DmarcAggregateReport.policy_sp, DmarcAggregateReport.policy_p),
    )
    return func.lower(applied).in_(["quarantine", "reject"])


async def per_source_ip_volume_breakdown(
    db: AsyncSession, domain_id: UUID, *, since: datetime | None = None
) -> Sequence:
    """Volume/alignment/disposition aggregated per-source-IP for one domain
    — the SQL half of dmarc_analytics.py's service_breakdown (identifying
    each IP's sending service and rolling up by service label happens in
    Python there, not here). `since` windows to reports whose traffic
    period begins on or after it (joining the parent report's
    date_range_begin), so a decommissioned host or a retired sender with
    no recent traffic simply drops out. None = all-time."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )

    def _sum_where(condition):
        return func.sum(case((condition, DmarcAggregateRecord.count), else_=0))

    enforcing = _enforcing_policy()

    query = (
        select(
            DmarcAggregateRecord.source_ip,
            func.sum(DmarcAggregateRecord.count),
            _sum_where(DmarcAggregateRecord.spf_result == AuthResult.pass_),
            _sum_where(DmarcAggregateRecord.dkim_result == AuthResult.pass_),
            _sum_where(dmarc_pass),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.none),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.quarantine),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.reject),
            # Mail sent while the domain enforced DMARC, and how much of it
            # receivers blocked: for the likely-spoofed signal.
            _sum_where(enforcing),
            _sum_where(enforcing & DmarcAggregateRecord.disposition.in_([Disposition.quarantine, Disposition.reject])),
        )
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id == domain_id)
        .group_by(DmarcAggregateRecord.source_ip)
    )
    if since is not None:
        query = query.where(DmarcAggregateReport.date_range_begin >= since)
    return (await db.execute(query)).all()


async def per_source_ip_volume_breakdown_multi(
    db: AsyncSession, domain_ids: Sequence[UUID], *, since: datetime | None = None
) -> Sequence:
    """Same aggregation as per_source_ip_volume_breakdown, across several
    domains in one query grouped by (domain_id, source_ip) instead of one
    query per domain — the batched sibling that lets the Overview page's
    sender-inventory fan-out hold a single DB connection instead of one per
    domain for the duration of dmarc_analytics.service_breakdown_multi's
    identify_many call (see that function's docstring for why this matters:
    identify_many can burn several seconds of DNS-bound work per call while
    the connection stays checked out)."""
    dmarc_pass = (DmarcAggregateRecord.dkim_result == AuthResult.pass_) | (
        DmarcAggregateRecord.spf_result == AuthResult.pass_
    )

    def _sum_where(condition):
        return func.sum(case((condition, DmarcAggregateRecord.count), else_=0))

    enforcing = _enforcing_policy()

    query = (
        select(
            DmarcAggregateRecord.domain_id,
            DmarcAggregateRecord.source_ip,
            func.sum(DmarcAggregateRecord.count),
            _sum_where(DmarcAggregateRecord.spf_result == AuthResult.pass_),
            _sum_where(DmarcAggregateRecord.dkim_result == AuthResult.pass_),
            _sum_where(dmarc_pass),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.none),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.quarantine),
            _sum_where(DmarcAggregateRecord.disposition == Disposition.reject),
            _sum_where(enforcing),
            _sum_where(enforcing & DmarcAggregateRecord.disposition.in_([Disposition.quarantine, Disposition.reject])),
        )
        .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
        .where(DmarcAggregateRecord.domain_id.in_(domain_ids))
        .group_by(DmarcAggregateRecord.domain_id, DmarcAggregateRecord.source_ip)
    )
    if since is not None:
        query = query.where(DmarcAggregateReport.date_range_begin >= since)
    return (await db.execute(query)).all()


async def dismiss_detected_domain_name(db: AsyncSession, *, organization_id: UUID, name: str, dismissed_by: UUID) -> None:
    """ON CONFLICT DO NOTHING rather than add()-then-catch: dismissing an
    already-dismissed name (e.g. a retried click) is a no-op, not an
    error — same race-tolerant idiom as
    upsert_missing_sender_reviews_multi."""
    stmt = pg_insert(DismissedDetectedDomain).values(
        organization_id=organization_id, name=name, dismissed_by=dismissed_by
    )
    stmt = stmt.on_conflict_do_nothing(index_elements=["organization_id", "name"])
    await db.execute(stmt)


async def purge_forensic_raw_messages_older_than(db: AsyncSession, cutoff: datetime) -> int:
    """Nulls out raw_message (and only that column — see the caller's own
    docstring for why authentication_results is left alone) for rows older
    than `cutoff`. Returns the number of rows affected."""
    result = await db.execute(
        DmarcForensicReport.__table__.update()
        .where(DmarcForensicReport.raw_message.is_not(None), DmarcForensicReport.created_at < cutoff)
        .values(raw_message=None)
    )
    return result.rowcount


async def _insert_if_new(db: AsyncSession, obj) -> bool:
    try:
        async with db.begin_nested():
            db.add(obj)
            await db.flush()
    except IntegrityError:
        return False
    return True


async def insert_aggregate_report_if_new(db: AsyncSession, report: DmarcAggregateReport) -> bool:
    """Returns True if newly written, False if this exact report was already
    ingested (natural key: organization + org_name + report_id + published domain,
    per RFC 7489's own dedup guidance). Caller builds the fully-populated
    `report` object (including its DmarcAggregateRecord children, added via
    db.add_all separately) — this function only owns the idempotent insert."""
    return await _insert_if_new(db, report)


async def list_left_out_reports(db: AsyncSession, domain_id: UUID) -> list:
    """The domain's reports that the sender check leaves out, newest first —
    for review. Opts out of the global filter that otherwise hides them
    (app/db/report_trust.py)."""
    left_out = []
    for model, received in (
        (DmarcAggregateReport, DmarcAggregateReport.received_at),
        (TlsRptReport, TlsRptReport.received_at),
        (DmarcForensicReport, DmarcForensicReport.created_at),
    ):
        rows = await db.execute(
            select(model)
            .where(model.domain_id == domain_id, model.sender_verified.is_(False))
            .order_by(received.desc())
            .limit(200)
            .execution_options(include_unverified_reports=True)
        )
        left_out.extend(rows.scalars().all())
    return left_out


async def apply_report_sender_check(db: AsyncSession, organization_id: UUID, mode: ReportSenderCheck) -> None:
    """Re-evaluates every stored report of the organization under `mode`,
    from the facts recorded at ingestion (sender_auth.decide_sql)."""
    for model in (DmarcAggregateReport, DmarcForensicReport, TlsRptReport):
        await db.execute(
            update(model)
            .where(model.organization_id == organization_id)
            .values(sender_verified=decide_sql(mode, model))
        )
    await db.execute(
        update(DmarcAggregateRecord)
        .where(DmarcAggregateRecord.organization_id == organization_id)
        .values(
            sender_verified=select(DmarcAggregateReport.sender_verified)
            .where(DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .scalar_subquery()
        )
    )


async def trusted_reporter_domains(db: AsyncSession, organization_id: UUID) -> frozenset[str]:
    rows = await db.execute(select(TrustedReporter.domain).where(TrustedReporter.organization_id == organization_id))
    return frozenset(rows.scalars())


async def trust_reporter(db: AsyncSession, organization_id: UUID, domain: str, user_id: UUID | None) -> None:
    """Idempotent. Callers re-evaluate stored reports afterwards
    (apply_report_sender_check)."""
    await db.execute(
        pg_insert(TrustedReporter)
        .values(id=uuid4(), organization_id=organization_id, domain=domain, trusted_by=user_id)
        .on_conflict_do_nothing(constraint="uq_trusted_reporters_org_domain")
    )


async def untrust_reporter(db: AsyncSession, organization_id: UUID, domain: str) -> bool:
    result = await db.execute(
        delete(TrustedReporter).where(TrustedReporter.organization_id == organization_id, TrustedReporter.domain == domain)
    )
    return result.rowcount > 0


def _not_authentic(model):
    """SQL form of not is_authentic_reporter."""
    return ~and_(
        model.sender_origin == "external",
        model.sender_dmarc.in_(sorted(PASSING_DMARC)),
        model.sender_matches_reporter.is_(True),
    )


async def delete_unverified_aggregate_duplicate(
    db: AsyncSession, report: DmarcAggregateReport, *, inauthentic_only: bool = False
) -> None:
    """Clears the way for a sender-verified report: an earlier copy with the
    same natural key that isn't counted was most likely forged to squat that
    key (its records go with it via ON DELETE CASCADE).
    inauthentic_only: for an incoming report that is authentic but not
    counted; it only replaces copies that failed authentication."""
    conditions = [
        DmarcAggregateReport.organization_id == report.organization_id,
        DmarcAggregateReport.org_name == report.org_name,
        DmarcAggregateReport.report_id == report.report_id,
        DmarcAggregateReport.policy_published_domain == report.policy_published_domain,
        DmarcAggregateReport.sender_verified.is_(False),
    ]
    if inauthentic_only:
        conditions.append(_not_authentic(DmarcAggregateReport))
    await db.execute(delete(DmarcAggregateReport).where(*conditions))


async def delete_unverified_tls_rpt_duplicate(
    db: AsyncSession, report: TlsRptReport, *, inauthentic_only: bool = False
) -> None:
    """Same as delete_unverified_aggregate_duplicate, for TLS-RPT's key."""
    conditions = [
        TlsRptReport.organization_id == report.organization_id,
        TlsRptReport.policy_domain == report.policy_domain,
        TlsRptReport.org_name == report.org_name,
        TlsRptReport.date_range_begin == report.date_range_begin,
        TlsRptReport.date_range_end == report.date_range_end,
        TlsRptReport.sender_verified.is_(False),
    ]
    if inauthentic_only:
        conditions.append(_not_authentic(TlsRptReport))
    await db.execute(delete(TlsRptReport).where(*conditions))


async def delete_unverified_reports_older_than(db: AsyncSession, cutoff: datetime) -> int:
    """Deletes reports whose sender check failed, received before `cutoff`.
    Aggregate records go with their report (ON DELETE CASCADE)."""
    deleted = 0
    for model, received in (
        (DmarcAggregateReport, DmarcAggregateReport.received_at),
        (TlsRptReport, TlsRptReport.received_at),
        (DmarcForensicReport, DmarcForensicReport.created_at),
    ):
        result = await db.execute(
            delete(model)
            .where(model.sender_verified.is_(False), received < cutoff)
            .execution_options(include_unverified_reports=True)
        )
        deleted += result.rowcount
    return deleted


async def insert_forensic_report_if_new(db: AsyncSession, report: DmarcForensicReport) -> bool:
    return await _insert_if_new(db, report)


async def insert_tls_rpt_report_if_new(db: AsyncSession, report: TlsRptReport) -> bool:
    return await _insert_if_new(db, report)


async def list_unmatched_forensic_reports_for_org(db: AsyncSession, organization_id: UUID) -> Sequence[DmarcForensicReport]:
    result = await db.execute(
        select(DmarcForensicReport).where(
            DmarcForensicReport.organization_id == organization_id, DmarcForensicReport.domain_id.is_(None)
        )
    )
    return result.scalars().all()


async def list_unmatched_tls_rpt_reports_for_org(db: AsyncSession, organization_id: UUID) -> Sequence[TlsRptReport]:
    result = await db.execute(
        select(TlsRptReport).where(TlsRptReport.organization_id == organization_id, TlsRptReport.domain_id.is_(None))
    )
    return result.scalars().all()


async def distinct_header_froms_for_domain_or_descendants(
    db: AsyncSession, organization_id: UUID, domain_name: str
) -> Sequence[str]:
    """Every distinct header_from value that could possibly be affected by a
    newly-registered domain: itself, or anything ending in '.{domain_name}'
    — nothing else is reachable by match_domain's ancestor walk now that
    this domain exists. See resweep_domain_records in
    app/services/ingestion/report_writer.py."""
    result = await db.execute(
        select(DmarcAggregateRecord.header_from)
        .where(
            DmarcAggregateRecord.organization_id == organization_id,
            or_(
                DmarcAggregateRecord.header_from == domain_name,
                DmarcAggregateRecord.header_from.like(f"%.{domain_name}"),
            ),
        )
        .distinct()
    )
    return result.scalars().all()


async def update_record_domain_id_for_header_from(
    db: AsyncSession, organization_id: UUID, header_from: str, domain_id: UUID | None
) -> int:
    result = await db.execute(
        DmarcAggregateRecord.__table__.update()
        .where(
            DmarcAggregateRecord.organization_id == organization_id,
            DmarcAggregateRecord.header_from == header_from,
            DmarcAggregateRecord.domain_id.is_distinct_from(domain_id),
        )
        .values(domain_id=domain_id)
    )
    return result.rowcount


async def count_left_out_reports_since(db: AsyncSession, organization_id: UUID, since: datetime) -> int:
    """Aggregate and TLS-RPT reports left out by the sender check, received since `since`."""
    total = 0
    for model in (DmarcAggregateReport, TlsRptReport):
        total += (
            await db.execute(
                select(func.count())
                .select_from(model)
                .where(model.organization_id == organization_id, model.sender_verified.is_(False), model.received_at >= since)
                .execution_options(include_unverified_reports=True)
            )
        ).scalar_one()
    return total
