import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.middleware.tenant_context import get_current_user, require_org_admin
from app.models.dns_check import DnsCheckResult
from app.models.enums import DomainVerificationStatus, SenderReviewStatus
from app.models.organization import Organization
from app.models.tls_rpt import TlsRptReport
from app.models.user import User
from app.repositories.dns_checks import (
    list_latest_check_results,
    list_tls_rpt_reports_for_domain,
    list_tls_rpt_reports_for_domain_page,
)
from app.repositories import dmarc_reports as dmarc_reports_repo
from app.repositories.domains import get_owned_domain
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.services.auth.rate_limit import live_dns_limiter, recheck_limiter, spf_evaluate_limiter
from app.services.outbound import outside_transaction
from app.services.dmarc_analytics import service_breakdown
from app.services.dns_checks import spf
from app.services.dns_checks.base import is_null_mx
from app.services.dns_checks.dmarc_record import check_rua_destination
from app.services.dns_checks.inbound_view import build_inbound_hosts
from app.services.dns_checks.mta_sts import _TXT_RE, _mx_covered, _parse_policy, fetch_policy_file
from app.services.dns_checks.resolver import DnsLookupError, resolve_mx, resolve_txt_strict
from app.services.dns_checks.scheduled_recheck import check_inputs, persist_checks, run_checks
from app.services.dns_checks.spf_providers import SPF_PROVIDERS, provider_for_sender
from app.services.dns_checks.tls_rpt_check import check_tls_rpt_rua_destination, fetch_current_tls_rpt_record
from app.services.rating.domain_rating import rating_window_days
from app.services.report_destination import report_destination

router = APIRouter(tags=["dns-checks"])

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_date_range(date_from: str | None, date_to: str | None) -> tuple[datetime | None, datetime | None]:
    """Parses the TLS-RPT tabs' `date_from`/`date_to` (YYYY-MM-DD) query
    params into UTC datetime boundaries — same semantics (and same
    lenient, non-erroring handling of a malformed/missing string) as
    app/routers/dmarc_reports.py's own _parse_date_range. Deliberately
    duplicated rather than shared: filter-building already isn't shared
    between the DMARC and TLS-RPT modules in this codebase (compare
    _apply_report_filters vs _apply_tls_rpt_filters in the two
    repositories), so this small helper follows the same precedent."""
    since = None
    if date_from is not None and _DATE_RE.match(date_from):
        try:
            since = datetime.strptime(date_from, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            since = None

    until = None
    if date_to is not None and _DATE_RE.match(date_to):
        try:
            day = datetime.strptime(date_to, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            until = day + timedelta(days=1)
        except ValueError:
            until = None

    return since, until


def _result_out(r: DnsCheckResult) -> dict:
    return {
        "id": str(r.id),
        "check_type": r.check_type.value,
        "subject": r.subject,
        "status": r.status.value,
        "summary": r.summary,
        "details": r.details,
        "rule_version": r.rule_version,
        "checked_at": r.checked_at.isoformat(),
    }


@router.get("/domains/{domain_id}/checks")
async def list_latest_checks(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> list[dict]:
    await get_owned_domain(db, domain_id, user.organization_id)
    rows = await list_latest_check_results(db, domain_id)
    return [_result_out(r) for r in rows]


@router.get("/domains/{domain_id}/dmarc/inbound")
async def inbound_hosts(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> list[dict]:
    await get_owned_domain(db, domain_id, user.organization_id)
    rows = await build_inbound_hosts(db, domain_id)
    return [
        {
            "host": r.host,
            "priority": r.priority,
            "provider_label": r.provider_label,
            "mx_status": r.mx_status,
            "starttls_status": r.starttls_status,
            "dane_status": r.dane_status,
            "mta_sts_status": r.mta_sts_status,
        }
        for r in rows
    ]


def _tls_rpt_row_out(r: TlsRptReport, failure_details: list) -> dict:
    """Shared row shaping for both _fetch_tls_rpt_rows and its paginated
    sibling."""
    return {
        "id": str(r.id),
        "org_name": r.org_name,
        "policy_type": r.policy_type.value,
        "date_range_begin": r.date_range_begin.isoformat(),
        "date_range_end": r.date_range_end.isoformat(),
        "successful_session_count": r.summary_success_count,
        "failed_session_count": r.summary_failure_count,
        "failure_details": failure_details,
    }


async def _fetch_tls_rpt_rows(
    db: AsyncSession,
    domain_id: uuid.UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    org_name: str | None,
    result_type: str | None,
    failures_only: bool,
) -> list[dict]:
    """Shared filter/fetch for all three /dmarc/tls-rpt/* endpoints below —
    same _apply_report_filters-style vocabulary the DMARC reports endpoints
    use (dmarc_reports.py), applied to RFC 8460 SMTP TLS reports. since/
    until/org_name/failures_only filter in SQL; result_type filters in
    Python after fetch (failure_details is a JSONB array — filtering its
    contents in SQL needs jsonb_array_elements, not worth it at this
    domain's real data volume: hundreds of rows over years, not raw
    message counts). A row that qualifies on result_type still returns its
    full failure_details, not just the matching entries — the point of
    drilling into one report is seeing everything it said, not a
    pre-filtered slice. Returns newest-first.

    `since`/`until` are computed once by the calling endpoint (via
    _parse_date_range) and threaded straight through — not recomputed
    here."""
    reports = await list_tls_rpt_reports_for_domain(
        db, domain_id, since=since, until=until, org_name=org_name, failures_only=failures_only
    )

    rows = []
    for r in reports:
        failure_details = r.failure_details if isinstance(r.failure_details, list) else []
        if result_type is not None and not any(item.get("result_type") == result_type for item in failure_details):
            continue
        rows.append(_tls_rpt_row_out(r, failure_details))
    return rows


async def _fetch_tls_rpt_rows_page(
    db: AsyncSession,
    domain_id: uuid.UUID,
    *,
    since: datetime | None,
    until: datetime | None,
    org_name: str | None,
    result_type: str | None,
    failures_only: bool,
    limit: int,
    before_id: uuid.UUID | None,
) -> tuple[list[dict], bool, str | None]:
    """Paginated sibling of _fetch_tls_rpt_rows, for the /reports list
    only — see list_tls_rpt_reports_for_domain_page. result_type still
    filters in Python after the SQL page comes back (same reason as
    _fetch_tls_rpt_rows: failure_details is JSONB, not worth
    jsonb_array_elements at this data volume), so a page can return fewer
    than `limit` visible rows when result_type narrows it — has_more
    still reflects whether the SQL fetch itself was exhausted, so "Load
    more" stays correct even then. next_before_id is derived from the
    last SQL row BEFORE the result_type filter, not the last visible row
    — deriving it from the visible rows would make the cursor undefined
    (and "Load more" silently disappear) whenever result_type filters out
    every row on a page, even though more matching history exists further
    back. The frontend must page on this field, not on the last visible
    row's id.

    `since`/`until` are computed once by the calling endpoint (via
    _parse_date_range) and threaded straight through — not recomputed
    here."""
    reports, has_more = await list_tls_rpt_reports_for_domain_page(
        db, domain_id, since=since, until=until, org_name=org_name, failures_only=failures_only,
        limit=limit, before_id=before_id,
    )

    rows = []
    for r in reports:
        failure_details = r.failure_details if isinstance(r.failure_details, list) else []
        if result_type is not None and not any(item.get("result_type") == result_type for item in failure_details):
            continue
        rows.append(_tls_rpt_row_out(r, failure_details))

    next_before_id = str(reports[-1].id) if reports else None
    return rows, has_more, next_before_id


@router.get("/domains/{domain_id}/dmarc/tls-rpt/summary")
async def tls_rpt_summary(
    domain_id: uuid.UUID,
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    org_name: str | None = Query(None),
    result_type: str | None = Query(None),
    failures_only: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    await get_owned_domain(db, domain_id, user.organization_id)
    since, until = _parse_date_range(date_from, date_to)
    rows = await _fetch_tls_rpt_rows(
        db, domain_id, since=since, until=until, org_name=org_name, result_type=result_type, failures_only=failures_only
    )

    total_success = sum(r["successful_session_count"] for r in rows)
    total_failure = sum(r["failed_session_count"] for r in rows)
    total_sessions = total_success + total_failure
    failure_rate_pct = round(total_failure / total_sessions * 100, 1) if total_sessions else None

    return {
        "total_reports": len(rows),
        "total_successful_sessions": total_success,
        "total_failed_sessions": total_failure,
        "failure_rate_pct": failure_rate_pct,
        "distinct_reporting_orgs": len({r["org_name"] for r in rows}),
        "last_report_received_at": rows[0]["date_range_begin"] if rows else None,
        "policy_type": rows[0]["policy_type"] if rows else None,
    }


@router.get("/domains/{domain_id}/dmarc/tls-rpt/reports")
async def tls_rpt_reports(
    domain_id: uuid.UUID,
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    org_name: str | None = Query(None),
    result_type: str | None = Query(None),
    failures_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    before_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Row granularity is one TlsRptReport (one policy-domain within one
    report). Cursor-paginated — see
    docs/superpowers/specs/2026-09-15-reusable-pagination-design.md.
    /summary and /by-sender stay unpaginated on purpose: both need the
    complete result set to compute correct totals/aggregates, not a page
    of it."""
    await get_owned_domain(db, domain_id, user.organization_id)
    since, until = _parse_date_range(date_from, date_to)
    rows, has_more, next_before_id = await _fetch_tls_rpt_rows_page(
        db, domain_id, since=since, until=until, org_name=org_name, result_type=result_type,
        failures_only=failures_only, limit=limit, before_id=before_id,
    )
    return {"reports": rows, "has_more": has_more, "next_before_id": next_before_id}


@router.get("/domains/{domain_id}/dmarc/tls-rpt/by-sender")
async def tls_rpt_by_sender(
    domain_id: uuid.UUID,
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    org_name: str | None = Query(None),
    result_type: str | None = Query(None),
    failures_only: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    await get_owned_domain(db, domain_id, user.organization_id)
    since, until = _parse_date_range(date_from, date_to)
    rows = await _fetch_tls_rpt_rows(
        db, domain_id, since=since, until=until, org_name=org_name, result_type=result_type, failures_only=failures_only
    )

    senders: dict[str, dict] = {}
    for r in rows:
        entry = senders.setdefault(
            r["org_name"],
            {"org_name": r["org_name"], "successful_session_count": 0, "failed_session_count": 0, "failure_reasons": {}},
        )
        entry["successful_session_count"] += r["successful_session_count"]
        entry["failed_session_count"] += r["failed_session_count"]
        for item in r["failure_details"]:
            rt = item.get("result_type")
            if not rt:
                continue
            entry["failure_reasons"][rt] = entry["failure_reasons"].get(rt, 0) + (item.get("failed_session_count") or 0)

    senders_out = []
    for entry in senders.values():
        reasons = [{"result_type": rt, "count": c} for rt, c in entry["failure_reasons"].items()]
        reasons.sort(key=lambda x: x["count"], reverse=True)
        senders_out.append(
            {
                "org_name": entry["org_name"],
                "successful_session_count": entry["successful_session_count"],
                "failed_session_count": entry["failed_session_count"],
                "failure_reasons": reasons,
            }
        )
    senders_out.sort(key=lambda s: s["failed_session_count"], reverse=True)
    return senders_out


@router.get("/domains/{domain_id}/dmarc/rua-check")
async def dmarc_rua_check(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Does this domain's published rua= actually point at its report
    destination — the org's connected mailbox if it has one, else the
    domain's own hosted address (see POST
    /domains/{id}/hosted-report-address)? A domain can be verified with a clean DNS baseline and still
    never send this product a single report if rua= was never set (or was
    later changed) to point here — see dmarc_record.py."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    connection = await get_org_mailbox_connection(db, user.organization_id)
    destination = report_destination(domain, connection)
    if destination is None:
        return {"status": "no_mailbox", "current_targets": [], "org_mailbox_address": None}

    async with outside_transaction(db, user.organization_id, limit=(live_dns_limiter, str(user.id))):
        result = await check_rua_destination(domain.name, destination)
    return {
        "status": result.status,
        "current_targets": result.current_targets,
        "org_mailbox_address": destination.address,
    }


# Same limit as one domain in the daily sweep.
RECHECK_TIMEOUT = 180


@router.post("/domains/{domain_id}/checks/recheck")
async def recheck_domain(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(require_org_admin)
) -> list[dict]:
    domain = await get_owned_domain(db, domain_id, user.organization_id)

    if domain.verification_status != DomainVerificationStatus.verified:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "domain must be verified before best-practice checks can run"
        )

    org = await db.get(Organization, user.organization_id)
    inputs = await check_inputs(db, domain)
    async with outside_transaction(
        db, user.organization_id, limit=(recheck_limiter, str(user.organization_id)), seconds=RECHECK_TIMEOUT
    ):
        findings = await run_checks(domain, org, inputs)
    rows = await persist_checks(db, domain, inputs, findings)
    await db.commit()

    return [_result_out(r) for r in rows]


@router.get("/domains/{domain_id}/dns/mta-sts-builder")
async def mta_sts_builder(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Live DNS/HTTPS state + a safe starting policy for the MTA-STS policy
    builder UI — mirrors the DMARC Policy Builder's current_record/
    recommendation split, generated fresh each call (no DB storage, same
    as mta_sts.py's own check()). The mx: recommendation is deliberately
    an exact-match list of the real, currently-resolved MX hosts rather
    than a guessed wildcard — see _mx_covered's docstring for why a wrong
    wildcard is actively worse than none (the exact bug found against a
    real Microsoft 365 customer domain during development: mx: *.mx.microsoft
    looked plausible but didn't actually cover the real two-label MX host).
    Verified domains only, like the best-practice checks: the policy fetch
    connects to a host the domain's owner controls."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    if domain.verification_status != DomainVerificationStatus.verified:
        raise HTTPException(status.HTTP_409_CONFLICT, "verify this domain before using the MTA-STS policy builder")

    async with outside_transaction(db, user.organization_id, limit=(live_dns_limiter, str(user.id))):
        return await _mta_sts_builder_state(domain.name)


async def _mta_sts_builder_state(domain_name: str) -> dict:
    try:
        mx_records = await resolve_mx(domain_name)
    except DnsLookupError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Could not look up MX records: {exc}")

    mx_hosts: list[str] = []
    if mx_records and not is_null_mx(mx_records):
        for _preference, host in sorted(mx_records, key=lambda r: r[0]):
            if host not in mx_hosts:
                mx_hosts.append(host)

    current_txt: str | None = None
    try:
        txt_records = await resolve_txt_strict(f"_mta-sts.{domain_name}")
        sts_records = [r for r in txt_records if r.strip().lower().startswith("v=stsv1")]
        if sts_records:
            current_txt = sts_records[0].strip()
    except DnsLookupError:
        current_txt = None

    current_policy: dict | None = None
    current_policy_fetch_error: str | None = None
    fetch_result = await fetch_policy_file(domain_name)
    if fetch_result.error is not None:
        current_policy_fetch_error = fetch_result.error
    elif fetch_result.body is not None:
        parsed = _parse_policy(fetch_result.body)
        mx_patterns = parsed.get("mx", [])
        current_policy = {
            "raw": fetch_result.body,
            "mode": parsed.get("mode"),
            "mx_patterns": mx_patterns if isinstance(mx_patterns, list) else [],
            "max_age": parsed.get("max_age"),
        }

    recommended_mode = "testing"
    if current_policy and current_policy["mode"] == "enforce" and mx_hosts:
        if all(_mx_covered(h, current_policy["mx_patterns"]) for h in mx_hosts):
            recommended_mode = "enforce"

    return {
        "mx_hosts": mx_hosts,
        "current_txt": current_txt,
        "current_policy": current_policy,
        "current_policy_fetch_error": current_policy_fetch_error,
        "recommended_mode": recommended_mode,
    }


@router.get("/domains/{domain_id}/dns/tls-rpt-builder")
async def tls_rpt_builder(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Live DNS state + report-destination status for the TLS-RPT policy
    builder UI — mirrors dmarc_rua_check/the DMARC Policy Builder's
    rua-destination check for _smtp._tls.<domain> instead of _dmarc.<domain>.
    Shares hosted_report_address with the DMARC side (see
    POST /domains/{id}/hosted-report-address) — one hosted mailbox per
    domain receives both DMARC aggregate and TLS-RPT reports, not two
    separate addresses."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)

    connection = await get_org_mailbox_connection(db, user.organization_id)
    destination = report_destination(domain, connection)

    lookup_error = False
    async with outside_transaction(db, user.organization_id, limit=(live_dns_limiter, str(user.id))):
        try:
            current = await fetch_current_tls_rpt_record(domain.name)
        except DnsLookupError:
            current = None
            lookup_error = True

        if destination is not None:
            rua_result = await check_tls_rpt_rua_destination(domain.name, destination)
            rua_destination = {"status": rua_result.status, "current_targets": rua_result.current_targets}
        else:
            rua_destination = {"status": "no_mailbox", "current_targets": []}

    return {
        "current_record": {"raw": current.raw, "tags": current.tags} if current is not None else None,
        "current_record_lookup_error": lookup_error,
        "rua_destination": rua_destination,
        "org_mailbox_address": destination.address if destination else None,
        "hosted_report_address": domain.hosted_report_address,
        "has_own_mailbox": connection is not None,
    }


def _spf_includes(record: str | None) -> set[str]:
    return {
        t.split(":", 1)[1].lower() for t in (record or "").split()[1:] if t.lower().lstrip("+-~?").startswith("include:")
    }


async def _spf_suggestions(db: AsyncSession, domain, current: str | None) -> list[dict]:
    """Approved senders the record doesn't cover yet, when adding their
    service's include would help: their mail uses this domain itself as the
    envelope-from (the address SPF checks). A service that bounces through
    its own domain is checked against that domain's SPF, so including it
    here changes nothing; DKIM is what aligns that mail."""
    approved = [
        r.service_label
        for r in await dmarc_reports_repo.list_sender_reviews_for_domain(db, domain.id)
        if r.status == SenderReviewStatus.approved
    ]
    if not approved:
        return []
    since = datetime.now(timezone.utc) - timedelta(days=await rating_window_days(db, domain.organization_id))
    senders = {s["service_label"]: s for s in await service_breakdown(db, domain.id, since=since)}
    included = _spf_includes(current)
    suggestions = []
    for label in approved:
        provider = provider_for_sender(label)
        sender = senders.get(label)
        if provider is None or sender is None or provider.include in included:
            continue
        details = await dmarc_reports_repo.sender_auth_details(
            db, domain.id, [ip["source_ip"] for ip in sender["source_ips"]], since
        )
        if domain.name.lower() not in {name.lower() for name in details["spf_domains"]}:
            continue
        suggestions.append({"provider_key": provider.key, "sender_label": label, "messages": sender["volume"]})
    return suggestions


@router.get("/domains/{domain_id}/dns/spf-builder")
async def spf_builder(
    domain_id: uuid.UUID, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """The published SPF record (the builder starts from it), the services
    the builder offers, and approved senders the record doesn't cover."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    lookup_error = False
    async with outside_transaction(db, user.organization_id, limit=(live_dns_limiter, str(user.id))):
        try:
            records = [
                " ".join(r.split()) for r in await resolve_txt_strict(domain.name) if spf.SPF_PREFIX_RE.match(r.strip())
            ]
        except DnsLookupError:
            records = []
            lookup_error = True
    current = records[0] if records else None
    return {
        "current_record": current,
        "current_record_count": len(records),
        "current_record_lookup_error": lookup_error,
        "providers": [{"key": p.key, "label": p.label, "include": p.include} for p in SPF_PROVIDERS],
        "suggestions": await _spf_suggestions(db, domain, current),
    }


class SpfDraft(BaseModel):
    record: str = Field(max_length=spf.MAX_RECORD_CHARS)

    @field_validator("record")
    @classmethod
    def _an_spf_record(cls, value: str) -> str:
        value = " ".join(value.split())
        if not spf.SPF_PREFIX_RE.match(value):
            raise ValueError("an SPF record starts with v=spf1")
        if not value.isascii() or not value.isprintable():
            raise ValueError("an SPF record holds plain ASCII characters only")
        if len(value.split()) > spf.MAX_DRAFT_TERMS:
            raise ValueError(f"at most {spf.MAX_DRAFT_TERMS} parts")
        return value


@router.post("/domains/{domain_id}/dns/spf-builder/evaluate")
async def spf_builder_evaluate(
    domain_id: uuid.UUID, body: SpfDraft, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    """Counts the builder's draft as the SPF check would count it once
    published: DNS lookups (limit 10) and void lookups (limit 2)."""
    domain = await get_owned_domain(db, domain_id, user.organization_id)
    async with outside_transaction(db, user.organization_id, limit=(spf_evaluate_limiter, str(user.id))):
        return await spf.evaluate(domain.name, body.record)
