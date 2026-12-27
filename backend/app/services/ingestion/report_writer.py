"""Turns a parsedmarc-parsed report dict (see parsedmarc_adapter.py) into
rows in our own schema. Every write function is idempotent — reprocessing
the same message (e.g. after a poll run that failed partway through and
retried, since Graph's delta query only gives a resume token per page, not
per message) is safe: a duplicate natural key just rolls back its own
SAVEPOINT and is reported as "already ingested" rather than aborting the
whole batch or erroring."""

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dmarc_forensic import DmarcForensicReport
from app.models.domain import Domain
from app.models.enums import AuthResult, Disposition, TlsRptPolicyType
from app.models.organization import Organization
from app.models.tls_rpt import TlsRptReport
from app.repositories.dmarc_reports import (
    count_left_out_reports_since,
    delete_unverified_aggregate_duplicate,
    delete_unverified_tls_rpt_duplicate,
    distinct_header_froms_for_domain_or_descendants,
    insert_aggregate_report_if_new,
    insert_forensic_report_if_new,
    insert_tls_rpt_report_if_new,
    list_unmatched_aggregate_reports,
    list_unmatched_forensic_reports_for_org,
    list_unmatched_tls_rpt_reports_for_org,
    trusted_reporter_domains,
    update_record_domain_id_for_header_from,
)
from app.services.ingestion import clean_values as clean
from app.services.ingestion.domain_matcher import match_domain
from app.services.ingestion.sender_auth import UNCHECKED, SenderAuth, claimed_domain, decide, is_authentic_reporter


def _sender_columns(sender: SenderAuth, verified: bool | None) -> dict:
    return {
        "sender_verified": verified,
        "sender_domain": sender.domain,
        "sender_origin": sender.origin,
        "sender_dmarc": sender.dmarc,
        "sender_matches_reporter": sender.matches_reporter,
    }

logger = logging.getLogger(__name__)

# Reports the sender check leaves out are kept for review, but anyone can
# send them: a limit per organization per day, and on what each one keeps.
MAX_LEFT_OUT_PER_DAY = 200
MAX_LEFT_OUT_RECORDS = 100


async def _left_out_quota_used(db: AsyncSession, organization_id: uuid.UUID) -> bool:
    since = datetime.now(timezone.utc) - timedelta(days=1)
    return await count_left_out_reports_since(db, organization_id, since) >= MAX_LEFT_OUT_PER_DAY


def _parse_agg_datetime(value: str) -> datetime:
    # parsedmarc's aggregate begin_date/end_date and forensic arrival_date_utc
    # are both "YYYY-MM-DD HH:MM:SS" strings, already converted to UTC.
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def aggregate_report_row(
    organization_id: uuid.UUID,
    domain_id: uuid.UUID | None,
    parsed: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
    verified: bool | None = None,
) -> DmarcAggregateReport:
    """The report-level row for a parsed aggregate report (no records)."""
    metadata = parsed["report_metadata"]
    policy = parsed["policy_published"]
    return DmarcAggregateReport(
        organization_id=organization_id,
        domain_id=domain_id,
        report_id=metadata["report_id"],
        org_name=metadata["org_name"],
        email=metadata.get("org_email"),
        date_range_begin=_parse_agg_datetime(metadata["begin_date"]),
        date_range_end=_parse_agg_datetime(metadata["end_date"]),
        policy_published_domain=policy["domain"],
        policy_p=clean.policy(policy.get("p")),
        policy_sp=clean.policy(policy.get("sp")),
        policy_pct=int(policy["pct"]) if policy.get("pct") not in (None, "") else None,
        policy_adkim=policy.get("adkim"),
        policy_aspf=policy.get("aspf"),
        source_message_id=source_message_id,
        received_at=datetime.now(timezone.utc),
        **_sender_columns(sender, verified),
    )


def aggregate_record_row(
    organization_id: uuid.UUID,
    report_id: uuid.UUID,
    domain_id: uuid.UUID | None,
    record: dict,
    verified: bool | None,
    created_at: datetime,
) -> DmarcAggregateRecord:
    """One record (one source IP, one header_from) of a parsed aggregate report."""
    evaluated = record["policy_evaluated"]
    identifiers = record["identifiers"]
    return DmarcAggregateRecord(
        organization_id=organization_id,
        report_id=report_id,
        domain_id=domain_id,
        source_ip=record["source"]["ip_address"],
        count=clean.count(record["count"]),
        disposition=Disposition(evaluated["disposition"]),
        dkim_result=AuthResult(evaluated["dkim"]),
        spf_result=AuthResult(evaluated["spf"]),
        header_from=identifiers["header_from"],
        envelope_from=identifiers.get("envelope_from"),
        envelope_to=identifiers.get("envelope_to"),
        auth_results=clean.auth_results(record.get("auth_results")),
        policy_evaluated_reasons=evaluated.get("policy_override_reasons") or None,
        sender_verified=verified,
        created_at=created_at,
    )


async def write_aggregate_report(
    db: AsyncSession,
    organization_id: uuid.UUID,
    parsed: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
    verified: bool | None = None,
) -> bool:
    """Returns True if newly written, False if this exact report was already
    ingested (natural key: organization + org_name + report_id + published domain,
    per RFC 7489's own dedup guidance)."""
    if verified is False and await _left_out_quota_used(db, organization_id):
        logger.info("left-out report limit reached for organization %s, skipping", organization_id)
        return False
    domain_id = await match_domain(db, organization_id, parsed["policy_published"]["domain"])
    report = aggregate_report_row(organization_id, domain_id, parsed, source_message_id, sender, verified)

    if verified or is_authentic_reporter(sender):
        await delete_unverified_aggregate_duplicate(db, report, inauthentic_only=not verified)
    if not await insert_aggregate_report_if_new(db, report):
        metadata = parsed["report_metadata"]
        logger.debug("duplicate aggregate report %s from %s, skipping", metadata.get("report_id"), metadata.get("org_name"))
        return False

    # RFC 7489 §7.2 keeps policy_published/domain (report-level: whichever
    # domain's DMARC record the receiver's DNS walk actually found) and each
    # record's identifiers/header_from (the literal RFC5322.From of that one
    # message) deliberately separate — a single report legitimately bundles
    # records for an organizational domain and any number of its subdomains,
    # since subdomain mail is evaluated against the inherited parent policy.
    # Attributing every record to the report's domain_id (as if the whole
    # report were about one domain) silently folds subdomain traffic into
    # the parent's stats forever. Re-resolving per header_from — cached here
    # since most reports only have a handful of distinct values across many
    # source-IP records — is what match_domain's own "closest registered
    # ancestor" walk is for.
    header_from_domain_ids: dict[str, uuid.UUID | None] = {}
    now = datetime.now(timezone.utc)
    records = []
    kept = parsed["records"] if verified is not False else parsed["records"][:MAX_LEFT_OUT_RECORDS]
    for rec in kept:
        header_from = rec["identifiers"]["header_from"]
        if header_from not in header_from_domain_ids:
            header_from_domain_ids[header_from] = await match_domain(db, organization_id, header_from)
        records.append(aggregate_record_row(organization_id, report.id, header_from_domain_ids[header_from], rec, verified, now))
    db.add_all(records)
    await db.flush()
    return True


async def write_forensic_report(
    db: AsyncSession,
    organization_id: uuid.UUID,
    parsed: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
    verified: bool | None = None,
) -> bool:
    reported_domain = parsed.get("reported_domain") or ""
    domain_id = await match_domain(db, organization_id, reported_domain) if reported_domain else None
    source = parsed.get("source") or {}

    report = DmarcForensicReport(
        organization_id=organization_id,
        domain_id=domain_id,
        arrival_date=_parse_agg_datetime(parsed["arrival_date_utc"]),
        source_ip=source.get("ip_address"),
        reported_domain=reported_domain,
        original_envelope_id=parsed.get("original_envelope_id"),
        dkim_domain=parsed.get("dkim_domain"),
        spf_dns=parsed.get("spf_dns"),
        authentication_results=parsed.get("authentication_results"),
        raw_message=parsed.get("sample"),
        source_message_id=source_message_id,
        created_at=datetime.now(timezone.utc),
        **_sender_columns(sender, verified),
    )
    if not await insert_forensic_report_if_new(db, report):
        logger.debug("duplicate forensic report for message %s, skipping", source_message_id)
        return False
    return True


def _parse_tls_rpt_datetime(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def tls_rpt_row(
    organization_id: uuid.UUID,
    domain_id: uuid.UUID | None,
    parsed: dict,
    policy: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
    verified: bool | None = None,
) -> TlsRptReport:
    """The row for one policy entry of a parsed TLS-RPT report."""
    now = datetime.now(timezone.utc)
    return TlsRptReport(
        organization_id=organization_id,
        domain_id=domain_id,
        org_name=parsed["organization_name"],
        date_range_begin=_parse_tls_rpt_datetime(parsed["begin_date"]),
        date_range_end=_parse_tls_rpt_datetime(parsed["end_date"]),
        policy_type=TlsRptPolicyType(policy["policy_type"]),
        policy_domain=policy["policy_domain"],
        policy_string={"policy_strings": policy.get("policy_strings")},
        summary_success_count=clean.count(policy.get("successful_session_count")),
        summary_failure_count=clean.count(policy.get("failed_session_count")),
        failure_details=policy.get("failure_details") or None,
        source_message_id=source_message_id,
        received_at=now,
        created_at=now,
        **_sender_columns(sender, verified),
    )


async def write_smtp_tls_report(
    db: AsyncSession,
    organization_id: uuid.UUID,
    parsed: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
    verified: bool | None = None,
) -> int:
    """A single TLS-RPT report can cover multiple policy domains — one row
    is written per policy entry. Returns the count of newly-written rows
    (policies already ingested are skipped, not counted)."""
    written = 0
    if verified is False and await _left_out_quota_used(db, organization_id):
        logger.info("left-out report limit reached for organization %s, skipping", organization_id)
        return 0
    for policy in parsed.get("policies", [])[:MAX_LEFT_OUT_RECORDS if verified is False else None]:
        domain_id = await match_domain(db, organization_id, policy["policy_domain"])
        report = tls_rpt_row(organization_id, domain_id, parsed, policy, source_message_id, sender, verified)
        if verified or is_authentic_reporter(sender):
            await delete_unverified_tls_rpt_duplicate(db, report, inauthentic_only=not verified)
        if await insert_tls_rpt_report_if_new(db, report):
            written += 1
        else:
            logger.debug(
                "duplicate TLS-RPT policy %s from %s, skipping", policy["policy_domain"], parsed.get("organization_name")
            )
    return written


def _claimed_reporter_domains(report_type: str, report: dict) -> list[str]:
    """Which organization the report says sent it — what the authenticated
    sender has to match (sender_auth.reporter_matches). Forensic reports
    name no reporter, so only the DMARC verdict applies to them."""
    if report_type == "aggregate":
        metadata = report.get("report_metadata") or {}
        candidates = [metadata.get("org_email"), metadata.get("org_name")]
    elif report_type == "smtp_tls":
        candidates = [report.get("contact_info"), report.get("organization_name")]
    else:
        return []
    return [domain for domain in map(claimed_domain, candidates) if domain]


async def write_report(
    db: AsyncSession,
    organization_id: uuid.UUID,
    parsed_email: dict,
    source_message_id: str,
    sender: SenderAuth = UNCHECKED,
) -> dict[str, int]:
    """Writes whichever report type parse_report_email found; returns counts
    of newly-written rows keyed the same as the mailbox poll job's stats,
    plus unverified_senders when the organization's sender check leaves the
    report out."""
    report_type = parsed_email["report_type"]
    report = parsed_email["report"]
    sender = sender.for_reporter(_claimed_reporter_domains(report_type, report))
    org = await db.get(Organization, organization_id)
    verified = decide(org.report_sender_check, sender, await trusted_reporter_domains(db, organization_id))
    counts: dict[str, int] = {}
    if report_type == "aggregate":
        counts["aggregate_reports"] = int(
            await write_aggregate_report(db, organization_id, report, source_message_id, sender, verified)
        )
    elif report_type == "forensic":
        counts["forensic_reports"] = int(
            await write_forensic_report(db, organization_id, report, source_message_id, sender, verified)
        )
    elif report_type == "smtp_tls":
        counts["tls_rpt_policies"] = await write_smtp_tls_report(
            db, organization_id, report, source_message_id, sender, verified
        )
    if counts and verified is False:
        logger.warning(
            "report in message %s left out by the sender check (from %s, origin %s, dmarc %s, matches reporter %s)",
            source_message_id, sender.domain, sender.origin, sender.dmarc, sender.matches_reporter,
        )
        counts["unverified_senders"] = 1
    return counts


async def resweep_unmatched_reports(db: AsyncSession, organization_id: uuid.UUID) -> dict:
    """Re-runs match_domain() against every report currently sitting in the
    "unmatched" bucket (domain_id IS NULL) for this org, re-linking anything
    that now resolves — the same domain-registered-after-some-reports-already-
    arrived gap this function exists to close. Called right after a domain is
    created (see app/routers/domains.py); cheap enough to run synchronously
    since the unmatched bucket is self-limiting (only grows between when
    reports start arriving and when the relevant domain gets registered)."""
    counts = {"aggregate_reports": 0, "forensic_reports": 0, "tls_rpt_reports": 0}

    for report in await list_unmatched_aggregate_reports(db, organization_id, limit=None):
        domain_id = await match_domain(db, organization_id, report.policy_published_domain)
        if domain_id is not None:
            report.domain_id = domain_id
            # Deliberately NOT blanket-copying this onto the report's
            # records anymore — a report's policy_published/domain and its
            # records' own header_from can legitimately differ (RFC 7489
            # §7.2, subdomain mail evaluated under an inherited parent
            # policy). resweep_domain_records (called alongside this for
            # the same newly-registered domain, see app/routers/domains.py)
            # re-matches records by their own header_from instead.
            counts["aggregate_reports"] += 1

    for report in await list_unmatched_forensic_reports_for_org(db, organization_id):
        if not report.reported_domain:
            continue
        domain_id = await match_domain(db, organization_id, report.reported_domain)
        if domain_id is not None:
            report.domain_id = domain_id
            counts["forensic_reports"] += 1

    for report in await list_unmatched_tls_rpt_reports_for_org(db, organization_id):
        domain_id = await match_domain(db, organization_id, report.policy_domain)
        if domain_id is not None:
            report.domain_id = domain_id
            counts["tls_rpt_reports"] += 1

    if any(counts.values()):
        await db.flush()
    return counts


async def resweep_domain_records(db: AsyncSession, organization_id: uuid.UUID, domain: Domain) -> int:
    """Re-attributes DmarcAggregateRecord rows by re-resolving match_domain()
    against each one's own header_from, scoped to exactly the header_from
    values this newly-registered domain could possibly affect: itself, or
    anything ending in ".{domain.name}" — nothing else is reachable by
    match_domain's ancestor walk now that this domain exists. Re-examines
    *existing* rows (not just domain_id IS NULL ones), so calling this for
    an already-registered domain doubles as a backfill using the exact same
    matching logic write_aggregate_report uses at ingestion time, rather
    than a separately-maintained one-off script. Called alongside
    resweep_unmatched_reports right after every domain is created (see
    app/routers/domains.py) — apex or subdomain, going forward or backfill,
    same call site."""
    candidates = await distinct_header_froms_for_domain_or_descendants(db, organization_id, domain.name)

    updated = 0
    for header_from in candidates:
        resolved_domain_id = await match_domain(db, organization_id, header_from)
        updated += await update_record_domain_id_for_header_from(db, organization_id, header_from, resolved_domain_id)

    if updated:
        await db.flush()
    return updated
