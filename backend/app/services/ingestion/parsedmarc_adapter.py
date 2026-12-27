"""Isolates parsedmarc's exact API surface from the rest of the app — the
pinned version is parsedmarc==11.0.2 (see requirements.txt); re-verify this
file against that package's actual functions if it's ever upgraded.

Deliberately uses parsedmarc as a PARSER ONLY, not via its mailbox
orchestration (parsedmarc.mail.graph.MSGraphConnection /
parsedmarc.get_dmarc_reports_from_mailbox): that path assumes it can create
folders and move/delete messages after processing (needs Mail.ReadWrite),
and has no delta/incremental fetch support of its own. Message fetching is
handled by app/services/graph/mailbox_poller.py (Graph delta query, Mail.Read
only); this module only turns the raw MIME bytes it hands over into a parsed
report dict.
"""

import asyncio
import email
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Literal, TypedDict

import parsedmarc

from app.config import settings

ReportType = Literal["aggregate", "forensic", "smtp_tls"]

# offline=True skips parsedmarc's optional source-IP reverse-DNS/geolocation
# enrichment — deliberate for now since dmarc_aggregate_records doesn't have
# columns to store that enrichment (source_ip is stored as-is; the dashboard
# can resolve/geolocate on read if that's wanted later) and skipping it avoids
# an extra DNS round-trip per unique source IP during ingestion.
_OFFLINE = True


class ParsedReport(TypedDict):
    report_type: ReportType
    report: dict


# parsedmarc refuses to unpack a report past this size (zip and gzip); its
# own default is 100 MB, far beyond any real report. Read on every call.
MAX_DECOMPRESSED_REPORT_BYTES = 25 * 1024 * 1024
parsedmarc.MAX_DECOMPRESSED_REPORT_SIZE = MAX_DECOMPRESSED_REPORT_BYTES


class UnparseableReportError(Exception):
    """Wraps any of parsedmarc's parser exceptions (InvalidAggregateReport,
    InvalidForensicReport, InvalidSMTPTLSReport, InvalidDMARCReport,
    ParserError) so callers only need to catch one type."""


# Caps on what one report may contain. Real reports stay far below these.
MAX_RECORDS_PER_REPORT = 20_000
MAX_TLS_POLICIES_PER_REPORT = 1_000


# parsedmarc copies each nested part as it walks the message, so deep or
# very many parts cost memory many times the message size.
MAX_MIME_DEPTH = 10
MAX_MIME_PARTS = 1_000


def _check_structure(raw_mime: bytes) -> None:
    parts = [(email.message_from_bytes(raw_mime), 0)]
    count = 0
    while parts:
        part, depth = parts.pop()
        count += 1
        if depth > MAX_MIME_DEPTH:
            raise UnparseableReportError(f"parts nested more than {MAX_MIME_DEPTH} deep")
        if count > MAX_MIME_PARTS:
            raise UnparseableReportError(f"more than {MAX_MIME_PARTS} parts")
        payload = part.get_payload()
        if isinstance(payload, list):
            parts.extend((child, depth + 1) for child in payload)


# The MIME type that makes an email a forensic report (RFC 6591).
_FORENSIC_PART = re.compile(rb"message/feedback-report", re.IGNORECASE)
_FORENSIC_OFF = "forensic report skipped (FORENSIC_REPORTS_ENABLED is off)"


def parse_report_email(raw_mime: bytes) -> ParsedReport:
    # Checked before parsing, so the copied message isn't parsed at all.
    if not settings.forensic_reports_enabled and _FORENSIC_PART.search(raw_mime):
        raise UnparseableReportError(_FORENSIC_OFF)
    _check_structure(raw_mime)
    try:
        result = parsedmarc.parse_report_email(raw_mime, offline=_OFFLINE)
    except Exception as exc:
        raise UnparseableReportError(f"{type(exc).__name__}: {exc}"[:500]) from exc
    if not settings.forensic_reports_enabled and result.get("report_type") not in ("aggregate", "smtp_tls"):
        raise UnparseableReportError(_FORENSIC_OFF)
    _check_limits(result)
    return result  # {"report_type": ..., "report": {...}}


# Parsing is CPU work on attacker-sent mail: off the event loop, with a time
# limit. A parse that runs over keeps its thread, so the pool is small.
PARSE_TIMEOUT_SECONDS = 60
_parse_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="report-parse")


async def in_parse_thread(parse: Callable[[bytes], ParsedReport], raw_mime: bytes) -> ParsedReport:
    """Runs `parse` (parse_report_email) in the parse pool."""
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(loop.run_in_executor(_parse_pool, parse, raw_mime), timeout=PARSE_TIMEOUT_SECONDS)
    except TimeoutError as exc:
        raise UnparseableReportError(f"parsing took longer than {PARSE_TIMEOUT_SECONDS} seconds") from exc


def valid_domain_name(name: object) -> bool:
    """Fits DNS limits: at most 253 characters, labels of 1-63 characters."""
    if not isinstance(name, str):
        return False
    name = name.strip().rstrip(".")
    if not name or len(name) > 253:
        return False
    return all(0 < len(label) <= 63 for label in name.split("."))


def _check_limits(result: dict) -> None:
    report_type, report = result.get("report_type"), result.get("report") or {}
    if report_type == "aggregate":
        records = report.get("records") or []
        if len(records) > MAX_RECORDS_PER_REPORT:
            raise UnparseableReportError(f"{len(records)} records, the limit is {MAX_RECORDS_PER_REPORT}")
        domains = [(report.get("policy_published") or {}).get("domain")]
        domains += [(r.get("identifiers") or {}).get("header_from") for r in records]
    elif report_type == "smtp_tls":
        policies = report.get("policies") or []
        if len(policies) > MAX_TLS_POLICIES_PER_REPORT:
            raise UnparseableReportError(f"{len(policies)} policies, the limit is {MAX_TLS_POLICIES_PER_REPORT}")
        domains = [p.get("policy_domain") for p in policies]
    else:
        reported = report.get("reported_domain")
        domains = [reported] if reported else []
    bad = next((d for d in domains if not valid_domain_name(d)), None)
    if bad is not None or any(d is None for d in domains):
        raise UnparseableReportError(f"invalid domain name {str(bad)[:80]!r}")
