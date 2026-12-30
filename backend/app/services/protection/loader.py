"""Reads what the engine needs from the database. The engine's own modules
don't import this one."""

import ipaddress
import json
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import Date, Text, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.domain import Domain
from app.models.enums import AuthResult, SenderReviewStatus
from app.repositories import protection as protection_repo
from app.repositories.dmarc_reports import (
    latest_published_policy_for_domain,
    list_sender_reviews_for_domain,
    policy_p_by_day_since,
)
from app.services.protection.naming import OTHER_SUFFIX, name_sender
from app.services.protection.types import DkimAuth, Record, SpfAuth
from app.services.source_identification.service_identifier import identify_many

POLICY_SINCE_MAX_DAYS = 90
# Reports this young still say what the domain publishes.
RECENT_REPORT_DAYS = 7


def _text(value) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _entries(auth_results, kind: str) -> list[dict]:
    found = auth_results.get(kind) if isinstance(auth_results, dict) else None
    return [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []


def _auth(stored: str | None) -> tuple[tuple[DkimAuth, ...], tuple[SpfAuth, ...]]:
    auth = json.loads(stored) if stored else None
    return (
        tuple(
            DkimAuth(_text(e.get("domain")), e.get("selector") or None, _text(e.get("result")))
            for e in _entries(auth, "dkim")
        ),
        tuple(
            SpfAuth(_text(e.get("domain")), _text(e.get("scope")) or None, _text(e.get("result")))
            for e in _entries(auth, "spf")
        ),
    )


def _reasons(stored: str | None) -> tuple[str, ...]:
    value = json.loads(stored) if stored else None
    if not isinstance(value, list):
        return ()
    return tuple(t for t in (_text(r.get("type")) for r in value if isinstance(r, dict)) if t)


async def load_records(db: AsyncSession, domain: Domain, *, since: date) -> list[Record]:
    """The domain's report rows from `since` on, rows that say the same on
    one day added up. Mail of subdomains without a row of their own is
    stored under the domain and comes along. Reports that failed the sender
    check are left out (app/db/report_trust.py). Doesn't commit."""
    day = cast(func.timezone("UTC", DmarcAggregateReport.date_range_begin), Date)
    grouped = (
        day,
        DmarcAggregateReport.org_name,
        DmarcAggregateReport.policy_p,
        DmarcAggregateReport.policy_sp,
        DmarcAggregateReport.policy_adkim,
        DmarcAggregateReport.policy_aspf,
        DmarcAggregateReport.policy_published_domain,
        DmarcAggregateRecord.source_ip,
        DmarcAggregateRecord.header_from,
        DmarcAggregateRecord.envelope_from,
        DmarcAggregateRecord.disposition,
        DmarcAggregateRecord.dkim_result,
        DmarcAggregateRecord.spf_result,
        DmarcAggregateRecord.auth_results,
        DmarcAggregateRecord.policy_evaluated_reasons,
    )
    # The address and the two JSON columns as text; many rows hold the same
    # JSON, read once below.
    columns = [func.host(c) if c is DmarcAggregateRecord.source_ip else c for c in grouped[:-2]]
    columns += [cast(grouped[-2], Text), cast(grouped[-1], Text)]
    rows = (
        await db.execute(
            select(*columns, func.sum(DmarcAggregateRecord.count))
            .join(DmarcAggregateReport, DmarcAggregateReport.id == DmarcAggregateRecord.report_id)
            .where(
                DmarcAggregateRecord.domain_id == domain.id,
                DmarcAggregateReport.date_range_begin >= datetime.combine(since, time.min, tzinfo=timezone.utc),
            )
            .group_by(*grouped)
        )
    ).all()
    if not rows:
        return []

    identities = await identify_many(db, list({row[7] for row in rows}))
    auth_of: dict[str | None, tuple] = {}
    reasons_of: dict[str | None, tuple[str, ...]] = {}
    records = []
    for (
        report_day, reporter, policy_p, policy_sp, adkim, aspf, published_domain, ip, header_from, envelope_from,
        disposition, dkim, spf, auth, reasons, count,
    ) in rows:
        identity = identities.get(ip)
        published_domain = _text(published_domain).rstrip(".")
        if auth not in auth_of:
            auth_of[auth] = _auth(auth)
        if reasons not in reasons_of:
            reasons_of[reasons] = _reasons(reasons)
        records.append(
            Record(
                day=report_day,
                reporter=reporter,
                source_ip=ip,
                count=int(count),
                header_from=header_from,
                envelope_from=envelope_from,
                disposition=disposition.value,
                dkim_aligned=dkim == AuthResult.pass_,
                spf_aligned=spf == AuthResult.pass_,
                dkim=auth_of[auth][0],
                spf=auth_of[auth][1],
                reasons=reasons_of[reasons],
                policy_p=_text(policy_p) or None,
                # A reverse name that doesn't point back proves nothing.
                ptr=identity.ptr_hostname if identity is not None and identity.fcrdns_valid is True else None,
                policy_sp=_text(policy_sp) or None,
                policy_adkim=_text(adkim) or None,
                policy_aspf=_text(aspf) or None,
                subdomain=bool(published_domain) and _text(header_from).rstrip(".").endswith("." + published_domain),
            )
        )
    return records


def sender_key(service_label: str, own_domain: str = "") -> str:
    """The engine's key for a label of the sender inventory: named the way
    the engine names a row from that IP or with that reverse name."""
    label = service_label.strip()
    row = {"day": date.min, "reporter": "", "count": 0, "header_from": own_domain, "envelope_from": None,
           "disposition": "none", "dkim_aligned": False, "spf_aligned": False}
    try:
        ipaddress.ip_address(label)
    except ValueError:
        pass
    else:
        return name_sender(Record(source_ip=label, **row), own_domain).key
    host = label.lower().rstrip(".")
    if "." in host and " " not in host:
        return name_sender(Record(source_ip="", ptr=host, **row), own_domain).key
    return "svc:" + " ".join(label.lower().split())


async def load_reviews(db: AsyncSession, domain: Domain) -> dict[str, str]:
    """Approved and blocked senders by engine key: a service name becomes
    "svc:<name>", a domain what the engine calls that domain, an IP its
    "ip:<network>"; when both land on one key, approved wins. An approved
    service also counts for its "svc:<name>/other": it was approved before
    the engine told the two apart. A review by sender key
    (protection_reviews) wins over all of these."""
    reviews: dict[str, str] = {}
    for review in await list_sender_reviews_for_domain(db, domain.id):
        if review.status not in (SenderReviewStatus.approved, SenderReviewStatus.blocked):
            continue
        key = sender_key(review.service_label, domain.name)
        if reviews.get(key) != SenderReviewStatus.approved.value:
            reviews[key] = review.status.value
    for key, status in list(reviews.items()):
        if key.startswith("svc:") and not key.endswith(OTHER_SUFFIX) and status == SenderReviewStatus.approved.value:
            reviews[key + OTHER_SUFFIX] = status
    # Reviews made on the protection page win.
    reviews.update(await protection_repo.reviews_by_key(db, domain.id))
    return reviews


async def current_policy(db: AsyncSession, domain: Domain) -> tuple[str | None, date | None]:
    """The policy the newest report shows, and the first day of the unbroken
    run of days on which every report showed it (at most
    POLICY_SINCE_MAX_DAYS back)."""
    policy = await latest_published_policy_for_domain(db, domain.id)
    if policy is None:
        return None, None
    since = datetime.now(timezone.utc) - timedelta(days=POLICY_SINCE_MAX_DAYS)
    by_day: dict[date, set[str]] = {}
    for day, value in await policy_p_by_day_since(db, domain.id, since):
        by_day.setdefault(day.date(), set()).add(_text(value))
    held_since = None
    for day in sorted(by_day, reverse=True):
        if by_day[day] != {policy}:
            break
        held_since = day
    return policy, held_since


async def reported_recently(db: AsyncSession, domain: Domain) -> bool:
    """Whether a report about the domain covers one of the last RECENT_REPORT_DAYS days."""
    since = datetime.now(timezone.utc) - timedelta(days=RECENT_REPORT_DAYS)
    return bool(await policy_p_by_day_since(db, domain.id, since))
