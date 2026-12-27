"""DB-aware wrappers around score.compute_rating: fetch the observed DMARC
pass rate + latest DNS-check findings for one domain, score them, and (via
domain_policy_readiness) judge whether a domain has room to tighten its
DMARC policy and is actually ready to. Shared by /domains/{id}/rating,
/domains/ranked, /dmarc/posture, and the action-queue's
domain_ready_for_stricter_policy rule —
one implementation of each computation, not four."""

import dataclasses
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.organization import Organization
from app.models.enums import CheckType, DomainMailProfile, DomainVerificationStatus, SenderReviewStatus
from app.repositories.dmarc_reports import (
    latest_published_policy_for_domain,
    AuthCounts,
    list_sender_reviews_for_domain,
    policy_p_by_day_since,
    report_spread_excluding_blocked,
    windowed_auth_counts_excluding_blocked,
)
from app.services.dmarc_analytics import service_breakdown, unreviewed_high_volume_senders
from app.repositories.dns_checks import list_dns_check_results_at_latest_run
from app.services.rating.score import DomainRating, compute_rating

READY_TO_ENFORCE_MIN_VOLUME = 50
READY_TO_ENFORCE_MIN_PASS_PCT = 98.0
# A quiet domain is also ready with fewer messages when they are spread out:
# at least this many messages, on this many days, from this many receivers.
STEADY_MIN_MESSAGES = 10
STEADY_MIN_REPORT_DAYS = 7
STEADY_MIN_REPORTERS = 2
POLICY_STABILITY_MIN_DAYS = 14
# How far back the rating (and high_volume_failure, which is meant to stay
# consistent with it) looks — a rolling window rather than all-time, so a
# domain isn't scored against traffic from a year ago forever. The default;
# each organization picks its own (organizations.rating_window_days).
RATING_WINDOW_DAYS = 90
_NEXT_POLICY_RUNG = {"none": "quarantine", "quarantine": "reject"}


async def rating_window_days(db: AsyncSession, organization_id: uuid.UUID) -> int:
    """The organization's rating window (Settings → General), or the default."""
    days = (
        await db.execute(select(Organization.rating_window_days).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    return days or RATING_WINDOW_DAYS


async def organization_min_messages(db: AsyncSession, organization_id: uuid.UUID) -> int:
    value = (
        await db.execute(select(Organization.min_messages_to_enforce).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    return value or READY_TO_ENFORCE_MIN_VOLUME


async def min_messages_to_enforce(db: AsyncSession, domain: Domain) -> int:
    """The domain's override, else the organization's setting."""
    if domain.min_messages_to_enforce is not None:
        return domain.min_messages_to_enforce
    return await organization_min_messages(db, domain.organization_id)


async def _windowed_counts(db: AsyncSession, domain: Domain) -> AuthCounts:
    """Message counts over the organization's rating window, excluding
    traffic from senders explicitly marked blocked (SenderReview) —
    confirmed spoofing/abuse a domain owner has already dealt with
    shouldn't keep dragging the score down forever. Pending/unreviewed
    traffic still counts normally (only an explicit "blocked" excludes)."""
    days = await rating_window_days(db, domain.organization_id)
    since = datetime.now(timezone.utc) - timedelta(days=days)
    return await windowed_auth_counts_excluding_blocked(db, domain.id, since)


async def _windowed_totals(db: AsyncSession, domain: Domain) -> tuple[int, int]:
    """(total_count, dmarc_pass_count): see _windowed_counts."""
    counts = await _windowed_counts(db, domain)
    return counts.total, counts.dmarc_pass


async def latest_findings_by_type(db: AsyncSession, domain_id: uuid.UUID) -> dict[CheckType, list[DnsCheckResult]]:
    """Every DnsCheckResult row from the domain's most recent recheck,
    grouped by check_type — the same "latest checked_at" fetch used
    verbatim in app/routers/dns_checks.py's list_latest_checks."""
    return await list_dns_check_results_at_latest_run(db, domain_id)


async def compute_domain_rating(
    db: AsyncSession, domain: Domain, findings_by_type: dict[CheckType, list] | None = None
) -> tuple[DomainRating, int, int]:
    """Returns (rating, total_message_count, failed_message_count) — both
    over the same RATING_WINDOW_DAYS/blocked-excluded population the rating
    itself is scored on. Callers that need message volume for their own
    weighting/thresholds would otherwise have to re-run the same sum query
    themselves — this used to return failed counts from a *different*,
    all-time, unfiltered query at one call site (/domains/ranked), which is
    how "491 messages, 9,102 failed" (impossible under one population) could
    happen: two different populations shown side by side as if comparable.
    `findings_by_type` can be passed in by a caller that already fetched it
    (e.g. for check_status_counts on /domains/ranked) to avoid querying it
    twice."""
    counts = await _windowed_counts(db, domain)
    total_count, pass_count = counts.total, counts.dmarc_pass

    if findings_by_type is None:
        findings_by_type = await latest_findings_by_type(db, domain.id)

    rating = compute_rating(
        findings_by_type=findings_by_type,
        dmarc_pass_count=pass_count,
        total_message_count=total_count,
        mail_profile=domain.mail_profile,
        spf_pass_count=counts.spf_pass,
        dkim_pass_count=counts.dkim_pass,
    )
    return rating, total_count, total_count - pass_count


@dataclasses.dataclass
class PolicyReadiness:
    eligible: bool  # has a published policy that isn't already p=reject — room to tighten exists
    ready: bool
    latest_policy: str | None
    next_rung: str | None
    pass_rate_pct: float | None
    total_volume: int
    min_volume: int = READY_TO_ENFORCE_MIN_VOLUME
    # How it qualified: "volume" (enough messages), "steady" (a quiet domain with
    # reports spread over days and receivers) or "no_mail".
    basis: str | None = None
    # What's in the way when eligible but not ready: no_reports, unreviewed_sender,
    # too_little_data, pass_rate, sender_without_pass or stability.
    blocker_kind: str | None = None
    blocker: str | None = None
    unreviewed: list[dict] = dataclasses.field(default_factory=list)
    report_days: int = 0
    reporters: int = 0
    senders: int = 0
    stability_days: int = 0


def _missing_for_steady(total: int, report_days: int, reporters: int) -> list[str]:
    missing = []
    if total < STEADY_MIN_MESSAGES:
        missing.append(f"{total} of {STEADY_MIN_MESSAGES} messages")
    if report_days < STEADY_MIN_REPORT_DAYS:
        missing.append(f"reports on {report_days} of {STEADY_MIN_REPORT_DAYS} days")
    if reporters < STEADY_MIN_REPORTERS:
        missing.append(f"{reporters} of {STEADY_MIN_REPORTERS} receivers")
    return missing


async def domain_policy_readiness(
    db: AsyncSession,
    domain: Domain,
    rating: DomainRating | None = None,
    total_volume: int | None = None,
    services: list[dict] | None = None,
) -> PolicyReadiness:
    """Whether the domain is ready for the next policy step, and if not, why.
    The Fixes list, the DMARC builder, the domain list, the Overview and Ask AI
    all use this, so they agree. `rating`/`total_volume` and `services`
    (service_breakdown over the rating window) can be passed in by a caller
    that already has them."""
    min_volume = await min_messages_to_enforce(db, domain)
    if domain.verification_status != DomainVerificationStatus.verified:
        return PolicyReadiness(False, False, None, None, None, 0, min_volume)

    latest_policy = await latest_published_policy_for_domain(db, domain.id)
    next_rung = _NEXT_POLICY_RUNG.get((latest_policy or "").lower())
    if next_rung is None:
        return PolicyReadiness(False, False, latest_policy, None, None, 0, min_volume)

    if domain.mail_profile != DomainMailProfile.sends_mail:
        return PolicyReadiness(True, True, latest_policy, "reject", None, 0, min_volume, basis="no_mail")

    if rating is None or total_volume is None:
        rating, total_volume, _failed = await compute_domain_rating(db, domain)
    result = PolicyReadiness(True, False, latest_policy, next_rung, None, total_volume, min_volume)
    days = await rating_window_days(db, domain.organization_id)

    if rating.insufficient_data:
        result.blocker_kind, result.blocker = "no_reports", f"No reports in the last {days} days"
        return result

    pass_rate_factor = next((f for f in rating.factors if f.factor == "dmarc_pass_rate"), None)
    result.pass_rate_pct = pass_rate_factor.score_pct if pass_rate_factor is not None else None

    since = datetime.now(timezone.utc) - timedelta(days=days)
    if services is None:
        services = await service_breakdown(db, domain.id, since=since)
    reviews = {r.service_label: r.status for r in await list_sender_reviews_for_domain(db, domain.id)}
    reviewed = {label for label, status in reviews.items() if status != SenderReviewStatus.pending}
    senders = [s for s in services if reviews.get(s["service_label"]) != SenderReviewStatus.blocked]
    result.senders = len(senders)

    result.unreviewed = sorted(unreviewed_high_volume_senders(services, reviewed), key=lambda s: -s["volume"])
    if result.unreviewed:
        top = result.unreviewed[0]
        more = f" and {len(result.unreviewed) - 1} more" if len(result.unreviewed) > 1 else ""
        result.blocker_kind = "unreviewed_sender"
        result.blocker = f'{top["volume"]:,} messages from unreviewed sender "{top["service_label"]}"{more}'
        return result

    if total_volume >= min_volume:
        result.basis = "volume"
    else:
        result.report_days, result.reporters = await report_spread_excluding_blocked(db, domain.id, since)
        missing = _missing_for_steady(total_volume, result.report_days, result.reporters)
        if missing:
            result.blocker_kind = "too_little_data"
            result.blocker = (
                f"{total_volume:,} of {min_volume} messages in the last {days} days, "
                f"or for a quiet domain: {', '.join(missing)}"
            )
            return result
        result.basis = "steady"

    if result.pass_rate_pct is None or result.pass_rate_pct < READY_TO_ENFORCE_MIN_PASS_PCT:
        result.blocker_kind = "pass_rate"
        result.blocker = f"{result.pass_rate_pct or 0:g}% pass rate, needs {READY_TO_ENFORCE_MIN_PASS_PCT:g}%"
        return result

    if result.basis == "steady":
        without_pass = [s["service_label"] for s in senders if not s["dmarc_pass_pct"]]
        if without_pass:
            more = f" and {len(without_pass) - 1} more" if len(without_pass) > 1 else ""
            result.blocker_kind = "sender_without_pass"
            result.blocker = f'Sender "{without_pass[0]}"{more} has no messages passing DMARC'
            return result

    if next_rung == "reject":
        result.stability_days = await policy_stability_days(db, domain.id)
        if result.stability_days < POLICY_STABILITY_MIN_DAYS:
            result.blocker_kind = "stability"
            result.blocker = f"p=quarantine for {result.stability_days} of {POLICY_STABILITY_MIN_DAYS} days"
            return result

    result.ready = True
    return result


async def policy_stability_days(db: AsyncSession, domain_id: uuid.UUID, max_days: int = 60) -> int:
    """How many consecutive days (counting back from the most recent
    reporting day, within the last `max_days`) every report has agreed on
    the same published policy — a lightweight "has enforcement been
    stable" signal derived entirely from policy_p snapshots already stored
    per report, no new tracking column needed. A day where reports
    disagree on policy_p (e.g. a same-day DNS change) breaks the streak,
    same as a day at a genuinely different policy would."""
    since = datetime.now(timezone.utc) - timedelta(days=max_days)
    rows = await policy_p_by_day_since(db, domain_id, since)
    if not rows:
        return 0

    policies_by_day: dict = {}
    for day, policy in rows:
        policies_by_day.setdefault(day, set()).add(policy)

    current_policy = rows[0][1]
    streak = 0
    for day in sorted(policies_by_day.keys(), reverse=True):
        if policies_by_day[day] != {current_policy}:
            break
        streak += 1
    return streak
