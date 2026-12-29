"""Under a strict policy: does a known sender fail now?

A known sender fails when, since the step or over its latest days, at least
`floor_messages` more of its messages fail than its share before would give,
and that is at least `floor_share` of its mail. Mail the sender
only passed on (see verdict.counts_as_passed_on) is left out, as the ladder
leaves it out.

A sender that fails under LOW_RATE of its mail is judged on its latest
LOW_RUN_DAYS only, and takes the policy down one step at a time."""

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, timedelta

from app.services.protection.simulate import POLICIES, applied_policy, is_spared
from app.services.protection.streams import POOL_KEY
from app.services.protection.types import REAL, Decision, Judgement, Record, Stream, Verdict
from app.services.protection.verdict import counts_as_passed_on

BASELINE_DAYS = 30  # what failed before is measured over this many days
LOW_RATE = 0.05  # below this a sender mostly works
LOW_RUN_DAYS = 30  # a low rate is not added up over a longer time than this
NOISE = 3  # a rate counts as higher when it is this many standard deviations over the one before
# A sender that failed now and then before is judged on this many of its
# report days at least, unless most of its mail fails.
MIN_RUN_DAYS = 3
BROKEN_SHARE = 0.5
# Failures come in clumps. A run no worse than the worst week before is not
# news, up to a share of PEAK_CAP.
PEAK_DAYS = 7
PEAK_MIN_MESSAGES = 10
PEAK_CAP = 0.10
ONE_DOWN = {"reject": "quarantine", "quarantine": "none"}
ORDER = ("none", "quarantine", "reject")


@dataclass(frozen=True)
class Failing:
    key: str
    name: str
    blocked: int
    total: int
    since: date  # first day of the days counted
    recent: bool  # counted over the latest days only
    before: float  # share that failed before

    @property
    def low(self) -> bool:
        return self.blocked < LOW_RATE * self.total


def is_blocked(record: Record) -> bool:
    """Fails DMARC and the receiver acted on it, or gave no reason to let it
    through. Subdomain mail under sp=none is let through by the record itself."""
    if record.dmarc_pass:
        return False
    if record.disposition in POLICIES:
        return True
    return not is_spared(record) and applied_policy(record, "", "reject") in POLICIES


def known_senders(
    judged_before: list[tuple[Stream, Judgement]], reviews: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Key and name of the senders a step back protects: `yours`, and real
    senders the operator approved."""
    reviews = reviews or {}
    known = {}
    for stream, judgement in judged_before:
        approved = judgement.verdict in REAL and reviews.get(stream.sender.key) == "approved"
        if stream.sender.key == POOL_KEY:
            continue
        if judgement.verdict == Verdict.yours or approved:
            known[stream.sender.key] = stream.sender.name
    return known


def _counts(
    known: Mapping[str, str], records: Iterable[Record], domain: str, streams: Iterable[Stream] | None = None
) -> dict[str, dict[date, list[int]]]:
    """Per known sender and day: [messages, blocked]. Passed-on mail is left out."""
    from app.services.protection.naming import name_sender

    if streams is None:
        rows = ((name_sender(record, domain), record) for record in records)
    else:
        rows = ((stream.sender, record) for stream in streams for record in stream.records)
    out: dict[str, dict[date, list[int]]] = {}
    for sender, record in rows:
        if sender.key not in known or counts_as_passed_on(sender.kind, record, domain):
            continue
        day = out.setdefault(sender.key, {}).setdefault(record.day, [0, 0])
        day[0] += record.count
        if is_blocked(record):
            day[1] += record.count
    return out


def peak_rate(per_day: Mapping[date, tuple[int, int] | list[int]]) -> float:
    """Highest failing share over PEAK_DAYS days in a row with at least
    PEAK_MIN_MESSAGES messages, capped at PEAK_CAP. `per_day`: day to
    (messages, failed)."""
    peak = 0.0
    for start in per_day:
        rows = [n for day, n in per_day.items() if 0 <= (day - start).days < PEAK_DAYS]
        total, failed = sum(n[0] for n in rows), sum(n[1] for n in rows)
        if total >= PEAK_MIN_MESSAGES:
            peak = max(peak, failed / total)
    return min(peak, PEAK_CAP)


def residual(stream: Stream, before: date | None = None, days: int = BASELINE_DAYS) -> tuple[float, float] | None:
    """(rate, peak): the share of the sender's own mail that fails while it
    works, and its worst week (peak_rate). `before`: only rows up to that
    day. Under LOW_RATE the rate is the share over all rows, so a clean
    fortnight by chance does not hide it. A larger share is a break: fixed,
    the share since the fix; not fixed, the share of the last `days`. None
    without mail."""
    from app.services.protection.ladder import fixed_since

    rows = [r for r in stream.records if not counts_as_passed_on(stream.sender.kind, r, stream.domain)]
    if before is not None:
        rows = [r for r in rows if r.day < before]
    if not sum(r.count for r in rows):
        return None

    def per_day(rows: list[Record]) -> dict[date, list[int]]:
        out: dict[date, list[int]] = {}
        for r in rows:
            day = out.setdefault(r.day, [0, 0])
            day[0] += r.count
            day[1] += r.count if is_blocked(r) else 0
        return out

    def rate(counts: dict[date, list[int]]) -> float:
        return sum(n[1] for n in counts.values()) / sum(n[0] for n in counts.values())

    counts = per_day(rows)
    if rate(counts) >= LOW_RATE:
        failed = {day: n[1] for day, n in counts.items() if n[1]}
        fixed = fixed_since(Stream(stream.domain, stream.sender, rows), failed)
        start = fixed or max(counts) - timedelta(days=days - 1)
        counts = {day: n for day, n in counts.items() if day >= start}
    return rate(counts), peak_rate(counts)


def residual_rate(stream: Stream, before: date | None = None, days: int = BASELINE_DAYS) -> float | None:
    found = residual(stream, before, days)
    return None if found is None else found[0]


def _before(
    judged_before: list[tuple[Stream, Judgement]], before: date | None, days: int
) -> tuple[dict[str, float], dict[str, float]]:
    rates, peaks = {}, {}
    for stream, _ in judged_before:
        found = residual(stream, before, days)
        if found is None:
            continue
        last = max(r.day for r in stream.records if before is None or r.day < before)
        present = before is None or last >= before - timedelta(days=days)
        rates[stream.sender.key], peaks[stream.sender.key] = found if present else (0.0, 0.0)
    return rates, peaks


def baseline_of(
    judged_before: list[tuple[Stream, Judgement]], before: date | None = None, days: int = BASELINE_DAYS
) -> dict[str, float]:
    """Per sender the share of its own mail that failed before `before`
    (see residual). A sender that did not mail in the `days` before it was
    not being hit then: 0."""
    return _before(judged_before, before, days)[0]


def failing_known(
    *,
    known: Mapping[str, str],
    records: Iterable[Record],
    domain: str,
    since: date,
    baseline: Mapping[str, float] | None = None,
    floor_messages: int = 5,
    floor_share: float = 0.02,
    streams: Iterable[Stream] | None = None,
    latest: bool = False,
    low_from: date | None = None,
    peaks: Mapping[str, float] | None = None,
) -> list[Failing]:
    """Known senders that fail from `since` on, largest first. Counted over
    all days from `since` and over every run of latest days; the run with
    the largest failing share is reported, so a break after weeks of clean
    mail shows on its second day and is seen as a break. Rows of the
    BASELINE_DAYS days before `since` give the share that failed before,
    unless `baseline` has it. `streams`: the same rows already grouped by
    sender, used instead of `records`. `latest`: `since` is no step, only
    how far to look back.

    A run that fails under LOW_RATE counts only when it is no longer than
    LOW_RUN_DAYS and starts on or after `low_from` (the first day of the
    current policy), so a few failures a month never add up over a year and
    one step back is followed by a new look. A sender that failed now and
    then before needs MIN_RUN_DAYS report days, unless most of its mail
    fails, and has to do worse than its worst week before (`peaks`, see
    peak_rate)."""
    found = []
    for key, days in _counts(known, records, domain, streams).items():
        before, peak = (baseline or {}).get(key), (peaks or {}).get(key) or 0.0
        if before is None:
            old = {day: n for day, n in days.items() if since - timedelta(days=BASELINE_DAYS) <= day < since}
            total_before = sum(n[0] for n in old.values())
            before = sum(n[1] for n in old.values()) / total_before if total_before else 0.0
            peak = peak_rate(old)
        newest = max(days)

        def over(start: date) -> Failing | None:
            rows = [n for day, n in days.items() if day >= start]
            total, blocked = sum(n[0] for n in rows), sum(n[1] for n in rows)
            more = blocked - before * total
            if not total or more < max(floor_messages, NOISE * math.sqrt(before * total)) or more / total < floor_share:
                return None
            if len(rows) < MIN_RUN_DAYS and before > 0 and blocked < BROKEN_SHARE * total:
                return None
            if blocked <= peak * total:
                return None
            hit = Failing(key, known[key], blocked, total, start, start != since, before)
            if hit.low and ((newest - start).days >= LOW_RUN_DAYS or (low_from is not None and start < low_from)):
                return None
            return hit

        after = sorted((day for day in days if day >= since), reverse=True)
        # All days from the step first, so it wins when a shorter run is no worse.
        starts = after if latest else [since, *after]
        runs = list(filter(None, map(over, starts)))
        hit = max(runs, key=lambda f: (round((f.blocked - before * f.total) / f.total, 3), f.total), default=None)
        if hit:
            found.append(hit)
    return sorted(found, key=lambda f: -f.blocked)


def step_back_to(failing: list[Failing], current: str | None, origin: str | None, previous: str | None = None) -> str:
    """Where a step back goes. Senders that fail under LOW_RATE take the
    policy down one step, never below `origin`; a broken sender takes it to
    `origin` at once, since quarantine hits it too."""
    floor = origin or previous or "none"
    if not all(f.low for f in failing):
        return floor
    down = ONE_DOWN.get((current or "").lower()) if current else previous
    if down is None or down not in ORDER or floor not in ORDER:
        return floor
    return max(down, floor, key=ORDER.index)


def reason(f: Failing, new: bool = False) -> str:
    """`new`: the sender was first seen under the current policy."""
    if new:
        return f"{f.name} started mailing after the step and {f.blocked:,} of its {f.total:,} messages failed the check since {f.since.isoformat()}."
    was = f"{round(f.before * 100)}% failed before" if f.before >= 0.005 else "it passed before the change"
    return f"{f.name} had {f.blocked:,} of {f.total:,} messages fail the check since {f.since.isoformat()}; {was}."


def should_step_back(
    *,
    judged_before: list[tuple[Stream, Judgement]],
    records_after: Iterable[Record],
    domain: str,
    previous_policy: str,
    stepped_on: date,
    floor_messages: int = 5,
    floor_share: float = 0.02,
    reviews: Mapping[str, str] | None = None,
    origin_policy: str | None = None,
    current_policy: str | None = None,
) -> Decision | None:
    return should_step_back_for_keys(
        known=known_senders(judged_before, reviews),
        records_after=records_after,
        domain=domain,
        previous_policy=previous_policy,
        stepped_on=stepped_on,
        floor_messages=floor_messages,
        floor_share=floor_share,
        baseline=(before := _before(judged_before, stepped_on, BASELINE_DAYS))[0],
        origin_policy=origin_policy,
        current_policy=current_policy,
        peaks=before[1],
    )


def should_step_back_for_keys(
    *,
    known: Mapping[str, str],
    records_after: Iterable[Record],
    domain: str,
    previous_policy: str,
    stepped_on: date,
    floor_messages: int = 5,
    floor_share: float = 0.02,
    baseline: Mapping[str, float] | None = None,
    origin_policy: str | None = None,
    current_policy: str | None = None,
    peaks: Mapping[str, float] | None = None,
) -> Decision | None:
    """`known`: key and name of the senders that were known at the step.
    `records_after` may hold earlier rows too: they show what failed before
    the step. `baseline` gives that share per sender key when it is known.
    `origin_policy`: the policy before the first step up; when given the
    step back goes there at once, since quarantine hits the sender too.
    `current_policy`: the policy in place; with it a sender that fails under
    LOW_RATE takes the policy down one step only (step_back_to). `peaks`:
    per sender key its worst week before the step (peak_rate)."""
    failing = failing_known(
        known=known, records=records_after, domain=domain, since=stepped_on, baseline=baseline,
        floor_messages=floor_messages, floor_share=floor_share, low_from=stepped_on, peaks=peaks,
    )
    if not failing:
        return None
    to = step_back_to(failing, current_policy, origin_policy, previous_policy)
    return Decision("step_back", to, tuple(reason(f) for f in failing))
