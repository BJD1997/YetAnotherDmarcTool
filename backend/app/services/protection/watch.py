"""Under a strict policy: does a known sender fail now?

A known sender fails when, since the step or over its latest days, at least
`floor_messages` more of its messages fail than its share before would give,
and that is at least `floor_share` of its mail. Mail the sender
only passed on (see verdict.counts_as_passed_on) is left out, as the ladder
leaves it out."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, timedelta

from app.services.protection.simulate import is_spared
from app.services.protection.streams import POOL_KEY
from app.services.protection.types import REAL, Decision, Judgement, Record, Stream, Verdict
from app.services.protection.verdict import counts_as_passed_on

BASELINE_DAYS = 30  # what failed before is measured over this many days


@dataclass(frozen=True)
class Failing:
    key: str
    name: str
    blocked: int
    total: int
    since: date  # first day of the days counted
    recent: bool  # counted over the latest days only
    before: float  # share that failed before


def is_blocked(record: Record) -> bool:
    """Fails DMARC and the receiver acted on it, or gave no reason to let it through."""
    if record.dmarc_pass:
        return False
    return record.disposition in ("quarantine", "reject") or not is_spared(record)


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


def baseline_of(
    judged_before: list[tuple[Stream, Judgement]], before: date | None = None, days: int = BASELINE_DAYS
) -> dict[str, float]:
    """Share of each sender's own mail that failed in the `days` days before `before`."""
    out = {}
    for stream, _ in judged_before:
        rows = [r for r in stream.records if not counts_as_passed_on(stream.sender.kind, r, stream.domain)]
        if before is not None:
            rows = [r for r in rows if before - timedelta(days=days) <= r.day < before]
        total = sum(r.count for r in rows)
        if total:
            out[stream.sender.key] = sum(r.count for r in rows if is_blocked(r)) / total
    return out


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
) -> list[Failing]:
    """Known senders that fail from `since` on, largest first. Counted over
    all days from `since`, and when that is under the floors over every run
    of latest days, the shortest first: a break after weeks of clean mail
    shows on its second day. Rows of the BASELINE_DAYS days before `since`
    give the share that failed before, unless `baseline` has it. `streams`:
    the same rows already grouped by sender, used instead of `records`.
    `latest`: `since` is no step, only how far to look back; report the run
    of latest days with the largest failing share."""
    found = []
    for key, days in _counts(known, records, domain, streams).items():
        before = (baseline or {}).get(key)
        if before is None:
            old = [n for day, n in days.items() if since - timedelta(days=BASELINE_DAYS) <= day < since]
            total_before = sum(n[0] for n in old)
            before = sum(n[1] for n in old) / total_before if total_before else 0.0

        def over(start: date) -> Failing | None:
            rows = [n for day, n in days.items() if day >= start]
            total, blocked = sum(n[0] for n in rows), sum(n[1] for n in rows)
            more = blocked - before * total
            if total and more >= floor_messages and more / total >= floor_share:
                return Failing(key, known[key], blocked, total, start, start != since, before)
            return None

        after = sorted((day for day in days if day >= since), reverse=True)
        runs = list(filter(None, map(over, after)))
        if latest:
            hit = max(runs, key=lambda f: (round((f.blocked - before * f.total) / f.total, 3), f.total), default=None)
        else:
            hit = over(since) or (runs[0] if runs else None)
        if hit:
            found.append(hit)
    return sorted(found, key=lambda f: -f.blocked)


def reason(f: Failing) -> str:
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
) -> Decision | None:
    return should_step_back_for_keys(
        known=known_senders(judged_before, reviews),
        records_after=records_after,
        domain=domain,
        previous_policy=previous_policy,
        stepped_on=stepped_on,
        floor_messages=floor_messages,
        floor_share=floor_share,
        baseline=baseline_of(judged_before, stepped_on),
        origin_policy=origin_policy,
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
) -> Decision | None:
    """`known`: key and name of the senders that were known at the step.
    `records_after` may hold earlier rows too: they show what failed before
    the step. `baseline` gives that share per sender key when it is known.
    `origin_policy`: the policy before the first step up; when given the
    step back goes there at once, since quarantine hits the sender too."""
    failing = failing_known(
        known=known, records=records_after, domain=domain, since=stepped_on, baseline=baseline,
        floor_messages=floor_messages, floor_share=floor_share,
    )
    if not failing:
        return None
    return Decision("step_back", origin_policy or previous_policy, tuple(reason(f) for f in failing))
