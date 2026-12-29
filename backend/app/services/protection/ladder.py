"""The next DMARC policy for a domain: none -> quarantine -> reject.

RFC 9989 (DMARCbis) on reject:
- 7.4: domains whose users might post to mailing lists SHOULD NOT publish
  p=reject; those that want to SHOULD first compare p=none and p=quarantine.
- 7.4: a p=reject domain MUST sign with DKIM and MUST NOT rely on SPF alone.
- 5.1.6: real mail that fails MUST be fixed before any enforcement.
So reject is held back when forwarded mail shows mailing-list use, when
forwarded mail would be hit, or when a real sender passes on SPF alone.
"""

from datetime import date, timedelta

from app.services.protection.simulate import simulate
from app.services.protection.types import REAL, Decision, Judgement, Record, Stream, Verdict
from app.services.rating.thresholds import (
    POLICY_STABILITY_MIN_DAYS,
    READY_TO_ENFORCE_MIN_VOLUME,
    STEADY_MIN_MESSAGES,
    STEADY_MIN_REPORT_DAYS,
    STEADY_MIN_REPORTERS,
)

NEXT_POLICY = {"none": "quarantine", "quarantine": "reject"}
MAX_SENDERS_NAMED = 5

Judged = list[tuple[Stream, Judgement]]


def window_start(today: date, window_days: int) -> date:
    """First day that counts."""
    return today - timedelta(days=window_days - 1)


def in_window(record: Record, today: date, window_days: int) -> bool:
    return window_start(today, window_days) <= record.day <= today


def within_window(judged: Judged, today: date, window_days: int) -> Judged:
    """The same streams with only the records inside the window."""
    kept = []
    for stream, judgement in judged:
        records = [r for r in stream.records if in_window(r, today, window_days)]
        if records:
            kept.append((Stream(stream.domain, stream.sender, records), judgement))
    return kept


def _n(count: int, noun: str = "message") -> str:
    return f"{count:,} {noun}{'' if count == 1 else 's'}"


def _capped(reasons: list[tuple[int, str]], what: str) -> list[str]:
    """Largest first; past MAX_SENDERS_NAMED one line sums up the rest."""
    reasons = sorted(reasons, key=lambda item: -item[0])
    shown = [text for _, text in reasons[:MAX_SENDERS_NAMED]]
    rest = reasons[MAX_SENDERS_NAMED:]
    if rest:
        shown.append(f"And {_n(len(rest), 'more sender')} {what} ({_n(sum(n for n, _ in rest))}).")
    return shown


def held_since(judged: Judged, policy: str) -> date | None:
    """First day of the latest run of days on which no report showed another
    policy. Used when the date of the last change is not known."""
    other_by_day: dict[date, bool] = {}
    for stream, _ in judged:
        for record in stream.records:
            differs = record.policy_p is not None and record.policy_p.lower() != policy
            other_by_day[record.day] = other_by_day.get(record.day, False) or differs
    since = None
    for day in sorted(other_by_day, reverse=True):
        if other_by_day[day]:
            break
        since = day
    return since


def shows_mailing_list(stream: Stream) -> bool:
    if "mailing list" in (stream.sender.kind or "").lower():
        return True
    return any("mailing_list" in record.reasons for record in stream.records)


def _sender_holds(judged: Judged, next_policy: str) -> list[str]:
    unexplained = [
        (
            stream.volume,
            f"{stream.sender.name} sent {_n(stream.volume)} and it is not clear whose mail this is; "
            "approve or block it first.",
        )
        for stream, judgement in judged
        if judgement.verdict == Verdict.unexplained
    ]

    hit: dict[str, int] = {}
    last_hit: dict[str, date] = {}
    for h in simulate(judged, next_policy).hits:
        hit[h.sender_key] = hit.get(h.sender_key, 0) + h.messages
        last_hit[h.sender_key] = max(h.day, last_hit.get(h.sender_key, h.day))

    real = []
    for stream, judgement in judged:
        count = hit.get(stream.sender.key, 0)
        if judgement.verdict not in REAL or not count:
            continue
        if judgement.verdict == Verdict.misconfigured:
            text = f"{stream.sender.name} sent {_n(count)} that would be blocked; fix its setup first."
            if judgement.fix:
                text += f" {judgement.fix}"
        else:
            text = (
                f"{stream.sender.name} is a known sender, but {count:,} of its {_n(stream.volume)} failed "
                f"the check and would be blocked (last on {last_hit[stream.sender.key].isoformat()})."
            )
        real.append((count, text))

    return _capped(unexplained, "are not explained") + _capped(real, "would have mail blocked")


def _data_hold(judged: Judged, window_days: int, min_messages: int) -> str | None:
    records = [r for stream, j in judged if j.verdict != Verdict.forged for r in stream.records]
    total = sum(r.count for r in records)
    if total >= min_messages:
        return None
    if not total:
        return f"No mail of real senders in the reports of the last {window_days} days."
    days = len({r.day for r in records})
    reporters = len({r.reporter for r in records})
    if total >= STEADY_MIN_MESSAGES and days >= STEADY_MIN_REPORT_DAYS and reporters >= STEADY_MIN_REPORTERS:
        return None
    return (
        f"Too little mail to decide: {total:,} of {_n(min_messages)} in the last {window_days} days. "
        f"A quiet domain needs {STEADY_MIN_MESSAGES} messages on {STEADY_MIN_REPORT_DAYS} days from "
        f"{STEADY_MIN_REPORTERS} receivers; this one has {total:,} on {_n(days, 'day')} from "
        f"{_n(reporters, 'receiver')}."
    )


def _stability_hold(judged: Judged, current: str, today: date, policy_since: date | None) -> str | None:
    since = policy_since or held_since(judged, current)
    if since is None:
        return (
            f"It is not known since when p={current} is in place; "
            f"it has to hold for {POLICY_STABILITY_MIN_DAYS} days."
        )
    held = max((today - since).days, 0)
    if held >= POLICY_STABILITY_MIN_DAYS:
        return None
    return f"p={current} has been in place for {held} of {POLICY_STABILITY_MIN_DAYS} days."


def _reject_holds(judged: Judged) -> list[str]:
    hit: dict[str, int] = {}
    for h in simulate(judged, "reject").hits:
        hit[h.sender_key] = hit.get(h.sender_key, 0) + h.messages

    lists, forwarded, spf_only = [], [], []
    for stream, judgement in judged:
        name = stream.sender.name
        if judgement.verdict == Verdict.forwarded:
            count = hit.get(stream.sender.key, 0)
            if shows_mailing_list(stream):
                lists.append(
                    (
                        stream.volume,
                        f"Staff mail goes through a mailing list ({name}, {_n(stream.volume)}). With reject, "
                        "lists bounce such mail and may unsubscribe readers, so the domain stays at quarantine.",
                    )
                )
            elif count:
                forwarded.append(
                    (
                        count,
                        f"{name} passed on {_n(count)} that reject would bounce; "
                        "at quarantine they still arrive, in the spam folder.",
                    )
                )
        elif judgement.verdict in REAL:
            passing = [r for r in stream.records if r.dmarc_pass]
            if passing and not any(r.dkim_aligned for r in passing):
                spf_only.append(
                    (
                        sum(r.count for r in passing),
                        f"{name} passes on SPF alone. Forwarded copies of its mail would be rejected; "
                        f"have it sign with DKIM for {stream.domain} first.",
                    )
                )
    return (
        _capped(lists, "are mailing lists")
        + _capped(forwarded, "forward mail that would bounce")
        + _capped(spf_only, "pass on SPF alone")
    )


def _step_up_reasons(judged: Judged, next_policy: str, window_days: int) -> tuple[str, ...]:
    real = [stream for stream, j in judged if j.verdict in REAL]
    forged = simulate(judged, next_policy).forged_blocked()
    reasons = [
        f"No known sender would be blocked: {_n(len(real), 'sender')} with "
        f"{_n(sum(s.volume for s in real))} in the last {window_days} days all pass."
    ]
    if forged:
        reasons.append(f"{_n(forged, 'likely forged message')} would be blocked.")
    return tuple(reasons)


def decide(
    *,
    current_policy: str | None,
    judged: Judged,
    today: date,
    policy_since: date | None,
    window_days: int = 90,
    min_messages: int = READY_TO_ENFORCE_MIN_VOLUME,
) -> Decision:
    current = (current_policy or "none").lower()
    if current == "reject":
        return Decision("hold", "reject", ("Already at reject, the strictest policy.",))
    next_policy = NEXT_POLICY.get(current)
    if next_policy is None:
        return Decision("hold", current, (f"Unknown policy p={current}.",))

    judged = within_window(judged, today, window_days)

    holds = _sender_holds(judged, next_policy)
    data = _data_hold(judged, window_days, min_messages)
    if data:
        holds.append(data)
    stability = _stability_hold(judged, current, today, policy_since)
    if stability:
        holds.append(stability)
    if next_policy == "reject":
        holds.extend(_reject_holds(judged))

    if holds:
        return Decision("hold", current, tuple(holds))
    return Decision("step_up", next_policy, _step_up_reasons(judged, next_policy, window_days))
