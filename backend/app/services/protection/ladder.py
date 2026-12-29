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
MAX_SENDERS_NAMED = 3  # per kind of reason
MAX_REASONS = 6
# A real sender's old failures stop counting after a clean run this long.
CLEAN_RUN_MIN_DAYS = 14
CLEAN_RUN_MIN_MAIL_DAYS = 3
CLEAN_RUN_MIN_MESSAGES = 10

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


def _count(count: int) -> str:
    return "counts" if count == 1 else "count"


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


def _real_hits(judged: Judged, policy: str) -> dict[str, dict[date, int]]:
    """Per sender and day, the messages that count as a real sender's mail hit."""
    hits: dict[str, dict[date, int]] = {}
    for h in simulate(judged, policy).hits:
        if h.verdict in REAL:
            days = hits.setdefault(h.sender_key, {})
            days[h.day] = days.get(h.day, 0) + h.messages
    return hits


def fixed_since(stream: Stream, hit_days: dict[date, int]) -> date | None:
    """First day of the clean run after the sender's last hit, when that run
    is long enough to call the sender fixed. A sender that stopped mailing
    after failing has no clean run."""
    if not hit_days:
        return None
    last_hit = max(hit_days)
    clean = [r for r in stream.records if r.day > last_hit]
    if not clean:
        return None
    days = {r.day for r in clean}
    long_enough = (max(days) - min(days)).days + 1 >= CLEAN_RUN_MIN_DAYS
    if long_enough and len(days) >= CLEAN_RUN_MIN_MAIL_DAYS and sum(r.count for r in clean) >= CLEAN_RUN_MIN_MESSAGES:
        return min(days)
    return None


def _real_holds(judged: Judged, next_policy: str) -> tuple[list[str], list[str]]:
    """Hold lines for real senders that would be hit, and notes on fixed ones."""
    hits = _real_hits(judged, next_policy)
    holds, notes = [], []
    for stream, judgement in judged:
        hit_days = hits.get(stream.sender.key)
        if judgement.verdict not in REAL or not hit_days:
            continue
        name, count = stream.sender.name, sum(hit_days.values())
        since = fixed_since(stream, hit_days)
        if since:
            notes.append(
                (count, f"{name}: fixed since {since.isoformat()}; {_n(count, 'earlier failure')} no longer {_count(count)}.")
            )
        elif judgement.verdict == Verdict.misconfigured:
            text = f"{name} sent {_n(count)} that would be blocked; fix its setup first."
            if judgement.fix:
                text += f" {judgement.fix}"
            holds.append((count, text))
        else:
            holds.append(
                (
                    count,
                    f"{name} is a known sender, but {count:,} of its {_n(stream.volume)} failed "
                    f"the check and would be blocked (last on {max(hit_days).isoformat()}).",
                )
            )
    return _capped(holds, "with mail that would be blocked"), [text for _, text in sorted(notes, key=lambda item: -item[0])]


def _unexplained_holds(judged: Judged, today: date, quiet_days: int) -> tuple[list[str], list[str]]:
    """Hold lines for unexplained senders seen lately, and one note on those
    that stayed away."""
    recent, quiet = [], []
    for stream, judgement in judged:
        if judgement.verdict != Verdict.unexplained:
            continue
        away = (today - max(r.day for r in stream.records)).days
        if away > quiet_days:
            quiet.append((stream.volume, away, stream.sender.name))
        else:
            recent.append(
                (
                    stream.volume,
                    f"{stream.sender.name} sent {_n(stream.volume)} and it is not clear whose mail this is; "
                    "approve or block it first.",
                )
            )
    notes = []
    if len(quiet) == 1:
        volume, away, name = quiet[0]
        notes.append(f"Not seen again for {away} days: {name}, {_n(volume)}. Stepping up will block it if it returns.")
    elif quiet:
        quiet.sort(key=lambda item: -item[0])
        names = ", ".join(f"{name} ({_n(volume)})" for volume, _, name in quiet[:MAX_SENDERS_NAMED])
        if len(quiet) > MAX_SENDERS_NAMED:
            names += f" and {_n(len(quiet) - MAX_SENDERS_NAMED, 'other')}"
        notes.append(
            f"Not seen again for {min(away for _, away, _ in quiet)} days or more: {names}. "
            "Stepping up will block them if they return."
        )
    return _capped(recent, "not explained"), notes


def _short(reasons: list[str]) -> tuple[str, ...]:
    """Reasons come most important first; past MAX_REASONS the tail is summed up."""
    if len(reasons) <= MAX_REASONS:
        return tuple(reasons)
    rest = len(reasons) - (MAX_REASONS - 1)
    return (*reasons[: MAX_REASONS - 1], f"And {rest} more points.")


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
    passed_on: dict[str, int] = {}
    for h in simulate(judged, "reject").hits:
        if h.verdict == Verdict.forwarded:
            passed_on[h.sender_key] = passed_on.get(h.sender_key, 0) + h.messages

    lists, forwarded, spf_only = [], [], []
    for stream, judgement in judged:
        name = stream.sender.name
        count = passed_on.get(stream.sender.key, 0)
        if judgement.verdict == Verdict.forwarded:
            listed = stream.volume if shows_mailing_list(stream) else 0
        else:
            # A real sender that also passes on mail.
            listed = sum(r.count for r in stream.records if not r.dmarc_pass and "mailing_list" in r.reasons)
        if listed:
            lists.append(
                (
                    listed,
                    f"Staff mail goes through a mailing list ({name}, {_n(listed)}). With reject, "
                    "lists bounce such mail and may unsubscribe readers, so the domain stays at quarantine.",
                )
            )
        elif count:
            forwarded.append(
                (
                    count,
                    f"{name} passed on {_n(count)} that reject would bounce; "
                    f"at quarantine {'it still arrives' if count == 1 else 'they still arrive'}, in the spam folder.",
                )
            )
        if judgement.verdict in REAL:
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
        _capped(lists, "through mailing lists")
        + _capped(forwarded, "forwarding mail that would bounce")
        + _capped(spf_only, "passing on SPF alone")
    )


def _step_up_reasons(judged: Judged, next_policy: str, window_days: int) -> tuple[str, ...]:
    real = [stream for stream, j in judged if j.verdict in REAL]
    forged = simulate(judged, next_policy).forged_blocked()
    reasons = [
        f"No known sender would be blocked: {_n(len(real), 'sender')} with "
        f"{_n(sum(s.volume for s in real))} in the last {window_days} days."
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
    unexplained_quiet_days: int = 30,
) -> Decision:
    """An unexplained sender not seen for more than `unexplained_quiet_days`
    no longer holds the step; the reasons name it."""
    current = (current_policy or "none").lower()
    if current == "reject":
        return Decision("hold", "reject", ("Already at reject, the strictest policy.",))
    next_policy = NEXT_POLICY.get(current)
    if next_policy is None:
        return Decision("hold", current, (f"Unknown policy p={current}.",))

    judged = within_window(judged, today, window_days)

    holds, fixed = _real_holds(judged, next_policy)
    unexplained, quiet = _unexplained_holds(judged, today, unexplained_quiet_days)
    holds += unexplained
    if next_policy == "reject":
        holds += _reject_holds(judged)
    stability = _stability_hold(judged, current, today, policy_since)
    if stability:
        holds.append(stability)
    data = _data_hold(judged, window_days, min_messages)
    if data:
        holds.append(data)

    notes = quiet + fixed
    if holds:
        return Decision("hold", current, _short(holds + notes))
    return Decision("step_up", next_policy, _short([*_step_up_reasons(judged, next_policy, window_days), *notes]))
