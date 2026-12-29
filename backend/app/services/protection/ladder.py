"""The next DMARC policy for a domain: none -> quarantine -> reject.

RFC 9989 (DMARCbis) on reject:
- 7.4: domains whose users might post to mailing lists SHOULD NOT publish
  p=reject; those that want to SHOULD first compare p=none and p=quarantine.
- 7.4: a p=reject domain MUST sign with DKIM and MUST NOT rely on SPF alone.
- 5.1.6: real mail that fails MUST be fixed before any enforcement.
So reject is held back when forwarded mail shows mailing-list use, when
forwarded mail would be hit, or when a real sender passes on SPF alone.
"""

import math
from collections.abc import Mapping
from datetime import date, timedelta

from app.services.protection.naming import OTHER_SUFFIX, _is_own, base_key
from app.services.protection.simulate import simulate
from app.services.protection.types import REAL, Decision, Judgement, Record, Stream, Verdict
from app.services.protection.verdict import counts_as_passed_on, dkim_howto, named_own_bounce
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
# A sender that fails now and then is fixed only after a clean run this many
# times its longest pause between failures.
CLEAN_RUN_GAPS = 1.5
REMEMBER_DAYS = 400  # an unfixed sender holds the step this long after its last mail
RETURN_MARGIN_DAYS = 7
LONG_HOLD_DAYS = 30  # from here on a hold says since when
PARKED_MIN_DAYS = 30  # only forgeries for this long: nobody mails for the domain
STEP_BACK_HOLD_DAYS = 90
# Reviews that say a sender is not the customer's, or not to be waited for.
CLOSING_REVIEWS = frozenset({"blocked", "ignored", "archived"})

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
            differs = record.published is not None and record.published.lower() != policy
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


def _day(value) -> date | None:
    if isinstance(value, date):
        return value
    return date.fromisoformat(value) if value else None


def clean_run_days(hit_days, remembered_gap: int = 0) -> int:
    """Days a clean run must last after these failures."""
    days = sorted(hit_days)
    gaps = [(b - a).days for a, b in zip(days, days[1:])]
    longest = max([remembered_gap, *gaps], default=0)
    return max(CLEAN_RUN_MIN_DAYS, math.ceil(CLEAN_RUN_GAPS * longest))


def fixed_since(
    stream: Stream, hit_days: dict[date, int], sibling: Stream | None = None, remembered_gap: int = 0
) -> date | None:
    """First day of the clean run after the sender's last hit, when that run
    is long enough to call the sender fixed. A sender that stopped mailing
    after failing has no clean run. `sibling`: the same service's stream that
    shows the customer; its passing mail is the clean run of a part that was
    not set up."""
    if not hit_days:
        return None
    last_hit = max(hit_days)
    clean = [r for r in stream.records if r.day > last_hit]
    if sibling is not None:
        clean += [r for r in sibling.records if r.day > last_hit and r.dmarc_pass]
    if not clean:
        return None
    days = {r.day for r in clean}
    long_enough = (max(days) - min(days)).days + 1 >= clean_run_days(hit_days, remembered_gap)
    if long_enough and len(days) >= CLEAN_RUN_MIN_MAIL_DAYS and sum(r.count for r in clean) >= CLEAN_RUN_MIN_MESSAGES:
        return min(days)
    return None


def _sibling(judged: Judged, stream: Stream) -> Stream | None:
    key = stream.sender.key
    if not key.endswith(OTHER_SUFFIX):
        return None
    return next((s for s, j in judged if s.sender.key == base_key(key) and j.verdict == Verdict.yours), None)


def open_real(judged: Judged, policy: str, known: Mapping[str, Mapping] | None = None) -> dict[str, dict]:
    """Real senders with mail the policy would hit: per key the messages,
    the last day and, when fixed, since when."""
    hits = _real_hits(judged, policy)
    out = {}
    for stream, judgement in judged:
        hit_days = hits.get(stream.sender.key)
        if judgement.verdict not in REAL or not hit_days:
            continue
        gap = int(((known or {}).get(stream.sender.key) or {}).get("hit_gap") or 0)
        out[stream.sender.key] = {
            "messages": sum(hit_days.values()),
            "last": max(hit_days),
            "fixed": fixed_since(stream, hit_days, _sibling(judged, stream), gap),
        }
    return out


def _since(known: Mapping[str, Mapping] | None, key: str, today: date) -> str:
    """For a hold that has lasted long: since when, and what ends it."""
    opened = _day(((known or {}).get(key) or {}).get("open"))
    if opened is None or (today - opened).days < LONG_HOLD_DAYS:
        return ""
    return f" This has held the domain back since {opened.isoformat()}."


def _small(stream: Stream, judgement: Judgement, real_volume: int, tolerate_share: float, reviews: Mapping[str, str]) -> bool:
    """Never passing, not approved, not a server named in the domain, and
    under `tolerate_share` of the real mail."""
    if tolerate_share <= 0 or reviews.get(stream.sender.key) == "approved":
        return False
    if any(r.ptr and _is_own(r.ptr.strip().lower().rstrip("."), stream.domain) for r in stream.records):
        return False
    if any(r.dmarc_pass for r in stream.records):
        return False
    return stream.volume <= tolerate_share * real_volume


def _real_volume(judged: Judged) -> int:
    return sum(r.count for stream, j in judged if j.verdict == Verdict.yours for r in stream.records if r.dmarc_pass)


def _real_holds(
    judged: Judged,
    next_policy: str,
    today: date | None = None,
    known: Mapping[str, Mapping] | None = None,
    reviews: Mapping[str, str] | None = None,
    tolerate_share: float = 0.0,
) -> tuple[list[str], list[str]]:
    """Hold lines for real senders that would be hit, and notes on fixed ones."""
    opened = open_real(judged, next_policy, known)
    real_volume = _real_volume(judged)
    holds, notes = [], []
    for stream, judgement in judged:
        state = opened.get(stream.sender.key)
        if state is None:
            continue
        name, count = stream.sender.name, state["messages"]
        since = _since(known, stream.sender.key, today) if today else ""
        if state["fixed"]:
            notes.append(
                (count, f"{name}: fixed since {state['fixed'].isoformat()}; {_n(count, 'earlier failure')} no longer {_count(count)}.")
            )
        elif judgement.verdict == Verdict.misconfigured and _small(stream, judgement, real_volume, tolerate_share, reviews or {}):
            notes.append((count, f"{name}: {_n(count)} that never pass, too few to wait for. Stepping up blocks them."))
        elif judgement.verdict == Verdict.misconfigured:
            text = f"{name} sent {_n(count)} that would be blocked; fix its setup first."
            if judgement.fix:
                text += f" {judgement.fix}"
            if since:
                text += f"{since} Fix it, or block it if it is not yours."
            holds.append((count, text))
        else:
            holds.append(
                (
                    count,
                    f"{name} is a known sender, but {count:,} of its {_n(stream.volume)} failed "
                    f"the check and would be blocked (last on {state['last'].isoformat()}).{since}",
                )
            )
    return _capped(holds, "with mail that would be blocked"), [text for _, text in sorted(notes, key=lambda item: -item[0])]


def returns_within(remembered: Mapping | None, quiet_days: int) -> int:
    """Days an unexplained sender keeps holding after its last mail: longer
    for one that came back before after a long pause, and for a named server
    that used the customer's bounce address, which may well be the customer's."""
    if (remembered or {}).get("own_bounce"):
        return REMEMBER_DAYS
    gap = int((remembered or {}).get("gap") or 0)
    if gap <= 1:
        return quiet_days
    return min(REMEMBER_DAYS, max(quiet_days, math.ceil(CLEAN_RUN_GAPS * gap) + RETURN_MARGIN_DAYS))


def _unexplained_holds(
    judged: Judged,
    today: date,
    quiet_days: int,
    known: Mapping[str, Mapping] | None = None,
    reviews: Mapping[str, str] | None = None,
    tolerate_share: float = 0.0,
) -> tuple[list[str], list[str]]:
    """Hold lines for unexplained senders seen lately, and notes on those
    that stayed away or are too small to wait for."""
    real_volume = _real_volume(judged)
    recent, quiet, notes = [], [], []
    for stream, judgement in judged:
        if judgement.verdict != Verdict.unexplained:
            continue
        key = stream.sender.key
        away = (today - max(r.day for r in stream.records)).days
        own_bounce = named_own_bounce(stream)
        if away > (REMEMBER_DAYS if own_bounce else returns_within((known or {}).get(key), quiet_days)):
            quiet.append((stream.volume, away, stream.sender.name))
        elif _small(stream, judgement, real_volume, tolerate_share, reviews or {}):
            notes.append(f"{stream.sender.name}: {_n(stream.volume)} that never pass, too few to wait for. Stepping up blocks them.")
        else:
            since = _since(known, key, today)
            recent.append(
                (
                    stream.volume,
                    f"{stream.sender.name} sent {_n(stream.volume)} and it is not clear whose mail this is; "
                    f"approve or block it first.{since}"
                    + (f" It is a named server that used a bounce address in {stream.domain}." if own_bounce else ""),
                )
            )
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


def _remembered_holds(judged: Judged, known: Mapping[str, Mapping] | None, today: date, quiet_days: int) -> list[str]:
    """Senders no longer in the reports of the window that were never fixed
    or explained: a real one comes back, and the step would block it."""
    present = {stream.sender.key for stream, _ in judged}
    holds = []
    for key, m in (known or {}).items():
        last, opened = _day(m.get("last")), _day(m.get("open"))
        if key in present or last is None or opened is None:
            continue
        away = (today - last).days
        name, failed = m.get("name") or key, int(m.get("failed") or 0)
        if m.get("verdict") == Verdict.misconfigured.value and away <= REMEMBER_DAYS:
            holds.append(
                (
                    failed,
                    f"{name} last mailed on {last.isoformat()} and was never fixed: {_n(failed)} failed the check. "
                    f"Open since {opened.isoformat()}. Fix its setup, or block it if it is not yours.",
                )
            )
        elif m.get("verdict") == Verdict.unexplained.value and m.get("own_bounce") and away <= REMEMBER_DAYS:
            holds.append(
                (
                    failed,
                    f"{name} last mailed on {last.isoformat()}: a named server that used a bounce address in your "
                    f"domain, and it is not clear whose mail this is. Open since {opened.isoformat()}. Approve or block it.",
                )
            )
        elif m.get("verdict") == Verdict.unexplained.value and int(m.get("gap") or 0) > 1 and away <= returns_within(m, quiet_days):
            holds.append(
                (
                    failed,
                    f"{name} last mailed on {last.isoformat()} and came back before after {m['gap']} days; "
                    f"it is not clear whose mail this is. Open since {opened.isoformat()}. Approve or block it.",
                )
            )
    return _capped(holds, "remembered from earlier reports")


def _back_hold(
    judged: Judged, back: Mapping | None, today: date, known: Mapping[str, Mapping] | None = None,
    reviews: Mapping[str, str] | None = None,
) -> list[str]:
    """After a step back: no new step until each sender that caused it has a
    clean run, is reviewed as not the customer's, or STEP_BACK_HOLD_DAYS
    have passed. A sender that failed a
    little (`low`: its share before) holds until it fails no more often than
    before, however long that takes, as long as it mails."""
    day = _day((back or {}).get("day"))
    if day is None:
        return []
    from app.services.protection.watch import is_blocked

    expired = (today - day).days > STEP_BACK_HOLD_DAYS
    low = back.get("low") or {}
    streams = {stream.sender.key: stream for stream, _ in judged}
    holds = []
    for key, name in (back.get("causes") or {}).items():
        stream = streams.get(key)
        if (reviews or {}).get(key) in CLOSING_REVIEWS or (reviews or {}).get(base_key(key)) == "blocked":
            continue
        if key in low and stream is None:
            continue
        if key not in low and expired:
            continue
        rows = [] if stream is None else [r for r in stream.records if not counts_as_passed_on(stream.sender.kind, r, stream.domain)]
        failed = {r.day: r.count for r in rows if is_blocked(r)}
        # The day before the step back counts as a failure, so the run starts after it.
        failed.setdefault(day - timedelta(days=1), 0)
        gap = int(((known or {}).get(key) or {}).get("hit_gap") or 0)
        if stream is not None and fixed_since(Stream(stream.domain, stream.sender, rows), failed, remembered_gap=gap):
            continue
        if key not in low:
            holds.append(
                f"Stepped back on {day.isoformat()} because {name} failed. No new step until {name} has "
                f"mailed for {CLEAN_RUN_MIN_DAYS} days without failures."
            )
            continue
        late = [r for r in rows if r.day >= max(day, today - timedelta(days=CLEAN_RUN_MIN_DAYS - 1))]
        total, blocked = sum(r.count for r in late), sum(r.count for r in late if is_blocked(r))
        enough = total >= CLEAN_RUN_MIN_MESSAGES and len({r.day for r in late}) >= CLEAN_RUN_MIN_MAIL_DAYS
        if not enough or blocked > low[key] * total:
            holds.append(
                f"Stepped back on {day.isoformat()} because {name} failed. No new step until {name} fails "
                f"no more often than before ({low[key]:.0%} of its mail)."
            )
    return holds


def _short(reasons: list[str]) -> tuple[str, ...]:
    """Reasons come most important first; past MAX_REASONS the tail is summed up."""
    if len(reasons) <= MAX_REASONS:
        return tuple(reasons)
    rest = len(reasons) - (MAX_REASONS - 1)
    return (*reasons[: MAX_REASONS - 1], f"And {rest} more points.")


def is_parked(judged: Judged, today: date, known: Mapping[str, Mapping] | None = None) -> bool:
    """Only likely forgeries, for PARKED_MIN_DAYS or longer, and no real
    sender remembered either."""
    if not judged or any(j.verdict != Verdict.forged for _, j in judged):
        return False
    if any(m.get("yours") or m.get("open") for m in (known or {}).values()):
        return False
    first = min(r.day for stream, _ in judged for r in stream.records)
    return (today - first).days >= PARKED_MIN_DAYS


def _data_hold(
    judged: Judged, window_days: int, min_messages: int, today: date | None = None, known: Mapping[str, Mapping] | None = None
) -> str | None:
    records = [r for stream, j in judged if j.verdict != Verdict.forged for r in stream.records]
    total = sum(r.count for r in records)
    if total >= min_messages:
        return None
    if not total:
        if today is not None and is_parked(judged, today, known):
            return None
        return f"No mail of real senders in the reports of the last {window_days} days."
    days = len({r.day for r in records})
    reporters = len({r.reporter for r in records})
    # Fewer messages are enough only when two receivers report them: what
    # one receiver sees says little about the rest of the mail.
    if total >= STEADY_MIN_MESSAGES and days >= STEADY_MIN_REPORT_DAYS and reporters >= STEADY_MIN_REPORTERS:
        return None
    text = (
        f"Too little mail to decide: {total:,} of {_n(min_messages)} in the last {window_days} days. "
        f"A quiet domain needs {STEADY_MIN_MESSAGES} messages on {STEADY_MIN_REPORT_DAYS} days from "
        f"{STEADY_MIN_REPORTERS} receivers; this one has {total:,} on {_n(days, 'day')} from "
        f"{_n(reporters, 'receiver')}."
    )
    if reporters < STEADY_MIN_REPORTERS:
        text += f" With one receiver it takes the full {_n(min_messages)}."
    return text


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
                howto = dkim_howto(name, stream.domain)
                spf_only.append(
                    (
                        sum(r.count for r in passing),
                        f"{name} passes on SPF alone. Forwarded copies of its mail would be rejected"
                        + (f". {howto}" if howto else f"; have it sign with DKIM for {stream.domain} first."),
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
    if not real and all(j.verdict == Verdict.forged for _, j in judged):
        days = len({r.day for stream, _ in judged for r in stream.records})
        return (
            f"Nobody mails for this domain: the reports of the last {window_days} days show only "
            f"{_n(forged, 'likely forged message')} on {_n(days, 'day')}.",
        )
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
    known: Mapping[str, Mapping] | None = None,
    last_step_back: Mapping | None = None,
    reviews: Mapping[str, str] | None = None,
    tolerate_share: float = 0.0,
) -> Decision:
    """An unexplained sender not seen for more than `unexplained_quiet_days`
    no longer holds the step; the reasons name it.

    `known`: what is remembered per sender key (memory.py). Senders that left
    the window unfixed still hold, and one that came back before after a long
    pause holds longer. `last_step_back`: the remembered step back with its causes.

    `tolerate_share`, off by default: a sender that never passes, is not
    approved and sent no more than this share of the passing mail of the
    domain's own senders is named instead of waited for. With it a stray
    forgery no longer keeps a domain at none, and a small real sender that
    was never set up gets blocked."""
    current = (current_policy or "none").lower()
    if current == "reject":
        return Decision("hold", "reject", ("Already at reject, the strictest policy.",))
    next_policy = NEXT_POLICY.get(current)
    if next_policy is None:
        return Decision("hold", current, (f"Unknown policy p={current}.",))

    judged = within_window(judged, today, window_days)

    holds = _back_hold(judged, last_step_back, today, known, reviews)
    real, fixed = _real_holds(judged, next_policy, today, known, reviews, tolerate_share)
    holds += real
    unexplained, quiet = _unexplained_holds(judged, today, unexplained_quiet_days, known, reviews, tolerate_share)
    holds += unexplained
    holds += _remembered_holds(judged, known, today, unexplained_quiet_days)
    if next_policy == "reject":
        holds += _reject_holds(judged)
    stability = _stability_hold(judged, current, today, policy_since)
    if stability:
        holds.append(stability)
    data = _data_hold(judged, window_days, min_messages, today, known)
    if data:
        holds.append(data)

    notes = quiet + fixed
    if holds:
        return Decision("hold", current, _short(holds + notes))
    return Decision("step_up", next_policy, _short([*_step_up_reasons(judged, next_policy, window_days), *notes]))
