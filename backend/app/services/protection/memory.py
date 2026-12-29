"""What the engine remembers of a domain beyond the window. A plain dict
that goes to JSON as it is; the caller stores it with the analysis and hands
it back the next day.

    {"version": 2, "updated": "2026-11-30",
     "domain": {"policy": "quarantine", "since": "2026-10-01", "origin": "none",
                "back": {"day": ..., "from": "reject", "to": "none", "causes": {key: name},
                         "low": {key: 0.03}},   causes that failed a little: their share before
                "failing": {"day": ..., "causes": {key: name}, "low": {...}}},   known senders failing when last seen
     "senders": {key: {"name": ..., "first": day, "last": day, "days": 12, "gap": 30,
                       "verdict": "misconfigured", "since": day,   last verdict, and from when
                       "yours": day,      last day it was judged yours (or approved)
                       "open": day,       failing and not fixed or explained since
                       "hit": day,        last day with failing mail
                       "hit_gap": 30,     longest pause between failing days
                       "failed": 240,     failing messages when last seen
                       "rate": 0.03,      share of its own mail that fails while it works
                       "peak": 0.06,      that share in its worst week
                       "base": 0.03,      rate and peak when the policy became strict
                       "base_peak": 0.06,
                       "own_bounce": true}},   a named server that used the customer's bounce address
     "fragments": {"ip:203.0.113.0/24": day}}   first day of each pooled sender

Version 1 had no rate, peak, base, own_bounce, low or failing; it loads as it is.

Days are ISO strings. Without a memory the engine builds one from the
records it is given, which may reach back further than the window."""

from collections.abc import Iterable, Mapping
from datetime import date, timedelta

from app.services.protection.naming import base_key, name_sender
from app.services.protection.simulate import is_hit
from app.services.protection.streams import POOL_KEY
from app.services.protection.types import REAL, Judgement, Record, Stream, Verdict
from app.services.protection.verdict import counts_as_passed_on, named_own_bounce
from app.services.protection.watch import BASELINE_DAYS, residual

VERSION = 2
READABLE = (1, 2)
PENDING_BACK_DAYS = 30  # failing senders noted this long ago still explain a step back
FORGET_AFTER_DAYS = 400
MAX_FRAGMENTS = 2000
REBUILD_STEP_DAYS = 30
ORDER = ("none", "quarantine", "reject")
# Reviews that close a sender: it no longer holds once it is out of the window.
CLOSING_REVIEWS = frozenset({"blocked", "ignored", "archived"})

Judged = list[tuple[Stream, Judgement]]


def empty() -> dict:
    return {"version": VERSION, "updated": None, "domain": {}, "senders": {}, "fragments": {}}


def usable(memory: Mapping | None) -> bool:
    return isinstance(memory, Mapping) and memory.get("version") in READABLE and isinstance(memory.get("senders"), Mapping)


def _day(value) -> date | None:
    return date.fromisoformat(value) if value else None


def _rank(policy: str | None) -> int:
    policy = (policy or "none").lower()
    return ORDER.index(policy) if policy in ORDER else 0


def _copy(memory: Mapping) -> dict:
    return {
        "version": VERSION,
        "updated": memory.get("updated"),
        "domain": {**(memory.get("domain") or {})},
        "senders": {key: dict(m) for key, m in (memory.get("senders") or {}).items()},
        "fragments": dict(memory.get("fragments") or {}),
    }


def _closed(key: str, reviews: Mapping[str, str]) -> bool:
    return reviews.get(key) in CLOSING_REVIEWS or reviews.get(base_key(key)) == "blocked"


def reviewed(memory: Mapping, reviews: Mapping[str, str] | None) -> dict:
    """The memory with the operator's reviews applied: a sender that was
    blocked, ignored or archived is no longer open."""
    out = _copy(memory)
    for key, m in out["senders"].items():
        if _closed(key, reviews or {}):
            m.pop("open", None)
            m.pop("failed", None)
    return out


def first_seen(memory: Mapping | None) -> dict[str, date]:
    """First day of every remembered sender. One seen before is not a
    one-off: build_streams keeps it out of the pool."""
    if not usable(memory):
        return {}
    out = {key: _day(day) for key, day in (memory.get("fragments") or {}).items()}
    for key, m in memory["senders"].items():
        if m.get("first"):
            out[key] = _day(m["first"])
    return {key: day for key, day in out.items() if day}


def known_keys(
    memory: Mapping | None, reviews: Mapping[str, str] | None = None, seen_before: date | None = None
) -> dict[str, str]:
    """Key and name of the senders that were judged yours at some time.
    `seen_before`: only those first seen before that day."""
    if not usable(memory):
        return {}
    reviews = reviews or {}
    limit = seen_before.isoformat() if seen_before else None
    return {
        key: m.get("name") or key
        for key, m in memory["senders"].items()
        if m.get("yours") and reviews.get(key) != "blocked" and (limit is None or (m.get("first") or limit) < limit)
    }


def _gaps(days: list[date], last: date | None) -> int:
    chain = ([last] if last else []) + days
    return max(((b - a).days for a, b in zip(chain, chain[1:])), default=0)


def _note_sender(m: dict, stream: Stream, judgement: Judgement, today: date, review: str | None, state: Mapping | None) -> None:
    days = sorted({r.day for r in stream.records})
    last = _day(m.get("last"))
    new = [d for d in days if last is None or d > last]
    m["name"] = stream.sender.name
    m["first"] = min(filter(None, [m.get("first"), days[0].isoformat()]))
    m["gap"] = max(int(m.get("gap") or 0), _gaps(new, last))
    m["days"] = int(m.get("days") or 0) + len(new)
    m["last"] = max(filter(None, [m.get("last"), days[-1].isoformat()]))
    verdict = judgement.verdict.value
    if m.get("verdict") != verdict:
        m["verdict"], m["since"] = verdict, today.isoformat()
    if judgement.verdict == Verdict.yours or (judgement.verdict in REAL and review == "approved"):
        m["yours"] = today.isoformat()
    before = residual(stream)
    if before is not None:
        m["rate"], m["peak"] = round(before[0], 4), round(before[1], 4)
    if named_own_bounce(stream):
        m["own_bounce"] = True

    failing = sorted(
        {r.day for r in stream.records if is_hit(r, stream.domain, "reject") and not counts_as_passed_on(stream.sender.kind, r, stream.domain)}
    )
    last_hit = _day(m.get("hit"))
    new_hits = [d for d in failing if last_hit is None or d > last_hit]
    if new_hits:
        m["hit_gap"] = max(int(m.get("hit_gap") or 0), _gaps(new_hits, last_hit))
        m["hit"] = new_hits[-1].isoformat()

    unresolved = judgement.verdict == Verdict.unexplained or (state is not None and not state.get("fixed"))
    if not unresolved or not failing:
        m.pop("open", None)
        m.pop("failed", None)
    else:
        m.setdefault("open", failing[0].isoformat())
        m["failed"] = sum(r.count for r in stream.records if not r.dmarc_pass)


def update(
    memory: Mapping | None,
    judged: Judged,
    *,
    today: date,
    reviews: Mapping[str, str] | None = None,
    current_policy: str | None = None,
    policy_since: date | None = None,
    open_real: Mapping[str, Mapping] | None = None,
    back_causes: Mapping[str, str] | None = None,
    track_policy: bool = True,
    back_low: Mapping[str, float] | None = None,
) -> dict:
    """The memory after today's analysis. `open_real`: ladder.open_real of
    the same streams. `back_causes`: the known senders failing now, noted
    when the policy turns out lower than remembered; `back_low`: those of
    them that fail a little, with the share that failed before."""
    out = _copy(memory) if usable(memory) else empty()
    reviews = reviews or {}
    senders, fragments = out["senders"], out["fragments"]

    for stream, judgement in judged:
        if not stream.records:
            continue
        if stream.sender.key == POOL_KEY:
            for record in stream.records:
                key = name_sender(record, stream.domain).key
                was = senders.pop(key, None) or {}
                days = filter(None, [fragments.get(key), was.get("first"), record.day.isoformat()])
                fragments[key] = min(days)
            continue
        key = stream.sender.key
        m = senders.setdefault(key, {})
        pooled = fragments.pop(key, None)
        if pooled:
            m["first"] = min(filter(None, [m.get("first"), pooled]))
        _note_sender(m, stream, judgement, today, reviews.get(key), (open_real or {}).get(key))

    for key, m in senders.items():
        if _closed(key, reviews):
            m.pop("open", None)
            m.pop("failed", None)

    horizon = (today - timedelta(days=FORGET_AFTER_DAYS)).isoformat()
    for key in [key for key, m in senders.items() if (m.get("last") or "") < horizon]:
        del senders[key]
    kept = sorted(((day, key) for key, day in fragments.items() if day >= horizon), reverse=True)[:MAX_FRAGMENTS]
    out["fragments"] = {key: day for day, key in kept}

    if track_policy:
        _note_policy(out, (current_policy or "none").lower(), policy_since, today, back_causes or {}, back_low or {})
    out["updated"] = today.isoformat()
    return out


def _note_policy(
    memory: dict, policy: str, policy_since: date | None, today: date, causes: Mapping[str, str], low: Mapping[str, float]
) -> None:
    domain, senders = memory["domain"], memory["senders"]
    pending = domain.get("failing") or {}
    if causes:
        pending = domain["failing"] = {"day": today.isoformat(), "causes": dict(causes), "low": dict(low)}
    elif pending and (today - _day(pending["day"])).days > PENDING_BACK_DAYS:
        del domain["failing"]
        pending = {}
    before = domain.get("policy")
    if before is None:
        domain["policy"], domain["since"] = policy, (policy_since or today).isoformat()
        return
    if before == policy:
        return
    if _rank(policy) > _rank(before):
        domain.setdefault("origin", before)
        # What failed before the step. A sender that was away was not being hit.
        recent = (today - timedelta(days=BASELINE_DAYS)).isoformat()
        for m in senders.values():
            if "base" not in m:
                present = (m.get("last") or "") >= recent
                m["base"] = m.get("rate", 0.0) if present else 0.0
                m["base_peak"] = m.get("peak", 0.0) if present else 0.0
    else:
        domain["back"] = {"day": today.isoformat(), "from": before, "to": policy, "causes": dict(pending.get("causes") or {})}
        if pending.get("low"):
            domain["back"]["low"] = dict(pending["low"])
        domain.pop("failing", None)
        if _rank(policy) <= _rank(domain.get("origin")):
            domain.pop("origin", None)
        if _rank(policy) == 0:
            for m in senders.values():
                m.pop("base", None)
                m.pop("base_peak", None)
    domain["policy"], domain["since"] = policy, (policy_since or today).isoformat()


def rebuild(
    domain: str,
    records: Iterable[Record],
    reviews: Mapping[str, str] | None,
    today: date,
    window_days: int,
    lead_days: int = 7,
) -> dict:
    """A memory from past records alone: the engine's verdicts as they would
    have been `lead_days` ago and every REBUILD_STEP_DAYS before that, back
    to the first record. The policy is not known for those days and is left out."""
    from app.services.protection.ladder import in_window, open_real
    from app.services.protection.streams import build_streams
    from app.services.protection.verdict import judge

    records = [r for r in records if r.day <= today - timedelta(days=lead_days)]
    memory = empty()
    if not records:
        return memory
    first = min(r.day for r in records)
    cuts = []
    cut = today - timedelta(days=lead_days)
    while cut >= first:
        cuts.append(cut)
        cut -= timedelta(days=REBUILD_STEP_DAYS)
    for cut in reversed(cuts):
        seen = [r for r in records if in_window(r, cut, window_days)]
        streams = build_streams(domain, seen, keep=reviews or (), first_seen=first_seen(memory), today=cut)
        judged = [(s, judge(s, reviews, memory["senders"])) for s in streams]
        memory = update(
            memory, judged, today=cut, reviews=reviews, open_real=open_real(judged, "reject", memory["senders"]),
            track_policy=False,
        )
    return memory
