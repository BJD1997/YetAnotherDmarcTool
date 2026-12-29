"""Reports in, senders with verdicts, what-if per policy and the next step out."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date, timedelta

from app.services.protection import memory as mem
from app.services.protection import watch
from app.services.protection.ladder import NEXT_POLICY, decide, held_since, in_window, open_real
from app.services.protection.naming import _is_own
from app.services.protection.simulate import POLICIES, is_hit, simulate, summary
from app.services.protection.streams import is_trickle
from app.services.protection.types import REAL, Decision, Judgement, Record, Simulation, Stream, Verdict

STRICT = ("quarantine", "reject")
WATCH_DAYS = 30  # failures of a known sender are looked for this far back


@dataclass
class Analysis:
    domain: str
    today: date
    window_days: int
    current_policy: str | None
    judged: list[tuple[Stream, Judgement]]
    simulations: dict[str, Simulation]
    decision: Decision
    # What to hand back on the next run (memory.py).
    memory: dict = field(default_factory=dict)
    # Senders first seen under the current strict policy, failing, not forged.
    new_senders: list[dict] = field(default_factory=list)
    # Real senders the current policy hits: key, name, why, messages in the
    # last 30 days, since when.
    attention: list[dict] = field(default_factory=list)
    # Per sender key, the share of its own mail that failed before the step.
    baselines: dict[str, float] = field(default_factory=dict)


def _first_seen(stream: Stream, memory: Mapping) -> date:
    first = min(r.day for r in stream.records)
    remembered = ((memory.get("senders") or {}).get(stream.sender.key) or {}).get("first")
    return min(first, date.fromisoformat(remembered)) if remembered else first


def _failing_known(
    memory: Mapping, judged, domain: str, reviews, today: date, policy_since: date | None, floor_messages: int, floor_share: float
) -> tuple[list[watch.Failing], dict[str, str]]:
    """Real senders that fail now, against what failed before, and the
    senders looked at: a
    sender that was yours at some time and was first seen before the days
    looked at, and one judged real now that was there before the policy
    started. A sender first seen after that has no before: it is listed as
    new and gives a step back only by _failing_late. The share before is the one
    remembered from the step, else that of the weeks before."""
    since = today - timedelta(days=WATCH_DAYS - 1)
    reviews = reviews or {}
    known = mem.known_keys(memory, reviews, seen_before=since)
    for stream, judgement in judged:
        key = stream.sender.key
        if key in known or key == mem.POOL_KEY or judgement.verdict not in REAL or reviews.get(key) == "blocked":
            continue
        if policy_since is not None and _first_seen(stream, memory) < policy_since:
            known[key] = stream.sender.name
    remembered = memory.get("senders") or {}
    based = {key: remembered[key] for key in known if (remembered.get(key) or {}).get("base") is not None}
    failing = watch.failing_known(
        known=known, records=(), domain=domain, since=since,
        baseline={key: m["base"] for key, m in based.items()}, peaks={key: m.get("base_peak") or 0.0 for key, m in based.items()},
        floor_messages=floor_messages, floor_share=floor_share, streams=[stream for stream, _ in judged], latest=True,
        low_from=policy_since,
    )
    return failing, known


def _own_named(stream: Stream, policy: str) -> bool:
    """Half or more of the mail the policy hits comes from a server named in the domain."""
    hit = [r for r in stream.records if is_hit(r, stream.domain, policy)]
    named = sum(r.count for r in hit if r.ptr and _is_own(r.ptr.strip().lower().rstrip("."), stream.domain))
    return bool(hit) and 2 * named >= sum(r.count for r in hit)


def _surely_own(stream: Stream, judgement: Judgement, reviews, policy: str) -> str | None:
    """Why a sender is surely the customer's: approved, own_name, yours. A
    forger cannot make any of these."""
    if judgement.verdict not in REAL or stream.sender.key == mem.POOL_KEY:
        return None
    if (reviews or {}).get(stream.sender.key) == "approved":
        return "approved"
    if judgement.verdict == Verdict.yours:
        return "yours"
    return "own_name" if _own_named(stream, policy) else None


def _failing_late(
    memory: Mapping, judged, domain: str, reviews, today: date, policy: str, policy_since: date | None,
    known: Iterable[str], floor_messages: int, floor_share: float,
) -> list[watch.Failing]:
    """Senders first seen after a step the engine saw, surely the customer's,
    that the policy hits. They were not hit before, so all of it counts.
    Nothing under a policy set elsewhere. A sender that passes in part and
    is already watched as known stays with that watch."""
    if policy_since is None or not (memory.get("domain") or {}).get("origin"):
        return []
    known = set(known)
    late = {}
    for stream, judgement in judged:
        key = stream.sender.key
        why = _surely_own(stream, judgement, reviews, policy)
        if why is None or (why == "yours" and key in known) or _first_seen(stream, memory) < policy_since:
            continue
        late[key] = stream.sender.name
    if not late:
        return []
    since = max(policy_since, today - timedelta(days=WATCH_DAYS - 1))
    streams = {stream.sender.key: stream for stream, _ in judged if stream.sender.key in late}
    found = watch.failing_known(
        known=late, records=(), domain=domain, since=since, baseline=dict.fromkeys(late, 0.0),
        floor_messages=floor_messages, floor_share=floor_share, streams=streams.values(), low_from=policy_since,
    )
    # Since its first mail in the days counted, not the first day looked at.
    return [replace(f, since=max(f.since, min(r.day for r in streams[f.key].records if r.day >= since))) for f in found]


def _new_senders(judged, memory: Mapping, since: date | None, policy: str) -> list[dict]:
    if policy not in STRICT or since is None:
        return []
    out = []
    for stream, judgement in judged:
        key = stream.sender.key
        # A stray message or two is left out: it joins the pool unless it comes back.
        if judgement.verdict == Verdict.forged or key == mem.POOL_KEY or is_trickle(stream):
            continue
        first = _first_seen(stream, memory)
        failing = sum(r.count for r in stream.records if r.day >= since and is_hit(r, stream.domain, policy))
        if first >= since and failing:
            out.append(
                {
                    "key": key,
                    "name": stream.sender.name,
                    "verdict": judgement.verdict.value,
                    "first_day": first.isoformat(),
                    "messages": failing,
                }
            )
    return sorted(out, key=lambda s: (-s["messages"], s["key"]))


def _attention(
    judged, failing: list[watch.Failing], memory: Mapping, reviews, today: date, policy: str, started: Iterable[str] = ()
) -> list[dict]:
    """Real senders the current policy hits: those that fail now and did not
    before, and misconfigured ones that are surely the customer's (a server
    named in the domain, or approved). `started`: keys of failing senders
    first seen under this policy; they keep own_name or approved as their why."""
    if policy not in STRICT:
        return []
    since = today - timedelta(days=WATCH_DAYS - 1)
    out = {
        f.key: {"key": f.key, "name": f.name, "why": "failing", "messages": f.blocked, "since": f.since.isoformat()}
        for f in failing
    }
    for stream, judgement in judged:
        key = stream.sender.key
        if judgement.verdict != Verdict.misconfigured or (key in out and key not in started):
            continue
        hit = [r for r in stream.records if is_hit(r, stream.domain, policy)]
        late = sum(r.count for r in hit if r.day >= since)
        if not late:
            continue
        why = _surely_own(stream, judgement, reviews, policy)
        if why is None:
            continue
        opened = ((memory.get("senders") or {}).get(key) or {}).get("open")
        out[key] = {
            "key": key,
            "name": stream.sender.name,
            "why": why,
            "messages": late,
            "since": min(filter(None, [opened, min(r.day for r in hit).isoformat()])),
        }
    return sorted(out.values(), key=lambda a: (-a["messages"], a["key"]))


def _expected_loss(judged, policy: str, known: Mapping, today: date, window_days: int) -> tuple[float | None, tuple[str, ...]]:
    """Messages of real senders a month that the next policy would hit, from
    the what-if over the window, and the names of those senders, largest
    first. Senders that were fixed are left out."""
    target = NEXT_POLICY.get(policy, policy)
    if target not in POLICIES:
        return None, ()
    days = [r.day for stream, _ in judged for r in stream.records]
    if not days:
        return None, ()
    span = min(window_days, (today - min(days)).days + 1)
    lost = {key: state["messages"] for key, state in open_real(judged, target, known).items() if not state["fixed"]}
    names = {stream.sender.key: stream.sender.name for stream, _ in judged}
    return round(30 * sum(lost.values()) / max(span, 1), 1), tuple(names[key] for key in sorted(lost, key=lambda k: (-lost[k], k)))


def analyse(
    *,
    domain: str,
    records: Iterable[Record],
    reviews: Mapping[str, str] | None,
    today: date,
    current_policy: str | None,
    policy_since: date | None,
    window_days: int = 90,
    min_messages: int | None = None,
    unexplained_quiet_days: int | None = None,
    memory: Mapping | None = None,
    tolerate_share: float | None = None,
    floor_messages: int = 5,
    floor_share: float = 0.02,
) -> Analysis:
    """Only records inside the window are used for naming, verdicts and the
    simulation. `memory` is the `memory` of the last Analysis of this domain;
    without it one is built from all the records given, which may reach back
    further than the window.

    Under a strict policy a real sender that fails now and did not before
    gives a step_back decision, whoever set the policy: one step down for a
    sender that fails a little, to the policy before the first step for one
    that broke. So does a sender first seen after a step the engine saw,
    when it is surely the customer's (named in the domain, approved, or
    yours); other new senders are only listed. `attention` lists the real
    senders the policy hits.
    `tolerate_share`: see ladder.decide; off unless given."""
    from app.services.protection.streams import build_streams
    from app.services.protection.verdict import judge

    records = [r for r in records if r.day <= today]
    recent = [r for r in records if in_window(r, today, window_days)]
    if not mem.usable(memory):
        memory = mem.rebuild(domain, records, reviews, today, window_days)
    memory = mem.reviewed(memory, reviews)
    known = memory["senders"]
    policy = (current_policy or "none").lower()

    streams = build_streams(domain, recent, keep=reviews or (), first_seen=mem.first_seen(memory), today=today)
    judged = [(stream, judge(stream, reviews, known)) for stream in streams]

    since = policy_since or held_since(judged, policy)
    failing, watched = _failing_known(memory, judged, domain, reviews, today, since, floor_messages, floor_share)
    late = []
    if policy in STRICT:
        late = _failing_late(memory, judged, domain, reviews, today, policy, since, watched, floor_messages, floor_share)
        late = [f for f in late if f.key not in {k.key for k in failing}]
    remembered = memory.get("domain") or {}
    failing = sorted([*failing, *late], key=lambda f: -f.blocked)
    if policy in STRICT and failing:
        to = watch.step_back_to(failing, policy, remembered.get("origin") or "none")
        started = {f.key for f in late}
        decision = Decision("step_back", to, tuple(watch.reason(f, new=f.key in started) for f in failing))
    else:
        options = {
            "min_messages": min_messages,
            "unexplained_quiet_days": unexplained_quiet_days,
            "tolerate_share": tolerate_share,
        }
        decision = decide(
            current_policy=current_policy,
            judged=judged,
            today=today,
            policy_since=policy_since,
            window_days=window_days,
            known=known,
            last_step_back=remembered.get("back"),
            reviews=reviews,
            **{name: value for name, value in options.items() if value is not None},
        )

    loss, loss_senders = _expected_loss(judged, policy, known, today, window_days)
    decision = replace(decision, expected_loss=loss, loss_senders=loss_senders)
    new_memory = mem.update(
        memory,
        judged,
        today=today,
        reviews=reviews,
        current_policy=policy,
        policy_since=policy_since,
        open_real=open_real(judged, "reject", known),
        back_causes={f.key: f.name for f in failing},
        back_low={f.key: round(f.before, 4) for f in failing if f.low},
    )
    senders = new_memory["senders"]
    baselines = {
        stream.sender.key: m["base"] if m.get("base") is not None else m["rate"]
        for stream, _ in judged
        if (m := senders.get(stream.sender.key)) and (m.get("base") is not None or m.get("rate") is not None)
    }
    return Analysis(
        domain=domain,
        today=today,
        window_days=window_days,
        current_policy=current_policy,
        judged=judged,
        simulations={p: simulate(judged, p) for p in POLICIES},
        decision=decision,
        memory=new_memory,
        new_senders=_new_senders(judged, memory, since, policy),
        attention=_attention(judged, failing, memory, reviews, today, policy, {f.key for f in late}),
        baselines=baselines,
    )


def _sender(stream: Stream, judgement: Judgement, today: date, baseline: float | None = None) -> dict:
    days = sorted({r.day for r in stream.records})
    return {
        "key": stream.sender.key,
        "name": stream.sender.name,
        "kind": stream.sender.kind,
        "source": stream.sender.source,
        "verdict": judgement.verdict.value,
        "confidence": judgement.confidence,
        "reasons": list(judgement.reasons),
        "fix": judgement.fix,
        "volume": stream.volume,
        "passing": sum(r.count for r in stream.records if r.dmarc_pass),
        "days_seen": len(days),
        "first_day": days[0].isoformat() if days else None,
        "last_day": days[-1].isoformat() if days else None,
        "quiet_days": (today - days[-1]).days if days else None,
        "ips": len({r.source_ip for r in stream.records}),
        # Share of its own mail that failed before the policy became strict, or fails now.
        "baseline_rate": baseline,
    }


def to_dict(analysis: Analysis) -> dict:
    senders = [
        _sender(stream, judgement, analysis.today, analysis.baselines.get(stream.sender.key))
        for stream, judgement in analysis.judged
    ]
    counts = {verdict.value: {"senders": 0, "messages": 0} for verdict in Verdict}
    for sender in senders:
        counts[sender["verdict"]]["senders"] += 1
        counts[sender["verdict"]]["messages"] += sender["volume"]
    senders.sort(key=lambda s: (-s["volume"], s["key"]))
    policies = {}
    for policy, sim in analysis.simulations.items():
        totals = summary(sim)
        del totals["policy"]
        policies[policy] = totals
    return {
        "domain": analysis.domain,
        "today": analysis.today.isoformat(),
        "window_days": analysis.window_days,
        "current_policy": analysis.current_policy,
        "counts": counts,
        "senders": senders,
        "policies": policies,
        "decision": {
            "action": analysis.decision.action,
            "policy": analysis.decision.policy,
            "reasons": list(analysis.decision.reasons),
            "expected_loss": analysis.decision.expected_loss,
            "loss_senders": list(analysis.decision.loss_senders),
        },
        "new_senders": analysis.new_senders,
        "attention": analysis.attention,
        "memory": analysis.memory,
    }
