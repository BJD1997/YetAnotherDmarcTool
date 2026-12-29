"""Reports in, senders with verdicts, what-if per policy and the next step out."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta

from app.services.protection import memory as mem
from app.services.protection import watch
from app.services.protection.ladder import decide, held_since, in_window, open_real
from app.services.protection.simulate import POLICIES, is_hit, simulate, summary
from app.services.protection.types import Decision, Judgement, Record, Simulation, Stream, Verdict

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


def _failing_known(
    memory: Mapping, judged, domain: str, reviews, today: date, floor_messages: int, floor_share: float
) -> list[watch.Failing]:
    """Senders that were yours and fail now, against the weeks before. A
    sender first seen within the days looked at has no before: it is listed
    as new and never gives a step back by itself."""
    since = today - timedelta(days=WATCH_DAYS - 1)
    return watch.failing_known(
        known=mem.known_keys(memory, reviews, seen_before=since), records=(), domain=domain, since=since,
        floor_messages=floor_messages, floor_share=floor_share, streams=[stream for stream, _ in judged], latest=True,
    )


def _new_senders(judged, memory: Mapping, since: date | None, policy: str) -> list[dict]:
    if policy not in STRICT or since is None:
        return []
    out = []
    for stream, judgement in judged:
        key = stream.sender.key
        if judgement.verdict == Verdict.forged or key == mem.POOL_KEY:
            continue
        first = min(r.day for r in stream.records)
        remembered = ((memory.get("senders") or {}).get(key) or {}).get("first")
        if remembered:
            first = min(first, date.fromisoformat(remembered))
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

    Under a strict policy a sender that was yours and fails now gives a
    step_back decision, whoever set the policy. `tolerate_share`: see
    ladder.decide; off unless given."""
    from app.services.protection.streams import build_streams
    from app.services.protection.verdict import judge

    records = [r for r in records if r.day <= today]
    recent = [r for r in records if in_window(r, today, window_days)]
    if not mem.usable(memory):
        memory = mem.rebuild(domain, records, reviews, today, window_days)
    memory = mem.reviewed(memory, reviews)
    known = memory["senders"]
    policy = (current_policy or "none").lower()

    streams = build_streams(domain, recent, keep=reviews or (), first_seen=mem.first_seen(memory))
    judged = [(stream, judge(stream, reviews, known)) for stream in streams]

    failing = _failing_known(memory, judged, domain, reviews, today, floor_messages, floor_share)
    remembered = memory.get("domain") or {}
    if policy in STRICT and failing:
        decision = Decision("step_back", remembered.get("origin") or "none", tuple(watch.reason(f) for f in failing))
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

    since = policy_since or held_since(judged, policy)
    new_memory = mem.update(
        memory,
        judged,
        today=today,
        reviews=reviews,
        current_policy=policy,
        policy_since=policy_since,
        open_real=open_real(judged, "reject", known),
        back_causes={f.key: f.name for f in failing},
    )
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
    )


def _sender(stream: Stream, judgement: Judgement, today: date) -> dict:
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
    }


def to_dict(analysis: Analysis) -> dict:
    senders = [_sender(stream, judgement, analysis.today) for stream, judgement in analysis.judged]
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
        },
        "new_senders": analysis.new_senders,
        "memory": analysis.memory,
    }
