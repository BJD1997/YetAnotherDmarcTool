"""Reports in, senders with verdicts, what-if per policy and the next step out."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date

from app.services.protection.ladder import decide, in_window
from app.services.protection.simulate import POLICIES, simulate, summary
from app.services.protection.types import Decision, Judgement, Record, Simulation, Stream, Verdict


@dataclass
class Analysis:
    domain: str
    today: date
    window_days: int
    current_policy: str | None
    judged: list[tuple[Stream, Judgement]]
    simulations: dict[str, Simulation]
    decision: Decision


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
) -> Analysis:
    """Only records inside the window are used, also for naming and verdicts."""
    from app.services.protection.streams import build_streams
    from app.services.protection.verdict import judge

    recent = [r for r in records if in_window(r, today, window_days)]
    judged = [(stream, judge(stream, reviews)) for stream in build_streams(domain, recent, keep=reviews or ())]
    options = {"min_messages": min_messages, "unexplained_quiet_days": unexplained_quiet_days}
    return Analysis(
        domain=domain,
        today=today,
        window_days=window_days,
        current_policy=current_policy,
        judged=judged,
        simulations={policy: simulate(judged, policy) for policy in POLICIES},
        decision=decide(
            current_policy=current_policy,
            judged=judged,
            today=today,
            policy_since=policy_since,
            window_days=window_days,
            **{name: value for name, value in options.items() if value is not None},
        ),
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
    }
