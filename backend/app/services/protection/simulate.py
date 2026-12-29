"""What a stricter policy would have done to the mail in past reports."""

from collections import defaultdict
from datetime import date

from app.services.protection.types import REAL, DayHit, Judgement, Record, Simulation, Stream, Verdict
from app.services.protection.verdict import counts_as_passed_on

POLICIES = ("quarantine", "reject")

# Override reasons with which a receiver lets failing mail through.
SPARING_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder", "local_policy"})


def is_spared(record: Record) -> bool:
    return any(reason in SPARING_REASONS for reason in record.reasons)


def applied_policy(record: Record, domain: str, policy: str) -> str:
    """The policy a receiver would apply to this record when the domain's
    p= is `policy`. Mail for a subdomain without a record of its own gets
    sp= when the record has one; a change of p= leaves sp= as it is."""
    if record.subdomain and record.policy_sp:
        return record.policy_sp.lower()
    return policy


def is_hit(record: Record, domain: str, policy: str) -> bool:
    if record.dmarc_pass or is_spared(record):
        return False
    return applied_policy(record, domain, policy) in POLICIES


def hit_verdict(stream: Stream, judgement: Judgement, record: Record) -> Verdict:
    """What a hit on this record counts as. A mailbox provider both sends the
    customer's mail and passes on other mail; failing mail with the customer's
    broken signature in such a `yours` stream is the passed-on part."""
    if judgement.verdict == Verdict.yours and counts_as_passed_on(stream.sender.kind, record, stream.domain):
        return Verdict.forwarded
    return judgement.verdict


def simulate(streams: list[tuple[Stream, Judgement]], policy: str) -> Simulation:
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of {POLICIES}, got {policy!r}")
    hits: dict[tuple[date, str, Verdict], int] = defaultdict(int)
    for stream, judgement in streams:
        for record in stream.records:
            if is_hit(record, stream.domain, policy):
                hits[(record.day, stream.sender.key, hit_verdict(stream, judgement, record))] += record.count
    ordered = sorted(hits.items(), key=lambda item: (item[0][0], item[0][1], item[0][2].value))
    return Simulation(policy, tuple(DayHit(day, key, verdict, n) for (day, key, verdict), n in ordered if n))


def _group(verdict: Verdict) -> str:
    if verdict in REAL:
        return "real"
    return verdict.value


def summary(sim: Simulation) -> dict:
    """Totals for display. `real` is yours plus misconfigured."""
    totals = {"real": 0, "forwarded": 0, "forged": 0, "unexplained": 0}
    by_day: dict[date, dict[str, int]] = {}
    for hit in sim.hits:
        group = _group(hit.verdict)
        totals[group] += hit.messages
        day = by_day.setdefault(hit.day, {"real": 0, "forwarded": 0, "forged": 0, "unexplained": 0})
        day[group] += hit.messages
    return {
        "policy": sim.policy,
        "real_hit": totals["real"],
        "forwarded_hit": totals["forwarded"],
        "forged_blocked": totals["forged"],
        "unexplained_hit": totals["unexplained"],
        "by_day": [{"day": day.isoformat(), **counts} for day, counts in sorted(by_day.items())],
    }
