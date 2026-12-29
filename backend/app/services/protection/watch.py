"""After a step up: does a known sender fail now?"""

from collections.abc import Iterable, Mapping
from datetime import date

from app.services.protection.simulate import is_spared
from app.services.protection.streams import POOL_KEY
from app.services.protection.types import REAL, Decision, Judgement, Record, Stream, Verdict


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
) -> Decision | None:
    from app.services.protection.naming import name_sender

    known = known_senders(judged_before, reviews)
    total: dict[str, int] = {}
    blocked: dict[str, int] = {}
    for record in records_after:
        if record.day < stepped_on:
            continue
        key = name_sender(record, domain).key
        if key not in known:
            continue
        total[key] = total.get(key, 0) + record.count
        if is_blocked(record):
            blocked[key] = blocked.get(key, 0) + record.count

    reasons = []
    for key, count in sorted(blocked.items(), key=lambda item: -item[1]):
        if count >= floor_messages and count / total[key] >= floor_share:
            reasons.append(
                f"{known[key]} had {count:,} of {total[key]:,} messages fail the check since "
                f"{stepped_on.isoformat()}; it passed before the change."
            )
    if not reasons:
        return None
    return Decision("step_back", previous_policy, tuple(reasons))
