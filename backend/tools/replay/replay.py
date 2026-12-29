"""Day-by-day replay of the protection engine on past reports.

On each day the engine sees only the reports that had arrived by then, is
asked for a decision with the policy the replay holds, and a step is applied
the next day. Scoring uses the truth, not the engine's own verdicts.

Dataset: {domain: {"records": [Record, ...], "truth": {matcher: label},
"start_policy": "none", "reviews": {sender key: status}}}. Truth and reviews
are optional. Labels: real, forwarded, forged. Matchers, most specific first:

    ip:203.0.113.7 or ip:203.0.113.0/24   source address (longest prefix wins)
    env:bounce.example.com                envelope domain or a subdomain of it
    ptr:example.net                       reverse name ends with it
    dkim:example.net                      a passing signature of that domain
    svc:twilio sendgrid / example.net     the engine's sender key
    *                                     everything else

    python -m tools.replay.replay <folder> [--json out.json]
"""

import argparse
import ipaddress
import json
import statistics
import sys
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from pathlib import Path

from app.services.protection import sender_map, watch
from app.services.protection.engine import analyse
from app.services.protection.naming import base_key, name_sender
from app.services.protection.simulate import applied_policy, hit_verdict, is_spared
from app.services.protection.streams import POOL_KEY
from app.services.protection.types import REAL, Record, Verdict

STRICT = ("quarantine", "reject")
LABELS = ("real", "forwarded", "forged")
TRUTH_FILE = "truth.json"


@dataclass(frozen=True)
class Options:
    warmup_days: int = 14  # first decision on first day + this
    lag_days: int = 2  # a report of day X is seen on X + lag; most arrive two days after the period starts
    window_days: int = 90
    apply: bool = True  # False: shadow, the policy never changes
    # Reports after a step show the replayed policy, as real ones would.
    follow_policy: bool = True
    min_messages: int | None = None
    floor_messages: int = 5
    floor_share: float = 0.02


class Truth:
    """Label of a report row, from the matchers of one domain."""

    def __init__(self, domain: str, matchers: Mapping[str, str] | None):
        self.domain = domain
        self.given = bool(matchers)
        self._nets: list[tuple[ipaddress._BaseNetwork, str]] = []
        self._env: list[tuple[str, str]] = []
        self._ptr: list[tuple[str, str]] = []
        self._dkim: dict[str, str] = {}
        self._keys: dict[str, str] = {}
        self._default: str | None = None
        self._cache: dict[tuple, tuple[str | None, str]] = {}
        for matcher, label in (matchers or {}).items():
            if label not in LABELS:
                raise ValueError(f"truth label must be one of {LABELS}, got {label!r}")
            matcher = matcher.strip().lower()
            kind, _, value = matcher.partition(":")
            if matcher == "*":
                self._default = label
            elif kind == "ip" and value:
                try:
                    self._nets.append((ipaddress.ip_network(value, strict=False), label))
                except ValueError:
                    self._keys[matcher] = label
            elif kind == "env" and value:
                self._env.append((value, label))
            elif kind == "ptr" and value:
                self._ptr.append((value, label))
            elif kind == "dkim" and value:
                self._dkim[value] = label
            else:
                self._keys[matcher] = label
        self._nets.sort(key=lambda item: -item[0].prefixlen)

    def of(self, record: Record) -> tuple[str | None, str]:
        """(label or None, the engine's sender key)."""
        cache_key = (record.source_ip, record.envelope_from, record.ptr, record.dkim, record.spf)
        found = self._cache.get(cache_key)
        if found is None:
            key = name_sender(record, self.domain).key
            found = self._cache[cache_key] = (self._label(record, key), key)
        return found

    def _label(self, record: Record, key: str) -> str | None:
        try:
            addr = ipaddress.ip_address(record.source_ip.strip())
        except ValueError:
            addr = None
        if addr is not None:
            for net, label in self._nets:
                if addr.version == net.version and addr in net:
                    return label
        envelope = (record.envelope_from or "").lower().rpartition("@")[2]
        for value, label in self._env:
            if envelope == value or envelope.endswith("." + value):
                return label
        ptr = (record.ptr or "").lower().rstrip(".")
        for value, label in self._ptr:
            if ptr == value or ptr.endswith("." + value):
                return label
        for auth in record.dkim:
            if auth.result == "pass" and auth.domain.lower() in self._dkim:
                return self._dkim[auth.domain.lower()]
        return self._keys.get(key) or self._keys.get(base_key(key), self._default)


@dataclass
class Event:
    day: date  # day of the decision; the policy changes the day after
    action: str  # step_up, step_back, hold
    policy: str
    reasons: tuple[str, ...]


@dataclass
class StepBack:
    day: date
    from_policy: str
    to_policy: str
    stepped_on: date  # first day of the policy that is taken back
    reasons: tuple[str, ...]
    real_hit: int  # real messages hit from stepped_on up to and including `day`
    first_real_hit: date | None
    days_late: int | None  # decision day minus first real hit


@dataclass
class SenderHits:
    key: str
    messages: int
    known: int  # of these, hit after a step up before which the engine had seen the sender
    verdict_at_step: str | None  # the engine's last verdict before the latest such step
    by_day: dict[date, int]


@dataclass
class DomainResult:
    domain: str
    start_policy: str
    final_policy: str
    first_day: date
    last_day: date
    messages: int
    timeline: list[Event] = field(default_factory=list)
    days_to_quarantine: int | None = None  # from first_day; None: never (or held at the start)
    days_to_reject: int | None = None
    step_ups: int = 0
    step_backs: list[StepBack] = field(default_factory=list)
    action_flips: int = 0  # days on which the action differs from the day before
    # Under a policy the replay set.
    real_hit: int = 0
    real_hit_known: int = 0
    real_hit_new: int = 0
    real_hits: list[SenderHits] = field(default_factory=list)
    forwarded_hit: int = 0
    forged_blocked: int = 0
    # Under the strict policy the domain started with.
    real_hit_start_policy: int = 0
    forwarded_hit_start_policy: int = 0
    forged_blocked_start_policy: int = 0
    forged_let_through: int = 0  # failing forgeries on days at none
    # Truth against the engine's verdicts on the last day: {truth: {verdict: messages}}.
    confusion: dict[str, dict[str, int]] | None = None
    unlabelled: int = 0
    # Wrong verdicts on any day: {(sender key, truth, verdict): {...}}.
    wrong_verdicts: list[dict] = field(default_factory=list)
    verdict_changes: dict[str, int] = field(default_factory=dict)  # sender key -> changes, when > 2
    new_sender_days: dict[str, int] = field(default_factory=dict)  # sender key -> days listed as new
    attention_days: dict[str, int] = field(default_factory=dict)  # sender key -> days in the attention list
    fixes: dict[str, str] = field(default_factory=dict)  # sender key -> fix text on the last day
    baselines: dict[str, float] = field(default_factory=dict)  # sender key -> baseline rate on the last day
    expected_loss: float | None = None  # of the last decision

    @property
    def reached(self) -> str:
        if self.days_to_reject is not None:
            return "reject"
        if self.days_to_quarantine is not None:
            return "quarantine"
        return "none"


@dataclass
class ReplayResult:
    options: Options
    domains: dict[str, DomainResult]


def as_seen(record: Record, policy: str) -> Record:
    """The row as a receiver would have reported it under `policy`."""
    if record.policy_p == policy:
        return record
    if record.policy_p is None and policy not in STRICT:
        return replace(record, policy_p=policy)
    disposition = record.disposition
    if not record.dmarc_pass and not is_spared(record):
        applied = applied_policy(record, "", policy)
        disposition = applied if applied in STRICT else "none"
    return replace(record, policy_p=policy, disposition=disposition)


def would_hit(record: Record, policy: str) -> bool:
    return applied_policy(record, "", policy) in STRICT and not record.dmarc_pass and not is_spared(record)


def _rank(policy: str) -> int:
    return ("none", "quarantine", "reject").index(policy) if policy in STRICT else 0


def _shape(reasons: tuple[str, ...]) -> tuple[str, ...]:
    """Reasons without their numbers, to tell a new hold from the same one."""
    return tuple("".join(ch for ch in reason if not ch.isdigit()) for reason in reasons)


def _right(label: str, verdict: Verdict, record_passes: bool) -> bool:
    if label == "real":
        return verdict in REAL
    if label == "forwarded":
        return verdict == Verdict.forwarded or (record_passes and verdict == Verdict.yours)
    return verdict == Verdict.forged


def _record_verdict(stream, judgement, record: Record) -> Verdict:
    """The stream's verdict; for failing mail the one the simulation counts it as."""
    return judgement.verdict if record.dmarc_pass else hit_verdict(stream, judgement, record)


def _verdicts_by_key(judged, truth: Truth) -> dict[str, str]:
    """Sender key -> verdict; the members of the pool by their own key."""
    out = {}
    for stream, judgement in judged:
        if stream.sender.key == POOL_KEY:
            for record in stream.records:
                out[truth.of(record)[1]] = f"{judgement.verdict.value} (pool)"
        else:
            out[stream.sender.key] = judgement.verdict.value
    return out


def replay_domain(domain: str, entry: Mapping, options: Options = Options()) -> DomainResult:
    domain = domain.strip().lower().rstrip(".")
    records = sorted(entry["records"], key=lambda r: r.day)
    if not records:
        raise ValueError(f"{domain}: no records")
    start_policy = (entry.get("start_policy") or "none").lower()
    reviews = entry.get("reviews")
    truth = Truth(domain, entry.get("truth"))
    first, last = records[0].day, records[-1].day
    result = DomainResult(domain, start_policy, start_policy, first, last, sum(r.count for r in records))

    policy, since = start_policy, None
    by_replay = False
    # Per day: the policy in force and whether the replay set it.
    in_force: dict[date, tuple[str, bool]] = {}
    watches: list[dict] = []  # one per step up not taken back
    step_views: list[tuple[date, dict[str, str]]] = []  # (first day, last verdict per sender key seen so far)
    verdicts_so_far: dict[str, str] = {}
    seen: list[Record] = []
    cursor = 0
    last_action, last_shape = None, None
    final = None
    wrong: dict[tuple[str, str, str], dict] = {}
    verdict_history: dict[str, str] = {}
    verdict_changes: Counter[str] = Counter()
    memory = None  # the engine's own, handed back to it every day

    day = first
    while day <= last:
        in_force[day] = (policy, by_replay)
        if day < first + timedelta(days=options.warmup_days):
            day += timedelta(days=1)
            continue

        horizon = day - timedelta(days=options.lag_days)
        while cursor < len(records) and records[cursor].day <= horizon:
            record = records[cursor]
            seen.append(as_seen(record, in_force[record.day][0]) if options.follow_policy else record)
            cursor += 1

        # The watch on the latest step up still in place.
        action = None
        if watches:
            w = watches[-1]
            decided = watch.should_step_back(
                judged_before=w["judged"],
                records_after=[r for r in seen if r.day >= w["stepped_on"]],
                domain=domain,
                previous_policy=w["previous"],
                stepped_on=w["stepped_on"],
                floor_messages=options.floor_messages,
                floor_share=options.floor_share,
                reviews=reviews,
                origin_policy=watches[0]["previous"],
                current_policy=policy,
            )
            if decided is not None:
                _note_back(result, records, truth, in_force, day, policy, decided, w["stepped_on"])
                policy, since = decided.policy, day + timedelta(days=1)
                watches = [x for x in watches if _rank(x["policy"]) <= _rank(policy)]
                by_replay = bool(watches)
                action = "step_back"
        if action is None:
            window_start = day - timedelta(days=options.window_days)
            analysis = analyse(
                domain=domain,
                records=[r for r in seen if r.day >= window_start],
                reviews=reviews,
                today=day,
                current_policy=policy,
                policy_since=since,
                window_days=options.window_days,
                min_messages=options.min_messages,
                memory=memory,
                floor_messages=options.floor_messages,
                floor_share=options.floor_share,
            )
            memory = getattr(analysis, "memory", None)
            final = analysis
            for sender in getattr(analysis, "new_senders", ()):
                result.new_sender_days[sender["key"]] = result.new_sender_days.get(sender["key"], 0) + 1
            for sender in getattr(analysis, "attention", ()):
                result.attention_days[sender["key"]] = result.attention_days.get(sender["key"], 0) + 1
            _track_verdicts(analysis, truth, day, wrong, verdict_history, verdict_changes)
            verdicts_so_far.update(_verdicts_by_key(analysis.judged, truth))
            decision = analysis.decision
            action = decision.action
            if action == "step_up" and options.apply:
                result.timeline.append(Event(day, "step_up", decision.policy, decision.reasons))
                result.step_ups += 1
                tomorrow = day + timedelta(days=1)
                watches.append({"judged": analysis.judged, "previous": policy, "policy": decision.policy, "stepped_on": tomorrow})
                step_views.append((tomorrow, dict(verdicts_so_far)))
                policy, since, by_replay = decision.policy, tomorrow, True
            elif action == "step_back" and options.apply and policy in STRICT and decision.policy != policy:
                # The engine's own watch, also under a policy the domain started with.
                stepped_on = watches[0]["stepped_on"] if watches else first
                _note_back(result, records, truth, in_force, day, policy, decision, stepped_on)
                policy, since = decision.policy, day + timedelta(days=1)
                watches = [x for x in watches if _rank(x["policy"]) <= _rank(policy)]
                by_replay = bool(watches)
            else:
                shape = (action, _shape(decision.reasons))
                if shape != last_shape:
                    result.timeline.append(Event(day, action, decision.policy, decision.reasons))
                last_shape = shape
        if last_action is not None and action != last_action:
            result.action_flips += 1
        last_action = action
        day += timedelta(days=1)

    result.final_policy = policy
    _score(result, records, truth, in_force, step_views)
    if truth.given and final is not None:
        result.confusion, result.unlabelled = _confusion(final, truth)
    if final is not None:
        result.fixes = {stream.sender.key: j.fix for stream, j in final.judged if j.fix}
        result.baselines = dict(getattr(final, "baselines", {}))
        result.expected_loss = getattr(final.decision, "expected_loss", None)
    result.wrong_verdicts = [
        {"sender": key, "truth": label, "verdict": verdict, **info}
        for (key, label, verdict), info in sorted(wrong.items(), key=lambda item: -item[1]["max_messages"])
    ]
    result.verdict_changes = {key: n for key, n in verdict_changes.items() if n > 2}
    return result


def _note_back(result, records, truth, in_force, day, policy, decided, stepped_on) -> None:
    hits = [
        r for r in records if stepped_on <= r.day <= day and truth.of(r)[0] == "real" and would_hit(r, in_force[r.day][0])
    ]
    first_hit = min((r.day for r in hits), default=None)
    result.step_backs.append(
        StepBack(
            day, policy, decided.policy, stepped_on, decided.reasons, sum(r.count for r in hits),
            first_hit, (day - first_hit).days if first_hit else None,
        )
    )
    result.timeline.append(Event(day, "step_back", decided.policy, decided.reasons))


def _track_verdicts(analysis, truth: Truth, day: date, wrong: dict, history: dict, changes: Counter) -> None:
    for stream, judgement in analysis.judged:
        key, verdict = stream.sender.key, judgement.verdict
        if key in history and history[key] != verdict.value:
            changes[key] += 1
        history[key] = verdict.value
        if not truth.given or verdict == Verdict.unexplained:
            continue
        volume: Counter[str] = Counter()
        for record in stream.records:
            label = truth.of(record)[0]
            if label and not _right(label, _record_verdict(stream, judgement, record), record.dmarc_pass):
                volume[label] += record.count
        for label, messages in volume.items():
            info = wrong.setdefault(
                (key, label, verdict.value), {"first_day": day, "last_day": day, "days": 0, "max_messages": 0}
            )
            info["last_day"] = day
            info["days"] += 1
            info["max_messages"] = max(info["max_messages"], messages)


def _score(result: DomainResult, records, truth: Truth, in_force: dict, step_views: list) -> None:
    first = result.first_day
    per_sender: dict[str, SenderHits] = {}
    previous = result.start_policy
    for day in sorted(in_force):
        policy, by_replay = in_force[day]
        if policy != previous and by_replay:
            if policy == "quarantine" and previous == "none" and result.days_to_quarantine is None:
                result.days_to_quarantine = (day - first).days
            if policy == "reject" and result.days_to_reject is None:
                result.days_to_reject = (day - first).days
        previous = policy
    # A step taken back does not count as reached.
    if result.final_policy != "reject":
        result.days_to_reject = None
    if result.final_policy not in STRICT or result.start_policy != "none":
        result.days_to_quarantine = None

    for record in records:
        label, key = truth.of(record)
        policy, by_replay = in_force[record.day]
        if record.dmarc_pass or label is None:
            continue
        if applied_policy(record, "", policy) not in STRICT:
            if label == "forged":
                result.forged_let_through += record.count
            continue
        if is_spared(record):
            continue
        if not by_replay:
            if label == "real":
                result.real_hit_start_policy += record.count
            elif label == "forwarded":
                result.forwarded_hit_start_policy += record.count
            else:
                result.forged_blocked_start_policy += record.count
            continue
        if label == "forwarded":
            result.forwarded_hit += record.count
        elif label == "forged":
            result.forged_blocked += record.count
        else:
            view = next((verdicts for since, verdicts in reversed(step_views) if since <= record.day), {})
            hits = per_sender.get(key)
            if hits is None:
                hits = per_sender[key] = SenderHits(key, 0, 0, None, {})
            hits.messages += record.count
            hits.by_day[record.day] = hits.by_day.get(record.day, 0) + record.count
            result.real_hit += record.count
            if key in view:
                hits.known += record.count
                hits.verdict_at_step = view[key]
                result.real_hit_known += record.count
            else:
                result.real_hit_new += record.count
    result.real_hits = sorted(per_sender.values(), key=lambda h: -h.messages)


def _confusion(analysis, truth: Truth) -> tuple[dict[str, dict[str, int]], int]:
    table = {label: {verdict.value: 0 for verdict in Verdict} for label in LABELS}
    unlabelled = 0
    for stream, judgement in analysis.judged:
        for record in stream.records:
            label = truth.of(record)[0]
            if label is None:
                unlabelled += record.count
                continue
            verdict = _record_verdict(stream, judgement, record)
            # Passing mail a forwarder passed on, in a `yours` stream, is right.
            if label == "forwarded" and verdict == Verdict.yours and record.dmarc_pass:
                verdict = Verdict.forwarded
            table[label][verdict.value] += record.count
    return table, unlabelled


def replay(dataset: Mapping[str, Mapping], options: Options = Options()) -> ReplayResult:
    return ReplayResult(options, {domain: replay_domain(domain, entry, options) for domain, entry in sorted(dataset.items())})


def accuracy(results: list[DomainResult]) -> dict | None:
    """By volume, over the domains with truth."""
    total = right = unexplained = real_forged = forged_real = 0
    for r in results:
        if not r.confusion:
            continue
        for label, row in r.confusion.items():
            for verdict, n in row.items():
                total += n
                if verdict == "unexplained":
                    unexplained += n
                elif _right(label, Verdict(verdict), False):
                    right += n
                elif label == "real" and verdict == "forged":
                    real_forged += n
                elif label == "forged" and verdict in ("yours", "misconfigured"):
                    forged_real += n
    if not total:
        return None
    wrong = total - right - unexplained
    return {
        "messages": total,
        "right_share": round(right / total, 4),
        "unexplained_share": round(unexplained / total, 4),
        "wrong_per_1000": round(1000 * wrong / total, 2),
        "real_called_forged_per_1000": round(1000 * real_forged / total, 2),
        "forged_called_real_per_1000": round(1000 * forged_real / total, 2),
    }


def totals(results: list[DomainResult]) -> dict:
    """Across domains. Shares are of the domains that started at none."""
    from_none = [r for r in results if r.start_policy == "none"]
    strict = [r for r in from_none if r.reached != "none"]
    reject = [r for r in from_none if r.reached == "reject"]
    days = [r.days_to_quarantine for r in strict if r.days_to_quarantine is not None]

    def total(name: str) -> int:
        return sum(getattr(r, name) for r in results)

    return {
        "domains": len(results),
        "domains_from_none": len(from_none),
        "reached_strict": len(strict),
        "reached_strict_share": round(len(strict) / len(from_none), 4) if from_none else None,
        "reached_reject": len(reject),
        "reached_reject_share": round(len(reject) / len(from_none), 4) if from_none else None,
        "median_days_to_strict": statistics.median(days) if days else None,
        "median_days_to_reject": statistics.median([r.days_to_reject for r in reject]) if reject else None,
        "messages": total("messages"),
        "real_hit": total("real_hit"),
        "real_hit_known": total("real_hit_known"),
        "real_hit_new": total("real_hit_new"),
        "real_hit_start_policy": total("real_hit_start_policy"),
        "forwarded_hit": total("forwarded_hit"),
        "forged_blocked": total("forged_blocked"),
        "forged_let_through": total("forged_let_through"),
        "step_ups": total("step_ups"),
        "step_backs": sum(len(r.step_backs) for r in results),
        "domains_with_step_back": sum(1 for r in results if r.step_backs),
        "accuracy": accuracy(results),
    }


def _plain(value):
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {_plain(k) if isinstance(k, date) else k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if hasattr(value, "__dataclass_fields__"):
        return {name: _plain(getattr(value, name)) for name in value.__dataclass_fields__}
    return value


def domain_to_dict(result: DomainResult) -> dict:
    return {**_plain(result), "reached": result.reached}


def to_dict(result: ReplayResult) -> dict:
    domains = list(result.domains.values())
    return {
        "options": _plain(result.options),
        "totals": totals(domains),
        "domains": {name: domain_to_dict(r) for name, r in result.domains.items()},
    }


def load_dataset(folder: str | Path) -> dict[str, dict]:
    """Aggregate report files in a folder (any depth), grouped by
    organisational domain. An optional truth.json holds per domain either
    {matcher: label} or {"truth": {...}, "start_policy": ..., "reviews": {...}}.
    Without a start policy the one in the domain's first reports is used."""
    from tools.replay.report_xml import BadReport, parse_file

    folder = Path(folder)
    dataset: dict[str, dict] = {}
    skipped = 0
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        if path.name == TRUTH_FILE or path.name.startswith("."):
            continue
        try:
            rows = parse_file(path.read_bytes())
        except BadReport:
            skipped += 1
            continue
        for record in rows:
            base = sender_map.base_domain(record.header_from)
            if base:
                dataset.setdefault(base, {"records": []})["records"].append(record)

    truth_path = folder / TRUTH_FILE
    given = json.loads(truth_path.read_text(encoding="utf-8")) if truth_path.is_file() else {}
    given = {name.strip().lower(): value for name, value in given.items()}
    for domain, entry in dataset.items():
        extra = given.get(domain) or {}
        if "truth" in extra or "start_policy" in extra or "reviews" in extra:
            entry["truth"] = extra.get("truth") or {}
            entry["reviews"] = extra.get("reviews")
            entry["start_policy"] = extra.get("start_policy")
        else:
            entry["truth"] = extra
        if not entry.get("start_policy"):
            first = min(r.day for r in entry["records"])
            seen = Counter(r.policy_p for r in entry["records"] if r.day == first and r.policy_p)
            entry["start_policy"] = seen.most_common(1)[0][0] if seen else "none"
    if skipped:
        print(f"{skipped} file(s) skipped: not an aggregate report", file=sys.stderr)
    return dataset


def _cell(value) -> str:
    return "-" if value is None else str(value)


def table(results: Mapping[str, DomainResult]) -> str:
    head = ("domain", "start", "end", "d->q", "d->r", "real hit", "known", "fwd hit", "forged blk", "forged thru", "backs")
    rows = [head]
    for name, r in results.items():
        rows.append(
            (
                name, r.start_policy, r.final_policy, _cell(r.days_to_quarantine), _cell(r.days_to_reject),
                str(r.real_hit), str(r.real_hit_known), str(r.forwarded_hit), str(r.forged_blocked),
                str(r.forged_let_through), str(len(r.step_backs)),
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(head))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows)


def summary(result: ReplayResult) -> str:
    t = totals(list(result.domains.values()))
    lines = [
        table(result.domains),
        "",
        f"Domains: {t['domains']} ({t['domains_from_none']} started at none)",
        f"Reached strict: {t['reached_strict']} ({_cell(t['reached_strict_share'])}), "
        f"reject: {t['reached_reject']} ({_cell(t['reached_reject_share'])})",
        f"Median days to strict: {_cell(t['median_days_to_strict'])}, to reject: {_cell(t['median_days_to_reject'])}",
        f"Real messages hit: {t['real_hit']} (known senders {t['real_hit_known']}, new senders {t['real_hit_new']}); "
        f"under the policy a domain started with: {t['real_hit_start_policy']}",
        f"Forwarded hit: {t['forwarded_hit']}, forged blocked: {t['forged_blocked']}, "
        f"forged let through at none: {t['forged_let_through']}",
        f"Step ups: {t['step_ups']}, step backs: {t['step_backs']}",
    ]
    acc = t["accuracy"]
    if acc:
        lines.append(
            f"Verdicts over {acc['messages']:,} labelled messages: right {acc['right_share']:.1%}, "
            f"unexplained {acc['unexplained_share']:.1%}, wrong {acc['wrong_per_1000']} per 1,000 "
            f"(real called forged {acc['real_called_forged_per_1000']}, forged called real {acc['forged_called_real_per_1000']})"
        )
    else:
        lines.append("No truth given: verdicts not scored.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay the protection engine on a folder of aggregate reports.")
    parser.add_argument("folder")
    parser.add_argument("--json", dest="json_out", help="write the full result here")
    parser.add_argument("--lag", type=int, default=2, help="days before a report is seen")
    parser.add_argument("--warmup", type=int, default=14, help="days of reports before the first decision")
    parser.add_argument("--shadow", action="store_true", help="never change the policy")
    args = parser.parse_args(argv)

    dataset = load_dataset(args.folder)
    if not dataset:
        print("no aggregate reports found", file=sys.stderr)
        return 1
    result = replay(dataset, Options(warmup_days=args.warmup, lag_days=args.lag, apply=not args.shadow))
    print(summary(result))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(to_dict(result), indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
