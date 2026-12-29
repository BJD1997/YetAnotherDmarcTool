"""Verdict for one sender, from aggregate report data alone.

Limit: mail sent through a real service's account by somebody else (a
forger with their own SendGrid account) looks the same in reports as the
customer's own badly set up mail. It is judged misconfigured, so real mail
is never called forged; the operator confirms the sender.

Limit: a one-off server of the customer with no name, no SPF and no DKIM
has no identity at all. Among scattered forgeries it is judged with them;
big receivers already refuse such mail.

Only forged and forwarded let a stricter policy through, so those two need
evidence. A doubt ends in unexplained."""

import math
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from app.services.protection import sender_map
from app.services.protection.streams import FRAGMENT_MAX_DAYS, POOL_KEY, POOL_MIN_NETWORKS, network_of
from app.services.protection.types import Judgement, Record, Stream, Verdict

# Kinds that pass on other people's mail.
FORWARDER_KINDS = frozenset({"Email Provider", "ISP", "Education"})
# Kinds a customer sends through. A pass for any other domain proves nothing:
# anybody can publish SPF for a domain of their own.
SERVICE_KINDS = frozenset({"Marketing", "SaaS", "Email Security", "Finance", "Technology", "MSP", "MSSP"})
FORWARD_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder", "local_policy"})

YOURS_SHARE = 0.98  # clean
MOSTLY_SHARE = 0.80  # still yours, the failing rest is named
SMALL_STREAM_PASSES = 9  # with this many passes one failure is still clean
MAJORITY = 0.5  # share of the failing mail a piece of evidence must cover
MIXED_SHARE = 0.20  # passing share that shows the customer uses the sender
MIN_DAYS = 3  # below this only strong evidence counts
SERVER_MAX_IPS = 5  # a customer's own server is a few addresses
SMALL_PER_IP_DAY = 5  # "small numbers from many addresses"
MANY_IPS = 3
BURST_MIN_VOLUME = 20
BURST_TOP_DAY = 0.8
STEADY_DAYS = 7
BLOCKED_SHARE = 0.3  # receivers blocking by their own choice
NO_AUTH_SHARE = 0.95
FORGED_MAX_PASS = 0.02
FORGED_SCORE = 5


@dataclass(frozen=True)
class Features:
    """Message counts of a stream. `fail_*` count mail that fails DMARC."""

    volume: int
    passing: int
    dkim_aligned: int
    spf_aligned: int
    dkim_only: int  # passes through DKIM alone
    own_dkim_pass: int  # passing signature of the customer's domain
    failing: int
    fail_own_dkim: int  # signature of the customer's domain, broken
    fail_reasoned: int  # receiver said forwarded, mailing list or trusted
    fail_mailing_list: int
    fail_service_auth: int  # a known sending service authenticated as itself
    fail_other_auth: int  # SPF or DKIM passed for a domain that is not the customer's
    fail_no_auth: int  # nothing passed for anybody
    fail_envelope_own: int  # bounce address in the customer's domain, SPF failed
    fail_ptr_own: int  # server name is in the customer's domain
    fail_blocked: int  # receiver blocked it by its own choice, under p=none
    service: str | None  # the service behind fail_service_auth
    fail_ips: tuple[str, ...]  # top failing addresses
    days: int
    reporters: int
    ips: int
    ip_days: int  # distinct (address, day) pairs
    first_day: date | None
    last_day: date | None
    top_day_share: float  # share of the volume on the busiest day

    @property
    def pass_share(self) -> float:
        return self.passing / self.volume if self.volume else 0.0

    @property
    def burst(self) -> bool:
        return self.volume >= BURST_MIN_VOLUME and (self.days <= 2 or self.top_day_share >= BURST_TOP_DAY)

    @property
    def steady(self) -> bool:
        return self.days >= STEADY_DAYS and not self.burst

    @property
    def small_numbers(self) -> bool:
        return self.ips >= MANY_IPS and self.volume <= SMALL_PER_IP_DAY * self.ip_days


def _clean(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".").rpartition("@")[2]


def _is_own(domain: str, own: str) -> bool:
    if not domain:
        return False
    if domain == own or domain.endswith("." + own):
        return True
    return own.endswith("." + domain) and sender_map.base_domain(own) == sender_map.base_domain(domain)


def _service(domain: str) -> str | None:
    """Name of the sending service a domain belongs to, if the map knows one."""
    hit = sender_map.lookup(sender_map.base_domain(domain))
    return hit[0] if hit and hit[1] in SERVICE_KINDS else None


def _other_auth(record: Record, own: str) -> list[str]:
    """Domains other than the customer's that SPF or DKIM passed for."""
    spf = [_clean(a.domain) for a in record.spf if a.result == "pass" and a.scope != "helo"]
    dkim = [_clean(a.domain) for a in record.dkim if a.result == "pass"]
    return [d for d in spf + dkim if d and not _is_own(d, own)]


def has_forwarding_evidence(record: Record, domain: str) -> bool:
    """The receiver said so, or the customer's own DKIM signature is there but broken."""
    if FORWARD_REASONS.intersection(record.reasons):
        return True
    own = _clean(domain)
    own_sigs = [a for a in record.dkim if _is_own(_clean(a.domain), own)]
    return bool(own_sigs) and not any(a.result == "pass" for a in own_sigs)


def features(stream: Stream) -> Features:
    own = _clean(stream.domain)
    sender_is_service = stream.sender.key.startswith("svc:") and stream.sender.kind in SERVICE_KINDS
    n: Counter[str] = Counter()
    per_day: Counter[date] = Counter()
    services: Counter[str] = Counter()
    fail_ips: Counter[str] = Counter()
    reporters, ips, ip_days = set(), set(), set()

    for r in stream.records:
        c = r.count
        n["volume"] += c
        per_day[r.day] += c
        reporters.add(r.reporter)
        ips.add(r.source_ip)
        ip_days.add((r.source_ip, r.day))
        own_sigs = [a for a in r.dkim if _is_own(_clean(a.domain), own)]
        own_pass = any(a.result == "pass" for a in own_sigs)
        if own_pass:
            n["own_dkim_pass"] += c
        if r.dmarc_pass:
            n["passing"] += c
            n["dkim_aligned"] += c if r.dkim_aligned else 0
            n["spf_aligned"] += c if r.spf_aligned else 0
            n["dkim_only"] += c if not r.spf_aligned else 0
            continue

        n["failing"] += c
        fail_ips[r.source_ip] += c
        if own_sigs and not own_pass:
            n["fail_own_dkim"] += c
        if FORWARD_REASONS.intersection(r.reasons):
            n["fail_reasoned"] += c
        if "mailing_list" in r.reasons:
            n["fail_mailing_list"] += c
        other = _other_auth(r, own)
        if other:
            n["fail_other_auth"] += c
            service = stream.sender.name if sender_is_service else next(filter(None, map(_service, other)), None)
            if service:
                n["fail_service_auth"] += c
                services[service] += c
        elif not own_pass:
            n["fail_no_auth"] += c
        own_spf_failed = any(a.result != "pass" and a.scope != "helo" and _is_own(_clean(a.domain), own) for a in r.spf)
        if _is_own(_clean(r.envelope_from), own) or own_spf_failed:
            n["fail_envelope_own"] += c
        if _is_own(_clean(r.ptr), own):
            n["fail_ptr_own"] += c
        if r.policy_p == "none" and r.disposition in ("quarantine", "reject"):
            n["fail_blocked"] += c

    volume = n["volume"]
    return Features(
        volume=volume,
        passing=n["passing"],
        dkim_aligned=n["dkim_aligned"],
        spf_aligned=n["spf_aligned"],
        dkim_only=n["dkim_only"],
        own_dkim_pass=n["own_dkim_pass"],
        failing=n["failing"],
        fail_own_dkim=n["fail_own_dkim"],
        fail_reasoned=n["fail_reasoned"],
        fail_mailing_list=n["fail_mailing_list"],
        fail_service_auth=n["fail_service_auth"],
        fail_other_auth=n["fail_other_auth"],
        fail_no_auth=n["fail_no_auth"],
        fail_envelope_own=n["fail_envelope_own"],
        fail_ptr_own=n["fail_ptr_own"],
        fail_blocked=n["fail_blocked"],
        service=services.most_common(1)[0][0] if services else None,
        fail_ips=tuple(ip for ip, _ in fail_ips.most_common(3)),
        days=len(per_day),
        reporters=len(reporters),
        ips=len(ips),
        ip_days=len(ip_days),
        first_day=min(per_day) if per_day else None,
        last_day=max(per_day) if per_day else None,
        top_day_share=max(per_day.values()) / volume if volume else 0.0,
    )


def _confidence(base: float, volume: int) -> float:
    """Evidence strength, lowered for small streams: full weight from 100 messages."""
    size = min(1.0, math.log10(volume + 1) / 2)
    return round(base * (0.6 + 0.4 * size), 2)


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}" if n == 1 else f"{n:,} {word}{'es' if word.endswith('s') else 's'}"


def _of(n: int, total: int) -> str:
    return f"{n:,} of {_plural(total, 'message')}"


def _spread(f: Features) -> str:
    return f"Seen on {_plural(f.days, 'day')} at {_plural(f.reporters, 'receiver')} from {_plural(f.ips, 'address')}."


def _most(part: int, whole: int) -> bool:
    return whole > 0 and part >= MAJORITY * whole


def _fix(stream: Stream, f: Features, sure: bool) -> str:
    domain, name = stream.domain, f.service or stream.sender.name
    if _most(f.fail_service_auth, f.failing):
        return (
            f"{'In' if sure else 'If you send through'} {name}, turn on DKIM signing for {domain}, "
            f"or use a bounce address in {domain} and add {name}'s servers to SPF."
        )
    if _most(f.fail_envelope_own, f.failing) or _most(f.fail_ptr_own, f.failing):
        where = ", ".join(f.fail_ips) + (" and others" if f.ips > len(f.fail_ips) else "")
        return f"{'Add' if sure else 'If this is your server, add'} {where} to the SPF record of {domain}, or have the server sign with DKIM for {domain}."
    return f"Have {name} sign with DKIM for {domain}, or add its servers to SPF."


def _reviewed(stream: Stream, f: Features, review: str | None) -> Judgement | None:
    if review == "blocked":
        return Judgement(Verdict.forged, 1.0, ("You blocked this sender.",))
    if review != "approved":
        return None
    if f.pass_share >= MOSTLY_SHARE:
        return Judgement(Verdict.yours, 1.0, ("You approved this sender.", f"{_of(f.passing, f.volume)} passed DMARC."))
    return Judgement(
        Verdict.misconfigured,
        1.0,
        ("You approved this sender.", f"{_of(f.failing, f.volume)} failed DMARC; a stricter policy blocks such mail."),
        _fix(stream, f, sure=True),
    )


def _passing(stream: Stream, f: Features) -> Judgement | None:
    if f.pass_share < MOSTLY_SHARE:
        return None
    name, kind = stream.sender.name, stream.sender.kind
    # Passes on the customer's signature alone, from a provider's many servers.
    if kind in FORWARDER_KINDS and _most(f.dkim_only, f.volume) and f.spf_aligned < MIXED_SHARE * f.volume and f.small_numbers:
        return Judgement(
            Verdict.forwarded,
            _confidence(0.6, f.volume),
            (
                f"{_of(f.dkim_only, f.volume)} passed only through your own DKIM signature; {name}'s servers are not in your SPF.",
                f"Small numbers from many addresses: {name} passes on mail you sent to its users.",
                _spread(f),
            ),
        )
    how = f"{f.dkim_aligned:,} with your DKIM signature, {f.spf_aligned:,} from servers in your SPF"
    if f.pass_share >= YOURS_SHARE or (f.failing <= 1 and f.passing >= SMALL_STREAM_PASSES):
        return Judgement(Verdict.yours, _confidence(0.95, f.volume), (f"{_of(f.passing, f.volume)} passed DMARC ({how}).", _spread(f)))
    if _most(f.fail_reasoned, f.failing) or _most(f.fail_own_dkim, f.failing) or kind in FORWARDER_KINDS:
        rest = f"The remaining {_plural(f.failing, 'message')} failed and looked passed on by {name}, not sent by you."
    else:
        rest = f"The remaining {_plural(f.failing, 'message')} failed; a stricter policy blocks such mail."
    return Judgement(Verdict.yours, _confidence(0.8, f.volume), (f"{_of(f.passing, f.volume)} passed DMARC ({how}).", rest, _spread(f)))


def _mixed_note(f: Features) -> tuple[str, ...]:
    if f.passing < MIXED_SHARE * f.volume:
        return ()
    return (f"Mixed: {_of(f.passing, f.volume)} passed DMARC; judged on the failing part.",)


def _forwarded(stream: Stream, f: Features) -> Judgement | None:
    name, forwarder = stream.sender.name, stream.sender.kind in FORWARDER_KINDS
    if _most(f.fail_reasoned, f.failing):
        what = "a mailing list" if _most(f.fail_mailing_list, f.fail_reasoned) else "forwarded"
        reasons = [f"Receivers marked {_of(f.fail_reasoned, f.failing)} that failed as {what}."]
        if f.fail_own_dkim:
            reasons.append(f"{f.fail_own_dkim:,} carried your own DKIM signature, broken on the way.")
        return Judgement(Verdict.forwarded, _confidence(0.9, f.volume), (*reasons, _spread(f), *_mixed_note(f)))
    if _most(f.fail_own_dkim, f.failing) and (f.fail_reasoned or (forwarder and f.small_numbers)):
        return Judgement(
            Verdict.forwarded,
            _confidence(0.75, f.volume),
            (
                f"{_of(f.fail_own_dkim, f.failing)} that failed carried your own DKIM signature, broken on the way.",
                f"{name} passes on mail: the message was changed after you sent it.",
                _spread(f),
                *_mixed_note(f),
            ),
        )
    if forwarder and _most(f.fail_other_auth, f.failing) and f.small_numbers and f.days >= MIN_DAYS:
        return Judgement(
            Verdict.forwarded,
            _confidence(0.55, f.volume),
            (
                f"{_of(f.fail_other_auth, f.failing)} that failed came under {name}'s own bounce address.",
                f"Small numbers from many addresses: {name} passes on mail for its users.",
                _spread(f),
                *_mixed_note(f),
            ),
        )
    return None


def _misconfigured(stream: Stream, f: Features) -> Judgement | None:
    sender = stream.sender

    def result(base: float, *reasons: str) -> Judgement:
        return Judgement(Verdict.misconfigured, _confidence(base, f.volume), (*reasons, *_mixed_note(f)), _fix(stream, f, sure=False))

    if _most(f.fail_service_auth, f.failing):
        return result(
            0.7,
            f"{_of(f.fail_service_auth, f.failing)} that failed came from {f.service} under its own name, not signed for {stream.domain}.",
            f"Reports cannot show whose {f.service} account it is: confirm it is yours.",
            _spread(f),
        )
    if _most(f.fail_ptr_own, f.failing):
        return result(
            0.85,
            f"{_of(f.fail_ptr_own, f.failing)} that failed came from a server named in {stream.domain}.",
            "It is not in your SPF record and does not sign with DKIM.",
            _spread(f),
        )
    if sender.kind in FORWARDER_KINDS:
        return None
    confirmed_server = sender.source != "ip" and f.days >= MIN_DAYS and f.ips <= SERVER_MAX_IPS
    if _most(f.fail_envelope_own, f.failing) and confirmed_server and not f.burst and f.fail_blocked < BLOCKED_SHARE * f.failing:
        return result(
            0.6,
            f"{_of(f.fail_envelope_own, f.failing)} that failed used a bounce address in {stream.domain}, from servers not in your SPF record.",
            f"{sender.name} sends steadily from {_plural(f.ips, 'address')}: it looks like a server you use but did not list.",
            _spread(f),
        )
    if f.passing >= MIXED_SHARE * f.volume:
        return result(
            0.6,
            f"{_of(f.passing, f.volume)} passed DMARC, so you use {sender.name}.",
            f"The remaining {_plural(f.failing, 'message')} failed: part of what you send there is not set up for {stream.domain}.",
            _spread(f),
        )
    return None


def _forged(stream: Stream, f: Features) -> Judgement | None:
    if f.passing > FORGED_MAX_PASS * f.volume or f.fail_service_auth or f.fail_ptr_own or _most(f.fail_own_dkim, f.failing):
        return None
    # Without receivers blocking it themselves, a new server of the customer looks the same.
    if f.fail_blocked < BLOCKED_SHARE * f.failing:
        return None
    score, reasons = 2, [f"Receivers already blocked {_of(f.fail_blocked, f.failing)} by their own choice."]
    if f.fail_no_auth >= NO_AUTH_SHARE * f.failing:
        score += 2
        reasons.append(f"{_of(f.fail_no_auth, f.failing)} passed no check for any domain.")
    if stream.sender.source == "ip":
        score += 2
        reasons.append("The servers have no confirmed name.")
    elif stream.sender.kind == "ISP":
        score += 1
        reasons.append(f"The servers are on an access network ({stream.sender.name}).")
    if f.burst:
        score += 1
        reasons.append(f"Burst: {_plural(f.volume, 'message')} on {_plural(f.days, 'day')}, {round(f.top_day_share * 100)}% on the busiest day.")
    if f.steady:
        score -= 1
    if score < FORGED_SCORE:
        return None
    return Judgement(Verdict.forged, _confidence(min(0.95, 0.5 + 0.1 * score), f.volume), tuple(reasons[:4]))


def _pool(stream: Stream, f: Features, review: str | None) -> Judgement:
    """The scattered unnamed fragments, judged as one."""
    networks = len({network_of(r.source_ip) for r in stream.records})
    blocked = f.fail_blocked >= BLOCKED_SHARE * f.failing
    seen = (
        f"{_plural(f.volume, 'message')} from {_plural(networks, 'separate network')} without a server name, "
        f"none seen on more than {FRAGMENT_MAX_DAYS} days, none passing any check for any domain."
    )
    reasons = [seen]
    if blocked:
        reasons.append(f"Receivers already blocked {_of(f.fail_blocked, f.failing)} by their own choice.")
    if review == "blocked":
        return Judgement(Verdict.forged, 1.0, ("You blocked these senders.", seen))
    if networks >= POOL_MIN_NETWORKS or blocked:
        reasons.append("Real senders come back from the same servers; forgers keep moving.")
        return Judgement(Verdict.forged, _confidence(0.95 if blocked else 0.85, f.volume), tuple(reasons))
    reasons.append("Too few networks to tell a forger from a one-off server of yours.")
    return Judgement(Verdict.unexplained, _confidence(0.3, f.volume), tuple(reasons))


def _unexplained(stream: Stream, f: Features) -> Judgement:
    reasons = [f"{_of(f.failing, f.volume)} failed DMARC and nothing shows who sent them."]
    if f.fail_other_auth:
        reasons.append(f"{f.fail_other_auth:,} passed a check for a domain that is not yours and not a known service; that proves nothing.")
    elif f.fail_own_dkim:
        reasons.append(f"{f.fail_own_dkim:,} carried a broken DKIM signature of your domain: forwarded mail or an imitation.")
    reasons.append(_spread(f))
    if f.days == 1:
        reasons.append("One day is too little to judge.")
    elif f.steady:
        reasons.append("Steady over time: a forgotten server of yours or a forger. Approve or block it.")
    return Judgement(Verdict.unexplained, _confidence(0.3, f.volume), tuple(reasons[:4]))


def judge(stream: Stream, reviews: Mapping[str, str] | None = None) -> Judgement:
    f = features(stream)
    if f.volume == 0:
        return Judgement(Verdict.unexplained, 0.0, ("No messages.",))
    review = (reviews or {}).get(stream.sender.key)
    if stream.sender.key == POOL_KEY:
        return _pool(stream, f, review)
    return (
        _reviewed(stream, f, review)
        or _passing(stream, f)
        or _forwarded(stream, f)
        or _misconfigured(stream, f)
        or _forged(stream, f)
        or _unexplained(stream, f)
    )
