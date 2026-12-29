"""Verdict for one sender, from aggregate report data alone.

Limit: mail sent through a real service's account by somebody else (a
forger with their own SendGrid account) looks the same in reports as the
customer's own badly set up mail. It is judged misconfigured, so real mail
is never called forged; the operator confirms the sender.

Limit: a one-off server of the customer with no name, no SPF and no DKIM
has no identity at all. On a day scattered forgeries come in it is judged
with them, unless it sends a run of mail under the customer's bounce
address or was seen before; big receivers already refuse such mail.

Only forged and forwarded let a stricter policy through, so those two need
evidence. A doubt ends in unexplained."""

import math
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from app.services.protection import sender_map
from app.services.protection.naming import SERVICE_KINDS, base_key, service_name
from app.services.protection.streams import FRAGMENT_MAX_DAYS, POOL_KEY, POOL_MIN_NETWORKS, TRICKLE_MAX_MESSAGES, network_of
from app.services.protection.types import Judgement, Record, Stream, Verdict

# Kinds that pass on other people's mail.
FORWARDER_KINDS = frozenset({"Email Provider", "ISP", "Education"})
# SERVICE_KINDS (from naming): kinds a customer sends through. A pass for any
# other domain proves nothing: anybody can publish SPF for a domain of their own.
# Reasons with which a receiver says the mail was passed on.
FORWARD_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder"})
# Says only that the receiver made an exception. It counts as passed on when
# the sender is a forwarder or the customer's own broken signature is there.
WEAK_FORWARD_REASON = "local_policy"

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
ONCE_EACH = 1.2  # address-days per address: nearly every address seen once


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
    fail_default_sig: int = 0  # signed with the default key of the customer's own Google Workspace
    fail_under_none: int = 0  # failing mail reported under p=none: the receiver decided by itself
    peak_ips: int = 0  # most addresses seen on one day
    days_ever: int = 0  # days seen, with those remembered from before the window
    own_spf_pass: int = 0  # SPF passed for a bounce address in the customer's domain
    fail_spf_unaligned: int = 0  # of the failing mail: SPF passed for the customer's domain but did not align
    spf_domain: str | None = None  # the domain behind fail_spf_unaligned
    strict_spf: bool = False  # the record asks for strict SPF alignment

    @property
    def pass_share(self) -> float:
        return self.passing / self.volume if self.volume else 0.0

    @property
    def burst(self) -> bool:
        return self.volume >= BURST_MIN_VOLUME and (max(self.days, self.days_ever) <= 2 or self.top_day_share >= BURST_TOP_DAY)

    @property
    def steady(self) -> bool:
        return self.days >= STEADY_DAYS and not self.burst

    @property
    def small_numbers(self) -> bool:
        return self.ips >= MANY_IPS and self.volume <= SMALL_PER_IP_DAY * self.ip_days

    @property
    def scattered(self) -> bool:
        """Several addresses at once, nearly none of them seen again."""
        return self.peak_ips >= MANY_IPS and self.ip_days <= ONCE_EACH * self.ips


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


def _default_sig(record: Record, own: str) -> bool:
    """A passing signature of <domain with dashes>.<date>.gappssmtp.com: the
    key Google Workspace signs with until DKIM is set up. Only the customer's
    own Workspace can make it."""
    prefix = own.replace(".", "-") + "."
    return any(
        a.result == "pass" and _clean(a.domain).endswith(".gappssmtp.com") and _clean(a.domain).startswith(prefix)
        for a in record.dkim
    )


def _own_spf(record: Record, own: str) -> str | None:
    """The customer's domain SPF passed for, if any. Only a server in the
    customer's SPF record gets that."""
    for a in record.spf:
        if a.result == "pass" and a.scope != "helo" and _is_own(_clean(a.domain), own):
            return _clean(a.domain)
    return None


def named_own_bounce(stream: Stream) -> bool:
    """Most of the failing mail came from a server with a confirmed reverse
    name under a bounce address in the customer's domain."""
    own = _clean(stream.domain)
    failing = [r for r in stream.records if not r.dmarc_pass]
    marked = sum(r.count for r in failing if r.ptr and _is_own(_clean(r.envelope_from), own))
    return _most(marked, sum(r.count for r in failing))


def _own_sig_broken(record: Record, own: str) -> bool:
    own_sigs = [a for a in record.dkim if _is_own(_clean(a.domain), own)]
    return bool(own_sigs) and not any(a.result == "pass" for a in own_sigs)


def has_forwarding_evidence(record: Record, domain: str, forwarder: bool = True) -> bool:
    """The receiver said so, the customer's own DKIM signature is there but
    broken, or the mail carries the default signature of the customer's
    Google Workspace. `forwarder`: the sender is of a kind that passes on mail;
    without it a bare local_policy says nothing. Mail that passes SPF for the
    customer's domain came straight from a server in the customer's SPF
    record: a broken signature on it is the customer's own fault."""
    if FORWARD_REASONS.intersection(record.reasons):
        return True
    own = _clean(domain)
    if (_own_sig_broken(record, own) or _default_sig(record, own)) and not _own_spf(record, own):
        return True
    return forwarder and WEAK_FORWARD_REASON in record.reasons


def counts_as_passed_on(kind: str | None, record: Record, domain: str) -> bool:
    """Failing mail from a sender that also passes on mail, with a sign of
    forwarding: the passed-on part, not the sender's own mail failing. The
    ladder and the watch both count with this."""
    return kind in FORWARDER_KINDS and not record.dmarc_pass and has_forwarding_evidence(record, domain)


def dkim_howto(name: str, domain: str) -> str | None:
    """Where to turn on DKIM at the two big mailbox providers."""
    lowered = name.lower()
    if "google" in lowered:
        return (
            f"Turn on DKIM signing for {domain} in Google Workspace "
            "(Admin console: Apps, Google Workspace, Gmail, Authenticate email)."
        )
    if "microsoft" in lowered or "outlook" in lowered:
        return (
            f"Turn on DKIM signing for {domain} in Microsoft 365 "
            "(Defender portal: Email authentication settings, DKIM)."
        )
    return None


def features(stream: Stream, seen_days: int = 0) -> Features:
    """`seen_days`: days the sender was seen in all, when more is remembered
    than the stream holds."""
    own = _clean(stream.domain)
    sender_is_service = stream.sender.key.startswith("svc:") and stream.sender.kind in SERVICE_KINDS
    forwarder = stream.sender.kind in FORWARDER_KINDS
    ips_per_day: dict[date, set[str]] = {}
    n: Counter[str] = Counter()
    per_day: Counter[date] = Counter()
    services: Counter[str] = Counter()
    spf_domains: Counter[str] = Counter()
    strict_spf = False
    fail_ips: Counter[str] = Counter()
    reporters, ips, ip_days = set(), set(), set()

    for r in stream.records:
        c = r.count
        n["volume"] += c
        per_day[r.day] += c
        reporters.add(r.reporter)
        ips.add(r.source_ip)
        ip_days.add((r.source_ip, r.day))
        ips_per_day.setdefault(r.day, set()).add(r.source_ip)
        own_sigs = [a for a in r.dkim if _is_own(_clean(a.domain), own)]
        own_pass = any(a.result == "pass" for a in own_sigs)
        if own_pass:
            n["own_dkim_pass"] += c
        own_spf = _own_spf(r, own)
        if own_spf:
            n["own_spf_pass"] += c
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
        if FORWARD_REASONS.intersection(r.reasons) or (
            WEAK_FORWARD_REASON in r.reasons and (forwarder or (own_sigs and not own_pass))
        ):
            n["fail_reasoned"] += c
        if _default_sig(r, own):
            n["fail_default_sig"] += c
        if "mailing_list" in r.reasons:
            n["fail_mailing_list"] += c
        other = _other_auth(r, own)
        if other:
            n["fail_other_auth"] += c
            service = service_name(stream.sender) if sender_is_service else next(filter(None, map(_service, other)), None)
            if service:
                n["fail_service_auth"] += c
                services[service] += c
        elif not own_pass and not own_spf:
            n["fail_no_auth"] += c
        if own_spf:
            n["fail_spf_unaligned"] += c
            spf_domains[own_spf] += c
            strict_spf = strict_spf or r.policy_aspf == "s"
        own_spf_failed = any(a.result != "pass" and a.scope != "helo" and _is_own(_clean(a.domain), own) for a in r.spf)
        if _is_own(_clean(r.envelope_from), own) or own_spf_failed:
            n["fail_envelope_own"] += c
        if _is_own(_clean(r.ptr), own):
            n["fail_ptr_own"] += c
        if (r.published or "none") == "none":
            n["fail_under_none"] += c
        if r.published == "none" and r.disposition in ("quarantine", "reject"):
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
        fail_default_sig=n["fail_default_sig"],
        fail_under_none=n["fail_under_none"],
        peak_ips=max((len(v) for v in ips_per_day.values()), default=0),
        days_ever=max(len(per_day), seen_days),
        own_spf_pass=n["own_spf_pass"],
        fail_spf_unaligned=n["fail_spf_unaligned"],
        spf_domain=spf_domains.most_common(1)[0][0] if spf_domains else None,
        strict_spf=strict_spf,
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


def _not_aligned(f: Features, domain: str) -> str:
    why = " (the record asks for strict alignment, aspf=s)" if f.strict_spf else ""
    return f"SPF passes for {f.spf_domain} but that does not align with {domain}{why}"


def _fix(stream: Stream, f: Features, sure: bool) -> str:
    domain, name = stream.domain, f.service or service_name(stream.sender)
    unaligned = _most(f.fail_spf_unaligned, f.failing)
    if _most(f.fail_own_dkim, f.failing):
        text = f"The DKIM signature for {domain} fails at {name}: check the key and the selector there."
        return f"{text} {_not_aligned(f, domain)}." if unaligned else text
    if unaligned:
        return f"{_not_aligned(f, domain)}. Have {name} sign with DKIM for {domain}, or use a bounce address that aligns."
    if _most(f.fail_service_auth, f.failing):
        return (
            f"{'In' if sure else 'If you send through'} {name}, turn on DKIM signing for {domain}, "
            f"or use a bounce address in {domain} and add {name}'s servers to SPF."
        )
    if _most(f.fail_envelope_own, f.failing) or _most(f.fail_ptr_own, f.failing):
        where = ", ".join(f.fail_ips) + (" and others" if f.ips > len(f.fail_ips) else "")
        return f"{'Add' if sure else 'If this is your server, add'} {where} to the SPF record of {domain}, or have the server sign with DKIM for {domain}."
    return dkim_howto(name, domain) or f"Have {name} sign with DKIM for {domain}, or add its servers to SPF."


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
    # Mail that passes SPF for the customer's domain came from the customer's own servers.
    direct = f.own_spf_pass >= MIXED_SHARE * f.volume
    if kind in FORWARDER_KINDS and _most(f.dkim_only, f.volume) and f.spf_aligned < MIXED_SHARE * f.volume and f.small_numbers and not direct:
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
    if _most(f.fail_reasoned, f.failing) or _most(f.fail_own_dkim + f.fail_default_sig, f.failing) or kind in FORWARDER_KINDS:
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
    if _most(f.fail_spf_unaligned, f.failing) and not f.fail_reasoned:
        return None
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
    if _most(f.fail_default_sig, f.failing) and forwarder:
        return Judgement(
            Verdict.forwarded,
            _confidence(0.75, f.volume),
            (
                f"{_of(f.fail_default_sig, f.failing)} that failed carried the default signature of your own Google Workspace.",
                f"{name} passed it on: you sent it, and SPF failed on the way.",
                _spread(f),
                *_mixed_note(f),
            ),
        )
    # A forwarder keeps the bounce address. Mail of a server of the customer
    # that does not sign arrives with nothing to check; the signed mail next
    # to it shows what the forwarder does.
    if (
        forwarder
        and f.small_numbers
        and f.days_ever >= MIN_DAYS
        and f.passing >= MIXED_SHARE * f.volume
        and f.dkim_only >= MOSTLY_SHARE * f.passing
        and not f.fail_other_auth
        and _most(f.fail_envelope_own + f.fail_own_dkim, f.failing)
    ):
        return Judgement(
            Verdict.forwarded,
            _confidence(0.55, f.volume),
            (
                f"{_of(f.dkim_only, f.volume)} passed only through your own DKIM signature: {name} passes on mail you sent to its users.",
                f"The {_plural(f.failing, 'message')} that failed came the same way, in small numbers from many addresses, "
                "without a signature that holds: mail of a server of yours that does not sign.",
                _spread(f),
            ),
        )
    if forwarder and _most(f.fail_other_auth, f.failing) and f.small_numbers and f.days_ever >= MIN_DAYS:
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

    if _most(f.fail_spf_unaligned, f.failing):
        signature = (
            f"The DKIM signature for {stream.domain} failed."
            if _most(f.fail_own_dkim, f.failing)
            else f"Not signed with DKIM for {stream.domain}."
        )
        return result(
            0.85,
            f"{_of(f.fail_spf_unaligned, f.failing)} that failed passed SPF for {f.spf_domain}: the server is in your SPF record.",
            f"{_not_aligned(f, stream.domain)}. {signature}",
            _spread(f),
        )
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
    confirmed_server = sender.source != "ip" and f.days_ever >= MIN_DAYS and f.ips <= SERVER_MAX_IPS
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
            f"{_of(f.passing, f.volume)} passed DMARC, so you use {service_name(sender)}.",
            f"The remaining {_plural(f.failing, 'message')} failed: part of what you send there is not set up for {stream.domain}.",
            _spread(f),
        )
    return None


def _forged(stream: Stream, f: Features) -> Judgement | None:
    if f.passing > FORGED_MAX_PASS * f.volume or f.fail_service_auth or f.fail_ptr_own or _most(f.fail_own_dkim, f.failing):
        return None
    if f.fail_default_sig:
        return None
    no_auth = f.fail_no_auth >= NO_AUTH_SHARE * f.failing
    unnamed, access = stream.sender.source == "ip", stream.sender.kind == "ISP"
    if f.fail_under_none:
        # Without receivers blocking it themselves, a new server of the customer looks the same.
        if f.fail_blocked < BLOCKED_SHARE * f.fail_under_none:
            return None
        score, reasons = 2, [f"Receivers already blocked {_of(f.fail_blocked, f.fail_under_none)} by their own choice."]
    elif no_auth and access and f.scattered:
        # Under a strict policy every receiver blocks, so their own choice does
        # not show. One server is never on several home lines at once.
        score, reasons = 2, []
    else:
        return None
    if no_auth:
        score += 2
        reasons.append(f"{_of(f.fail_no_auth, f.failing)} passed no check for any domain.")
    if unnamed:
        score += 2
        reasons.append("The servers have no confirmed name.")
    elif access:
        score += 1
        reasons.append(f"The servers are on an access network ({stream.sender.name}).")
    if f.scattered:
        score += 1
        reasons.append(f"Up to {_plural(f.peak_ips, 'address')} on one day, nearly none seen again: {_plural(f.ips, 'address')} on {_plural(f.days, 'day')}.")
    elif f.burst:
        score += 1
        reasons.append(f"Burst: {_plural(f.volume, 'message')} on {_plural(f.days, 'day')}, {round(f.top_day_share * 100)}% on the busiest day.")
    elif f.steady:
        score -= 1
    if score < FORGED_SCORE:
        return None
    return Judgement(Verdict.forged, _confidence(min(0.95, 0.5 + 0.1 * score), f.volume), tuple(reasons[:4]))


def _pool(stream: Stream, f: Features, review: str | None) -> Judgement:
    """The one-off fragments, judged as one."""
    per_network: dict[str, list[Record]] = {}
    for r in stream.records:
        per_network.setdefault(network_of(r.source_ip), []).append(r)
    networks = len(per_network)
    # Every member is a stray message or two that never came back.
    stray = all(
        sum(r.count for r in rows) <= TRICKLE_MAX_MESSAGES and len({r.day for r in rows}) == 1 for rows in per_network.values()
    )
    blocked = f.fail_blocked > 0 and f.fail_blocked >= BLOCKED_SHARE * f.fail_under_none
    seen = (
        f"{_plural(f.volume, 'message')} from {_plural(networks, 'separate network')}, each seen once or on "
        f"{FRAGMENT_MAX_DAYS} days in a row and never again, none passing a check for {stream.domain}."
    )
    reasons = [seen]
    if blocked:
        reasons.append(f"Receivers already blocked {_of(f.fail_blocked, f.fail_under_none)} by their own choice.")
    if review == "blocked":
        return Judgement(Verdict.forged, 1.0, ("You blocked these senders.", seen))
    if networks >= POOL_MIN_NETWORKS or blocked or stray:
        reasons.append("Real senders come back from the same servers; forgers keep moving.")
        base = 0.95 if blocked else 0.85 if networks >= POOL_MIN_NETWORKS else 0.6
        return Judgement(Verdict.forged, _confidence(base, f.volume), tuple(reasons))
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


def judge(
    stream: Stream, reviews: Mapping[str, str] | None = None, known: Mapping[str, Mapping] | None = None
) -> Judgement:
    """`known`: what is remembered per sender key (see memory.py). Days seen
    before the stream's records count as evidence, so a monthly sender's
    verdict does not change with the days that happen to be in the window."""
    key = stream.sender.key
    remembered = (known or {}).get(key) or {}
    f = features(stream, seen_days=int(remembered.get("days") or 0))
    if f.volume == 0:
        return Judgement(Verdict.unexplained, 0.0, ("No messages.",))
    reviews = reviews or {}
    review = reviews.get(key)
    if review is None and reviews.get(base_key(key)) == "blocked":
        # Blocking a service blocks all of it. Approving it does not approve
        # mail from an account that shows nothing of the customer.
        review = "blocked"
    if key == POOL_KEY:
        return _pool(stream, f, review)
    return (
        _reviewed(stream, f, review)
        or _passing(stream, f)
        or _forwarded(stream, f)
        or _misconfigured(stream, f)
        or _forged(stream, f)
        or _unexplained(stream, f)
    )
