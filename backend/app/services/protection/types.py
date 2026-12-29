"""Shared types of the protection engine. No database, no network: every
function in this package works on these values, so the same code runs in
the app, in the day-by-day replay and in tests."""

import enum
from dataclasses import dataclass, field
from datetime import date


class Verdict(str, enum.Enum):
    yours = "yours"  # real mail that passes DMARC
    misconfigured = "misconfigured"  # real mail that is set up wrong
    forwarded = "forwarded"  # real mail passed on by a forwarder or mailing list
    forged = "forged"  # likely forgery
    unexplained = "unexplained"  # not enough to tell; blocks every step up


# Verdicts that count as a known real sender.
REAL = frozenset({Verdict.yours, Verdict.misconfigured})


@dataclass(frozen=True)
class DkimAuth:
    domain: str
    selector: str | None
    result: str  # pass, fail, none, neutral, policy, temperror, permerror


@dataclass(frozen=True)
class SpfAuth:
    domain: str
    scope: str | None  # mfrom or helo
    result: str  # pass, fail, softfail, neutral, none, temperror, permerror


@dataclass(frozen=True)
class Record:
    """One row of an aggregate report."""

    day: date  # start of the report period, UTC
    reporter: str  # org_name of the receiver that sent the report
    source_ip: str
    count: int
    header_from: str
    envelope_from: str | None
    disposition: str  # what the receiver did: none, quarantine, reject
    dkim_aligned: bool  # policy_evaluated dkim == pass
    spf_aligned: bool  # policy_evaluated spf == pass
    dkim: tuple[DkimAuth, ...] = ()
    spf: tuple[SpfAuth, ...] = ()
    # Receiver's override reasons: forwarded, mailing_list, trusted_forwarder,
    # local_policy, sampled_out, other.
    reasons: tuple[str, ...] = ()
    policy_p: str | None = None  # published policy at report time
    ptr: str | None = None  # forward-confirmed reverse name of source_ip, if known
    policy_sp: str | None = None  # published sp=, if any
    policy_adkim: str | None = None  # published alignment: r or s
    policy_aspf: str | None = None
    # header_from is a subdomain of the domain the policy was published for:
    # sp= applies, when set.
    subdomain: bool = False

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_aligned or self.spf_aligned

    @property
    def published(self) -> str | None:
        """The published policy that covers this row."""
        if self.subdomain and self.policy_sp:
            return self.policy_sp
        return self.policy_p


@dataclass(frozen=True)
class SenderName:
    key: str  # stable id of the sender, e.g. "sendgrid.net" or "ip:203.0.113.0/24"
    name: str  # shown to people, e.g. "SendGrid"
    kind: str | None  # type from the name map, e.g. "Marketing", "ISP", "Email Provider"
    source: str  # what named it: ptr, spf, dkim, pattern, ip


@dataclass
class Stream:
    """All mail of one domain that comes from one sender."""

    domain: str
    sender: SenderName
    records: list[Record] = field(default_factory=list)

    @property
    def volume(self) -> int:
        return sum(r.count for r in self.records)


@dataclass(frozen=True)
class Judgement:
    verdict: Verdict
    confidence: float  # 0..1
    reasons: tuple[str, ...]  # short plain sentences, shown to people
    fix: str | None = None  # for misconfigured: what to change, in one sentence


@dataclass(frozen=True)
class DayHit:
    day: date
    sender_key: str
    verdict: Verdict
    messages: int  # messages the policy would have quarantined or rejected


@dataclass(frozen=True)
class Simulation:
    policy: str  # quarantine or reject
    hits: tuple[DayHit, ...]

    def real_hit(self) -> int:
        """Messages of known real senders the policy would have hit."""
        return sum(h.messages for h in self.hits if h.verdict in REAL)

    def forged_blocked(self) -> int:
        return sum(h.messages for h in self.hits if h.verdict == Verdict.forged)


@dataclass(frozen=True)
class Decision:
    action: str  # hold, step_up, step_back
    policy: str  # the policy the domain should have after this decision
    reasons: tuple[str, ...]
    # Messages of real senders a month the next policy is expected to hit.
    expected_loss: float | None = None
    loss_senders: tuple[str, ...] = ()  # their names, largest first
