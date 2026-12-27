"""Pure, DB-free policy-recommendation engine for the DMARC policy-builder
UI — takes already-computed rating/readiness data (from
domain_rating.py) and turns it into one concrete
next-policy recommendation with human-readable reasoning. No queries here;
this is business logic, same category as score.py's compute_rating."""

from app.models.domain import Domain
from app.models.enums import DomainMailProfile
from app.services.dns_checks.dmarc_record import InheritedPolicy
from app.services.rating.domain_rating import READY_TO_ENFORCE_MIN_PASS_PCT, PolicyReadiness
from app.services.rating.score import DomainRating


def build_policy_recommendation(
    *,
    domain: Domain,
    rating: DomainRating,
    total: int,
    readiness: PolicyReadiness,
    inherited: InheritedPolicy | None = None,
) -> dict:
    """DMARCbis-compliant (RFC 9989 Appendix A.6 removes pct= entirely, so
    this never generates or recommends one) — mirrors the two worked
    examples from the product spec almost verbatim: a blocked domain gets
    told exactly which sender/volume is holding it back, a ready domain
    gets told exactly why it's ready. Staged rollout is handled by gating
    the policy MOVE itself on pass-rate + stability + no unreviewed
    senders, rather than by publishing a partial-enforcement percentage —
    the safety net current-generation pct= provided is now this app's own
    report analysis instead.

    Also recommends np= (RFC 9989's new non-existent-subdomain policy,
    distinct from sp= which covers subdomains that exist but lack their
    own DMARC record) — see _recommend_np below for why this is decided
    independently of whether the main policy move itself is blocked."""
    recommendation = _build_base_recommendation(domain=domain, rating=rating, total=total, readiness=readiness)
    recommendation["np"] = _recommend_np(recommendation["policy"])
    _note_inherited(recommendation, inherited)
    return recommendation


_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


def _note_inherited(recommendation: dict, inherited: InheritedPolicy | None) -> None:
    """A domain without a record of its own is already covered by its
    parent's policy. The recommendation still starts from this domain's own
    data (monitor-only while there are no reports, so nothing unexpected
    gets blocked), but says plainly when publishing it lowers what the
    parent gives it today."""
    if inherited is None or inherited.policy is None:
        return
    if _STRENGTH.get(recommendation["policy"], 0) >= _STRENGTH.get(inherited.policy, 0):
        return
    recommendation["reasoning"] += (
        f" Today this domain is covered by {inherited.from_domain}'s {inherited.tag}={inherited.policy}: "
        f"publishing p={recommendation['policy']} lowers that while reports come in. Move back to "
        f"p={inherited.policy} once they look clean."
    )


def _recommend_np(recommended_policy: str) -> str | None:
    """Non-existent subdomains can never have a legitimate sender by
    definition, so hardening them (np=reject) is safe regardless of how
    cautious the main policy rollout is being — recommended as soon as
    quarantine or reject is in play anywhere in the recommendation, not
    gated behind the same pass-rate/blocker checks the main policy is."""
    return "reject" if recommended_policy in ("quarantine", "reject") else None


def _stay(current_policy: str | None) -> str:
    return f"Stay at {f'p={current_policy}' if current_policy else 'monitor-only'} for now."


def _build_base_recommendation(*, domain: Domain, rating: DomainRating, total: int, readiness: PolicyReadiness) -> dict:
    current_policy = readiness.latest_policy

    def result(policy: str, reasoning: str, blocking_reason: str | None = None) -> dict:
        return {"policy": policy, "reasoning": reasoning, "blocked": blocking_reason is not None, "blocking_reason": blocking_reason}

    # Nothing to wait for on a domain without outbound mail: reports will never come.
    if domain.mail_profile != DomainMailProfile.sends_mail:
        label = "receive-only" if domain.mail_profile == DomainMailProfile.receive_only else "not used for mail"
        return result(
            "reject",
            f"This domain is marked {label} — there's no legitimate outbound mail to protect, so lock down to "
            "p=reject now rather than waiting on report data that won't arrive.",
        )

    if rating.insufficient_data:
        return result("none", "No reports yet — start at monitor-only until data arrives.")

    if current_policy == "reject":
        pass_rate_factor = next((f for f in rating.factors if f.factor == "dmarc_pass_rate"), None)
        pass_rate_pct = pass_rate_factor.score_pct if pass_rate_factor is not None else None
        if pass_rate_pct is not None and pass_rate_pct < READY_TO_ENFORCE_MIN_PASS_PCT:
            return result("reject", _failing_reasoning("reject", total, pass_rate_pct), _pass_rate_reason(pass_rate_pct))
        return result("reject", "Already at the strongest policy (p=reject) — nothing further to recommend.")

    if not readiness.eligible:
        return result(current_policy or "none", _stay(current_policy))

    kind = readiness.blocker_kind
    if kind == "unreviewed_sender":
        top = readiness.unreviewed[0]
        extra = f" and {len(readiness.unreviewed) - 1} other unreviewed sender(s)" if len(readiness.unreviewed) > 1 else ""
        return result(
            current_policy or "none",
            _stay(current_policy),
            f'{top["volume"]} messages from an unreviewed sender ("{top["service_label"]}"){extra} — '
            "review or approve them in Sender Inventory before tightening enforcement.",
        )
    if kind == "too_little_data":
        return result(current_policy or "none", f"{_stay(current_policy)} {readiness.blocker}.")
    if kind == "pass_rate":
        pct = readiness.pass_rate_pct or 0
        return result(current_policy or "none", _failing_reasoning(current_policy, total, pct), _pass_rate_reason(pct))
    if kind == "sender_without_pass":
        return result(
            current_policy or "none",
            _stay(current_policy),
            f"{readiness.blocker}. Fix its SPF/DKIM, or block it in Sender Inventory if it isn't yours.",
        )
    if kind == "stability":
        return result(
            "quarantine",
            f"Pass rate looks good ({readiness.pass_rate_pct}%), but p=quarantine has only been stable for "
            f"{readiness.stability_days} day(s) so far — give it a bit longer before moving to p=reject.",
        )
    if not readiness.ready:
        return result(current_policy or "none", _stay(current_policy))

    if readiness.next_rung == "reject":
        return result(
            "reject",
            f"Stable at p=quarantine for {readiness.stability_days} days with a {readiness.pass_rate_pct}% pass rate — "
            "ready to move to p=reject.",
        )
    if readiness.basis == "steady":
        return result(
            "quarantine",
            f"This domain looks ready for p=quarantine. Quiet but steady: {total} messages on {readiness.report_days} "
            f"days from {readiness.reporters} receivers, every sender passes DMARC "
            f"({readiness.pass_rate_pct}% pass rate).",
        )
    return result(
        "quarantine",
        f"This domain looks ready for p=quarantine. DMARC pass rate is {readiness.pass_rate_pct}%, no unreviewed "
        "high-volume senders were seen, and reports are arriving normally.",
    )


def _pass_rate_reason(pass_rate_pct: float) -> str:
    return f"DMARC pass rate is {pass_rate_pct}%, below the {READY_TO_ENFORCE_MIN_PASS_PCT}% bar."


def _failing_reasoning(current_policy: str | None, total: int, pass_rate_pct: float) -> str:
    failed = round(total * (1 - pass_rate_pct / 100))
    fail_pct = round(100 - pass_rate_pct, 1)
    if current_policy in ("quarantine", "reject"):
        # Approving a sender marks it as expected; it doesn't fix its authentication.
        return (
            f"Stay at p={current_policy}. {failed} of {total} messages are failing DMARC ({fail_pct}% fail "
            "rate) — review and fix these senders' authentication. Approving a sender marks it as expected, "
            "it does not fix its SPF/DKIM failures."
        )
    return (
        f"Stay at monitor-only for now. {failed} of {total} messages are failing DMARC ({fail_pct}% fail "
        "rate) — fix or approve the senders responsible before enforcing."
    )
