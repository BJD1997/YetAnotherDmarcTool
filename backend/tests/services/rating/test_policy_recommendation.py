from app.models.domain import Domain
from app.models.enums import DomainMailProfile
from app.services.dns_checks.dmarc_record import InheritedPolicy
from app.services.rating.domain_rating import PolicyReadiness
from app.services.rating.policy_recommendation import build_policy_recommendation
from app.services.rating.score import DomainRating, RatingFactor


def _domain(mail_profile=DomainMailProfile.sends_mail) -> Domain:
    return Domain(name="example.com", mail_profile=mail_profile)


def _rating(insufficient_data=False, pass_rate_pct=None) -> DomainRating:
    factors = []
    if pass_rate_pct is not None:
        factors.append(RatingFactor(factor="dmarc_pass_rate", weight=40, score_pct=pass_rate_pct, detail=""))
    return DomainRating(score=None, grade=None, insufficient_data=insufficient_data, factors=factors)


_NEXT = {"none": "quarantine", "quarantine": "reject"}


def _readiness(latest_policy=None, **kwargs) -> PolicyReadiness:
    return PolicyReadiness(
        eligible=latest_policy in _NEXT,
        ready=kwargs.pop("ready", False),
        latest_policy=latest_policy,
        next_rung=_NEXT.get(latest_policy),
        pass_rate_pct=kwargs.pop("pass_rate_pct", None),
        total_volume=kwargs.pop("total_volume", 0),
        **kwargs,
    )


def _rec(readiness, rating=None, total=0, domain=None, inherited=None):
    return build_policy_recommendation(
        domain=domain or _domain(), rating=rating or _rating(), total=total, readiness=readiness, inherited=inherited
    )


def test_receive_only_domain_recommends_reject_regardless_of_data():
    rec = _rec(_readiness(), _rating(insufficient_data=True), domain=_domain(DomainMailProfile.receive_only))
    assert rec["policy"] == "reject"
    assert rec["blocked"] is False
    assert rec["np"] == "reject"


def test_parked_domain_recommends_reject():
    rec = _rec(_readiness(), _rating(insufficient_data=True), domain=_domain(DomainMailProfile.parked))
    assert rec["policy"] == "reject"
    assert "not used for mail" in rec["reasoning"]


def test_insufficient_data_recommends_monitor_only():
    rec = _rec(_readiness(), _rating(insufficient_data=True))
    assert rec["policy"] == "none"
    assert rec["blocked"] is False
    assert rec["np"] is None


def test_unreviewed_senders_name_the_top_one_and_stay_put():
    unreviewed = [
        {"service_label": "shadow-it.example", "volume": 500},
        {"service_label": "small-sender.example", "volume": 60},
    ]
    readiness = _readiness("none", pass_rate_pct=99.0, blocker_kind="unreviewed_sender", unreviewed=unreviewed)
    rec = _rec(readiness, _rating(pass_rate_pct=99.0), total=1000)
    assert rec["blocked"] is True
    assert "shadow-it.example" in rec["blocking_reason"]
    assert "1 other unreviewed sender" in rec["blocking_reason"]
    assert rec["policy"] == "none"


def test_low_pass_rate_blocks_with_fail_count_in_reasoning():
    readiness = _readiness("none", pass_rate_pct=80.0, blocker_kind="pass_rate")
    rec = _rec(readiness, _rating(pass_rate_pct=80.0), total=100)
    assert rec["blocked"] is True
    assert "20 of 100 messages" in rec["reasoning"]
    assert rec["policy"] == "none"
    assert "before enforcing" in rec["reasoning"]


def test_low_pass_rate_at_reject_does_not_say_before_enforcing():
    rec = _rec(_readiness("reject"), _rating(pass_rate_pct=80.0), total=100)
    assert rec["blocked"] is True
    assert rec["policy"] == "reject"
    assert "Stay at p=reject" in rec["reasoning"]
    assert "before enforcing" not in rec["reasoning"]
    assert "does not fix" in rec["reasoning"]


def test_low_pass_rate_at_quarantine_does_not_say_before_enforcing():
    readiness = _readiness("quarantine", pass_rate_pct=80.0, blocker_kind="pass_rate")
    rec = _rec(readiness, _rating(pass_rate_pct=80.0), total=100)
    assert rec["blocked"] is True
    assert rec["policy"] == "quarantine"
    assert "Stay at p=quarantine" in rec["reasoning"]
    assert "before enforcing" not in rec["reasoning"]


def test_ready_domain_at_none_recommends_quarantine():
    readiness = _readiness("none", ready=True, pass_rate_pct=99.5, basis="volume")
    rec = _rec(readiness, _rating(pass_rate_pct=99.5), total=1000)
    assert rec["policy"] == "quarantine"
    assert rec["blocked"] is False
    assert rec["np"] == "reject"


def test_quiet_steady_domain_says_why_it_is_ready():
    readiness = _readiness(
        "none", ready=True, pass_rate_pct=100.0, basis="steady", report_days=9, reporters=2, total_volume=14
    )
    rec = _rec(readiness, _rating(pass_rate_pct=100.0), total=14)
    assert rec["policy"] == "quarantine"
    assert "Quiet but steady: 14 messages on 9 days from 2 receivers" in rec["reasoning"]


def test_sender_without_a_pass_blocks_a_quiet_domain():
    readiness = _readiness(
        "none", pass_rate_pct=98.2, basis="steady", blocker_kind="sender_without_pass",
        blocker='Sender "printer.example" has no messages passing DMARC',
    )
    rec = _rec(readiness, _rating(pass_rate_pct=98.2), total=57)
    assert rec["policy"] == "none"
    assert rec["blocked"] is True
    assert rec["blocking_reason"].startswith('Sender "printer.example" has no messages passing DMARC.')


def test_quarantine_not_yet_stable_stays_at_quarantine():
    readiness = _readiness("quarantine", pass_rate_pct=99.5, blocker_kind="stability", stability_days=5)
    rec = _rec(readiness, _rating(pass_rate_pct=99.5), total=1000)
    assert rec["policy"] == "quarantine"
    assert "5 day(s)" in rec["reasoning"]


def test_quarantine_stable_long_enough_recommends_reject():
    readiness = _readiness("quarantine", ready=True, pass_rate_pct=99.5, basis="volume", stability_days=14)
    rec = _rec(readiness, _rating(pass_rate_pct=99.5), total=1000)
    assert rec["policy"] == "reject"
    assert rec["blocked"] is False


def test_already_at_reject_has_nothing_further_to_recommend():
    rec = _rec(_readiness("reject"), _rating(pass_rate_pct=99.9), total=1000)
    assert rec["policy"] == "reject"
    assert "nothing further" in rec["reasoning"]
    assert rec["np"] == "reject"


def test_monitor_only_says_it_lowers_what_the_parent_gives_today():
    inherited = InheritedPolicy(from_domain="example.com", policy="reject", tag="p", rua=[])
    rec = _rec(_readiness(), _rating(insufficient_data=True), inherited=inherited)
    assert rec["policy"] == "none"
    assert "covered by example.com's p=reject" in rec["reasoning"]
    assert "Move back to p=reject" in rec["reasoning"]


def test_no_note_when_the_recommendation_is_as_strong_as_the_parent():
    inherited = InheritedPolicy(from_domain="example.com", policy="none", tag="p", rua=[])
    rec = _rec(_readiness(), _rating(insufficient_data=True), inherited=inherited)
    assert "covered by" not in rec["reasoning"]


def test_too_little_data_keeps_the_current_policy_like_the_fixes_list():
    readiness = _readiness(
        "none", pass_rate_pct=100.0, total_volume=1, blocker_kind="too_little_data",
        blocker="1 of 50 messages in the last 90 days, or for a quiet domain: 1 of 10 messages",
    )
    result = _rec(readiness, _rating(pass_rate_pct=100.0), total=1)

    assert result["policy"] == "none"
    assert result["np"] is None
    assert result["reasoning"] == (
        "Stay at p=none for now. 1 of 50 messages in the last 90 days, or for a quiet domain: 1 of 10 messages."
    )
