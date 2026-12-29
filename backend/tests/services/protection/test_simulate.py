from datetime import date

import pytest

from app.services.protection.simulate import simulate, summary
from app.services.protection.types import DayHit, DkimAuth, Judgement, Record, SenderName, Stream, Verdict

D1 = date(2026, 12, 1)
D2 = date(2026, 12, 2)


def rec(day=D1, count=1, passes=False, reasons=(), disposition="none"):
    return Record(day, "google.com", "192.0.2.1", count, "example.nl", None, disposition, passes, False, reasons=reasons)


def judged(key, verdict, records):
    stream = Stream("example.nl", SenderName(key, key.title(), None, "spf"), list(records))
    return stream, Judgement(verdict, 0.9, ())


def test_failing_mail_is_hit_passing_mail_is_not():
    sim = simulate([judged("a", Verdict.misconfigured, [rec(count=7), rec(count=100, passes=True)])], "quarantine")
    assert sim.hits == (DayHit(D1, "a", Verdict.misconfigured, 7),)


@pytest.mark.parametrize("reason", ["forwarded", "mailing_list", "trusted_forwarder", "local_policy"])
def test_override_reason_spares(reason):
    sim = simulate([judged("a", Verdict.forwarded, [rec(count=4, reasons=(reason,))])], "reject")
    assert sim.hits == ()


@pytest.mark.parametrize("reason", ["sampled_out", "other"])
def test_other_reasons_do_not_spare(reason):
    sim = simulate([judged("a", Verdict.forwarded, [rec(count=4, reasons=(reason,))])], "reject")
    assert sim.hits == (DayHit(D1, "a", Verdict.forwarded, 4),)


def test_counted_per_day_and_per_stream():
    sim = simulate(
        [
            judged("a", Verdict.forged, [rec(D1, 2), rec(D1, 3), rec(D2, 5)]),
            judged("b", Verdict.yours, [rec(D2, 1)]),
        ],
        "reject",
    )
    assert sim.hits == (
        DayHit(D1, "a", Verdict.forged, 5),
        DayHit(D2, "a", Verdict.forged, 5),
        DayHit(D2, "b", Verdict.yours, 1),
    )
    assert sim.real_hit() == 1
    assert sim.forged_blocked() == 10


def test_unknown_policy_is_refused():
    with pytest.raises(ValueError):
        simulate([], "none")


def test_summary_totals_and_days():
    sim = simulate(
        [
            judged("a", Verdict.forged, [rec(D1, 2), rec(D2, 5)]),
            judged("b", Verdict.yours, [rec(D2, 1)]),
            judged("c", Verdict.misconfigured, [rec(D2, 3)]),
            judged("d", Verdict.forwarded, [rec(D1, 4)]),
            judged("e", Verdict.unexplained, [rec(D1, 6)]),
        ],
        "quarantine",
    )
    assert summary(sim) == {
        "policy": "quarantine",
        "real_hit": 4,
        "forwarded_hit": 4,
        "forged_blocked": 7,
        "unexplained_hit": 6,
        "by_day": [
            {"day": "2026-12-01", "real": 0, "forwarded": 4, "forged": 2, "unexplained": 6},
            {"day": "2026-12-02", "real": 4, "forwarded": 0, "forged": 5, "unexplained": 0},
        ],
    }


def test_summary_of_nothing():
    assert summary(simulate([], "reject")) == {
        "policy": "reject",
        "real_hit": 0,
        "forwarded_hit": 0,
        "forged_blocked": 0,
        "unexplained_hit": 0,
        "by_day": [],
    }


def mixed(verdict, kind, dkim_result="fail", dkim_domain="example.nl"):
    broken = Record(D1, "google.com", "192.0.2.1", 3, "example.nl", None, "none", False, False,
                    dkim=(DkimAuth(dkim_domain, "s1", dkim_result),))
    stream = Stream("example.nl", SenderName("m365", "Microsoft 365", kind, "ptr"), [rec(count=50, passes=True), rec(count=2), broken])
    return stream, Judgement(verdict, 0.9, ())


def test_passed_on_mail_in_a_providers_own_stream_counts_as_forwarded():
    sim = simulate([mixed(Verdict.yours, "Email Provider")], "quarantine")
    assert sim.hits == (DayHit(D1, "m365", Verdict.forwarded, 3), DayHit(D1, "m365", Verdict.yours, 2))
    assert sim.real_hit() == 2
    assert summary(sim)["forwarded_hit"] == 3


def test_broken_signature_at_a_sending_service_stays_real():
    """Forwarded mail comes from the forwarder's servers; here the service itself breaks the signature."""
    sim = simulate([mixed(Verdict.yours, "Marketing")], "quarantine")
    assert sim.real_hit() == 5


def test_only_yours_streams_are_split():
    assert simulate([mixed(Verdict.misconfigured, "Email Provider")], "quarantine").real_hit() == 5
    assert simulate([mixed(Verdict.unexplained, "Email Provider")], "quarantine").hits == (DayHit(D1, "m365", Verdict.unexplained, 5),)


def test_somebody_elses_broken_signature_is_no_forwarding_evidence():
    assert simulate([mixed(Verdict.yours, "Email Provider", dkim_domain="other.example")], "quarantine").real_hit() == 5


def test_sp_decides_for_subdomain_mail():
    from dataclasses import replace

    sub = replace(rec(count=3), header_from="news.example.nl", subdomain=True, policy_sp="none")
    assert simulate([judged("a", Verdict.misconfigured, [sub, rec(count=2)])], "reject").hits == (
        DayHit(D1, "a", Verdict.misconfigured, 2),
    )
    # sp=reject hits whatever p= is tried; without sp= the tried policy applies.
    strict = replace(sub, policy_sp="reject")
    assert simulate([judged("a", Verdict.misconfigured, [strict])], "quarantine").hits[0].messages == 3
    plain = replace(sub, policy_sp=None)
    assert simulate([judged("a", Verdict.misconfigured, [plain])], "quarantine").hits[0].messages == 3
