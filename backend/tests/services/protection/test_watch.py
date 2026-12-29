import sys
import types
from datetime import date, timedelta

import pytest

from app.services.protection.types import Judgement, Record, SenderName, Stream, Verdict
from app.services.protection.watch import should_step_back

STEP = date(2026, 12, 10)


@pytest.fixture(autouse=True)
def naming_by_ip(monkeypatch):
    """The source IP is the sender key here, so these tests don't depend on the name map."""
    stub = types.ModuleType("app.services.protection.naming")
    stub.name_sender = lambda record, own_domain: SenderName(record.source_ip, record.source_ip, None, "ip")
    monkeypatch.setitem(sys.modules, "app.services.protection.naming", stub)


def rec(ip, count=1, passes=True, days_after=1, reasons=(), disposition="none"):
    return Record(
        STEP + timedelta(days=days_after), "google.com", ip, count, "example.nl", None, disposition, passes, False,
        reasons=reasons,
    )


def before(ip, name, verdict):
    stream = Stream("example.nl", SenderName(ip, name, None, "ip"), [rec(ip, 100, days_after=-5)])
    return stream, Judgement(verdict, 0.9, ())


M365 = "192.0.2.1"
BEFORE = [before(M365, "Microsoft 365", Verdict.yours), before("192.0.2.9", "Mailchimp", Verdict.misconfigured)]


def check(records, **kwargs):
    return should_step_back(
        judged_before=BEFORE, records_after=records, domain="example.nl", previous_policy="none", stepped_on=STEP, **kwargs
    )


def test_known_sender_failing_above_the_floor_steps_back():
    d = check([rec(M365, 90), rec(M365, 10, passes=False, disposition="quarantine")])
    assert (d.action, d.policy) == ("step_back", "none")
    assert d.reasons == (
        "Microsoft 365 had 10 of 100 messages fail the check since 2026-12-10; it passed before the change.",
    )


def test_all_is_well():
    assert check([rec(M365, 500)]) is None
    assert check([]) is None


def test_below_the_message_floor():
    assert check([rec(M365, 20), rec(M365, 4, passes=False)]) is None
    assert check([rec(M365, 20), rec(M365, 5, passes=False)]) is not None


def test_below_the_share_floor():
    assert check([rec(M365, 991), rec(M365, 9, passes=False)]) is None
    assert check([rec(M365, 980), rec(M365, 20, passes=False)]) is not None


def test_floors_can_be_set():
    records = [rec(M365, 20), rec(M365, 2, passes=False)]
    assert check(records) is None
    assert check(records, floor_messages=2) is not None
    assert check([rec(M365, 50), rec(M365, 50, passes=False)], floor_share=0.6) is None


def test_new_sender_never_triggers():
    assert check([rec("198.51.100.7", 400, passes=False, disposition="reject")]) is None


def test_sender_that_was_not_yours_never_triggers():
    assert check([rec("192.0.2.9", 400, passes=False, disposition="quarantine")]) is None


def test_approved_real_sender_triggers():
    records = [rec("192.0.2.9", 400, passes=False, disposition="quarantine")]
    d = check(records, reviews={"192.0.2.9": "approved"})
    assert d.action == "step_back"
    assert d.reasons[0].startswith("Mailchimp had 400 of 400 messages")


def test_only_days_from_the_step_on_count():
    assert check([rec(M365, 50, passes=False, days_after=-1)]) is None
    assert check([rec(M365, 50, passes=False, days_after=0)]) is not None


def test_failures_the_receiver_let_through_do_not_count():
    assert check([rec(M365, 50, passes=False, reasons=("forwarded",))]) is None
    assert check([rec(M365, 50, passes=False, reasons=("forwarded",), disposition="reject")]) is not None


def test_every_failing_sender_is_named_largest_first():
    judged_before = BEFORE + [before("192.0.2.5", "Exact Online", Verdict.yours)]
    d = should_step_back(
        judged_before=judged_before,
        records_after=[rec(M365, 6, passes=False), rec("192.0.2.5", 30, passes=False)],
        domain="example.nl",
        previous_policy="quarantine",
        stepped_on=STEP,
    )
    assert d.policy == "quarantine"
    assert [r.split(" had ")[0] for r in d.reasons] == ["Exact Online", "Microsoft 365"]


def test_scattered_pool_never_triggers_a_step_back():
    from app.services.protection.watch import known_senders

    pool = Stream("example.nl", SenderName("pool:unnamed", "Scattered unnamed servers", None, "ip"), [rec("203.0.113.5", 50, passes=False, days_after=-5)])
    for verdict in (Verdict.forged, Verdict.unexplained, Verdict.yours):
        before_step = [*BEFORE, (pool, Judgement(verdict, 0.9, ()))]
        assert "pool:unnamed" not in known_senders(before_step, {"pool:unnamed": "approved"})
        after = [rec(M365, 100), rec("203.0.113.5", 80, passes=False, disposition="reject"), rec("198.51.100.4", 30, passes=False, disposition="reject")]
        assert should_step_back(
            judged_before=before_step, records_after=after, domain="example.nl", previous_policy="none", stepped_on=STEP
        ) is None


# --- round 3: latest days, what failed before, passed-on mail


def test_break_long_after_the_step_shows_on_its_second_day():
    """6% starts to fail after 80 clean days: not diluted by the clean mail."""
    clean = [rec(M365, 70, days_after=n) for n in range(80)]
    leak = [rec(M365, 4, passes=False, disposition="reject", days_after=n) for n in (80, 81)]
    assert check(clean + leak[:1]) is None  # 4 messages: under the floor
    d = check(clean + [rec(M365, 70, days_after=80), rec(M365, 70, days_after=81)] + leak)
    assert d.reasons == (
        f"Microsoft 365 had 8 of 148 messages fail the check since {(STEP + timedelta(days=80)).isoformat()}; "
        "it passed before the change.",
    )


def test_one_stray_failure_a_week_never_adds_up_over_the_latest_days():
    rows = [rec(M365, 300, days_after=n) for n in range(60)]
    rows += [rec(M365, 1, passes=False, disposition="reject", days_after=n) for n in range(0, 60, 7)]
    assert check(rows) is None


def test_what_failed_before_the_step_is_not_held_against_it():
    stream, judgement = before(M365, "Microsoft 365", Verdict.yours)
    stream.records.append(rec(M365, 5, passes=False, days_after=-5))  # 5 of 105 failed before
    same = [rec(M365, 200), rec(M365, 10, passes=False, disposition="quarantine")]
    kwargs = dict(domain="example.nl", previous_policy="none", stepped_on=STEP)
    assert should_step_back(judged_before=[(stream, judgement)], records_after=same, **kwargs) is None
    worse = [rec(M365, 200), rec(M365, 40, passes=False, disposition="quarantine")]
    # A sender that failed now and then before is judged on three report days.
    assert should_step_back(judged_before=[(stream, judgement)], records_after=worse, **kwargs) is None
    worse += [rec(M365, 80, days_after=2), rec(M365, 80, days_after=3)]
    d = should_step_back(judged_before=[(stream, judgement)], records_after=worse, **kwargs)
    assert d.reasons == ("Microsoft 365 had 40 of 400 messages fail the check since 2026-12-10; 5% failed before.",)


def test_rows_before_the_step_give_the_share_that_failed_before():
    from app.services.protection.watch import should_step_back_for_keys

    kwargs = dict(known={M365: "Microsoft 365"}, domain="example.nl", previous_policy="none", stepped_on=STEP)
    earlier = [rec(M365, 95, days_after=-3), rec(M365, 5, passes=False, days_after=-3)]
    after = [rec(M365, 190), rec(M365, 10, passes=False, disposition="quarantine")]
    assert should_step_back_for_keys(records_after=after, **kwargs) is not None
    assert should_step_back_for_keys(records_after=earlier + after, **kwargs) is None
    assert should_step_back_for_keys(records_after=after, baseline={M365: 0.05}, **kwargs) is None
    # Older than the days that count as before.
    old = [rec(M365, 5, passes=False, days_after=-40)]
    assert should_step_back_for_keys(records_after=old + after, **kwargs) is not None


def test_step_back_can_go_to_the_policy_before_the_first_step():
    d = check([rec(M365, 50, passes=False, disposition="reject")], origin_policy="none")
    assert d.policy == "none"
    d = should_step_back(
        judged_before=BEFORE, records_after=[rec(M365, 50, passes=False)], domain="example.nl",
        previous_policy="quarantine", stepped_on=STEP,
    )
    assert d.policy == "quarantine"


def test_mail_a_mailbox_provider_passed_on_is_not_the_sender_failing(monkeypatch):
    """The ladder leaves it out of the real hits; the watch must too, or the
    domain steps up and back forever."""
    from app.services.protection.types import DkimAuth

    stub = types.ModuleType("app.services.protection.naming")
    stub.name_sender = lambda record, own_domain: SenderName(record.source_ip, record.source_ip, "Email Provider", "ptr")
    monkeypatch.setitem(sys.modules, "app.services.protection.naming", stub)

    def copy(count, dkim):
        return Record(STEP + timedelta(days=1), "google.com", M365, count, "example.nl", "example.nl", "quarantine", False, False, dkim=dkim)

    broken = (DkimAuth("example.nl", "s1", "fail"),)
    assert check([rec(M365, 100), copy(30, broken)]) is None
    # Without any sign of forwarding it is the sender itself.
    assert check([rec(M365, 100), copy(30, ())]) is not None


def test_failing_known_takes_streams():
    from app.services.protection.watch import failing_known

    stream = Stream("example.nl", SenderName("k", "Shop", None, "spf"), [rec("x", 20), rec("x", 6, passes=False)])
    (f,) = failing_known(known={"k": "Shop"}, records=(), domain="example.nl", since=STEP, streams=[stream])
    assert (f.key, f.blocked, f.total, f.before) == ("k", 6, 26, 0.0)
    assert failing_known(known={"other": "X"}, records=(), domain="example.nl", since=STEP, streams=[stream]) == []


# --- senders that fail a little


def days(ip, per_day, failing, first=1, last=3, **kw):
    out = []
    for n in range(first, last + 1):
        out += [rec(ip, per_day - failing, days_after=n), rec(ip, failing, passes=False, days_after=n, **kw)]
    return out


def test_a_low_rate_takes_one_step_down_a_break_goes_all_the_way():
    low = days(M365, 100, 3)  # 9 of 300
    d = check(low, origin_policy="none", current_policy="reject")
    assert (d.action, d.policy) == ("step_back", "quarantine")
    assert check(low, origin_policy="none", current_policy="quarantine").policy == "none"
    assert check(low, origin_policy="quarantine", current_policy="reject").policy == "quarantine"
    broken = days(M365, 100, 60)
    assert check(broken, origin_policy="none", current_policy="reject").policy == "none"
    # Without the policy in place: the step of this watch, as before.
    assert check(low, origin_policy="none").policy == "none"


def test_a_low_rate_is_not_added_up_over_months():
    # One failure in 50 every ten days: 2%, and 5 failures only after 50 days.
    trickle = [r for n in range(1, 200, 10) for r in (rec(M365, 49, days_after=n), rec(M365, 1, passes=False, days_after=n))]
    assert check(trickle) is None
    # The same share in one month is seen.
    assert check(days(M365, 50, 1, last=10)) is not None


def test_no_worse_than_the_worst_week_before_is_not_news():
    stream = Stream("example.nl", SenderName(M365, "Microsoft 365", None, "ip"), [])
    for n in range(-60, 0):
        stream.records.append(rec(M365, 100, days_after=n))
        if n % 5 == 0:
            stream.records.append(rec(M365, 12, passes=False, days_after=n))
    judged = [(stream, Judgement(Verdict.yours, 0.9, ()))]
    kwargs = dict(judged_before=judged, domain="example.nl", previous_policy="none", stepped_on=STEP)
    same = [r for n in range(0, 30) for r in ([rec(M365, 100, days_after=n)] + ([rec(M365, 12, passes=False, days_after=n)] if n % 5 == 0 else []))]
    assert should_step_back(records_after=same, **kwargs) is None
    worse = same + [rec(M365, 30, passes=False, days_after=n) for n in (27, 28, 29)]
    assert should_step_back(records_after=worse, **kwargs) is not None


def test_baseline_is_the_share_that_fails_while_the_sender_works():
    from app.services.protection.watch import baseline_of

    def stream(rows):
        return Stream("example.nl", SenderName(M365, "Microsoft 365", None, "ip"), rows), Judgement(Verdict.yours, 0.9, ())

    # A few percent over the whole time, however clean the last weeks were.
    low = [rec(M365, 100, days_after=n) for n in range(-80, 0)] + [rec(M365, 240, passes=False, days_after=-70)]
    assert round(baseline_of([stream(low)], STEP)[M365], 3) == 0.029
    # A break that was fixed counts from the fix on.
    fixed = [rec(M365, 10, passes=False, days_after=n) for n in range(-80, -40)] + [rec(M365, 10, days_after=n) for n in range(-40, 0)]
    assert baseline_of([stream(fixed)], STEP)[M365] == 0.0
    # Not seen in the month before the step: it was not being hit then.
    gone = [rec(M365, 13, passes=False, days_after=-50)]
    assert baseline_of([stream(gone)], STEP)[M365] == 0.0
    still = [rec(M365, 13, passes=False, days_after=n) for n in (-50, -20, -3)]
    assert baseline_of([stream(still)], STEP)[M365] == 1.0


def test_subdomain_mail_under_sp_none_is_not_blocked():
    from dataclasses import replace

    from app.services.protection.watch import is_blocked

    row = replace(rec(M365, 5, passes=False), header_from="news.example.nl", subdomain=True, policy_sp="none")
    assert not is_blocked(row)
    assert is_blocked(replace(row, policy_sp=None))
    assert is_blocked(replace(row, disposition="quarantine"))


def test_a_break_after_clean_weeks_is_seen_as_a_break():
    # 14 clean days since the step, then everything fails: 2% since the step, 100% on the last day.
    rows = [rec(M365, 50, days_after=n) for n in range(0, 14)] + [rec(M365, 15, passes=False, days_after=14)]
    d = check(rows, origin_policy="none", current_policy="reject")
    assert d.policy == "none"
    assert d.reasons == ("Microsoft 365 had 15 of 15 messages fail the check since 2026-12-24; it passed before the change.",)
