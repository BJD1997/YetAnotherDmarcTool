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
