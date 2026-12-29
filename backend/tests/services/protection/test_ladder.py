from datetime import date, timedelta

from app.services.protection.ladder import MAX_SENDERS_NAMED, decide, held_since
from app.services.protection.types import Judgement, Record, SenderName, Stream, Verdict
from app.services.rating.thresholds import POLICY_STABILITY_MIN_DAYS

TODAY = date(2026, 12, 20)
LONG_AGO = TODAY - timedelta(days=60)


def rec(days_ago=1, count=1, dkim=True, spf=False, reasons=(), reporter="google.com", policy_p=None):
    return Record(
        TODAY - timedelta(days=days_ago), reporter, "192.0.2.1", count, "example.nl", None, "none", dkim, spf,
        reasons=reasons, policy_p=policy_p,
    )


def fail(days_ago=1, count=1, reasons=()):
    return rec(days_ago, count, dkim=False, reasons=reasons)


def judged(name, verdict, records, kind=None, fix=None):
    stream = Stream("example.nl", SenderName(name.lower(), name, kind, "spf"), list(records))
    return stream, Judgement(verdict, 0.9, (), fix)


def healthy(count=200):
    return judged("Microsoft 365", Verdict.yours, [rec(count=count)])


def run(streams, policy="none", since=LONG_AGO, **kwargs):
    return decide(current_policy=policy, judged=streams, today=TODAY, policy_since=since, **kwargs)


def test_steps_up_from_none_to_quarantine():
    d = run([healthy(), judged("203.0.113.0/24", Verdict.forged, [fail(count=30)])])
    assert (d.action, d.policy) == ("step_up", "quarantine")
    assert "1 sender with 200 messages" in d.reasons[0]
    assert "30 likely forged messages would be blocked" in d.reasons[1]


def test_one_step_at_a_time():
    assert run([healthy()], policy="none").policy == "quarantine"
    assert run([healthy()], policy=None).policy == "quarantine"


def test_steps_up_from_quarantine_to_reject():
    d = run([healthy()], policy="quarantine")
    assert (d.action, d.policy) == ("step_up", "reject")


def test_reject_is_the_end():
    d = run([healthy()], policy="reject")
    assert (d.action, d.policy) == ("hold", "reject")


def test_unknown_policy_holds():
    d = run([healthy()], policy="monitor")
    assert (d.action, d.policy) == ("hold", "monitor")


def test_unexplained_sender_holds():
    d = run([healthy(), judged("Vps.example", Verdict.unexplained, [fail(count=12)])])
    assert (d.action, d.policy) == ("hold", "none")
    assert d.reasons == ("Vps.example sent 12 messages and it is not clear whose mail this is; approve or block it first.",)


def test_unexplained_sender_holds_even_when_it_passes():
    d = run([healthy(), judged("Vps.example", Verdict.unexplained, [rec(count=1)])])
    assert d.action == "hold"
    assert "Vps.example sent 1 message and" in d.reasons[0]


def test_misconfigured_sender_holds_with_its_fix():
    fix = "Add Mailchimp's DKIM records for example.nl."
    d = run([healthy(), judged("Mailchimp", Verdict.misconfigured, [fail(count=212)], fix=fix)])
    assert (d.action, d.policy) == ("hold", "none")
    assert d.reasons == (f"Mailchimp sent 212 messages that would be blocked; fix its setup first. {fix}",)


def test_known_sender_with_failures_holds():
    streams = [judged("Microsoft 365", Verdict.yours, [rec(count=998), fail(days_ago=3, count=2)])]
    d = run(streams)
    assert d.action == "hold"
    assert d.reasons == (
        "Microsoft 365 is a known sender, but 2 of its 1,000 messages failed the check and would be blocked "
        "(last on 2026-12-17).",
    )


def test_spared_failures_of_a_real_sender_do_not_hold():
    streams = [judged("Microsoft 365", Verdict.yours, [rec(count=200), fail(count=2, reasons=("local_policy",))])]
    assert run(streams).action == "step_up"


def test_forged_mail_never_holds():
    d = run([healthy(), judged("203.0.113.0/24", Verdict.forged, [fail(count=5000)])])
    assert d.action == "step_up"


def test_forwarded_hits_do_not_hold_quarantine():
    d = run([healthy(), judged("Gmail", Verdict.forwarded, [fail(count=9)])])
    assert (d.action, d.policy) == ("step_up", "quarantine")


def test_failures_outside_the_window_do_not_count():
    streams = [judged("Microsoft 365", Verdict.yours, [rec(count=200), fail(days_ago=30, count=9)])]
    assert run(streams).action == "hold"
    assert run(streams, window_days=30).action == "step_up"
    assert run(streams, window_days=31).action == "hold"


def test_unexplained_sender_outside_the_window_does_not_count():
    old = judged("Vps.example", Verdict.unexplained, [fail(days_ago=120, count=40)])
    assert run([healthy(), old]).action == "step_up"


def test_records_after_today_do_not_count():
    streams = [judged("Microsoft 365", Verdict.yours, [rec(count=200), fail(days_ago=-1, count=9)])]
    assert run(streams).action == "step_up"


def test_too_little_mail_holds():
    d = run([healthy(count=20)])
    assert d.action == "hold"
    assert d.reasons[0].startswith("Too little mail to decide: 20 of 50 messages in the last 90 days.")
    assert "this one has 20 on 1 day from 1 receiver" in d.reasons[0]


def test_min_messages_can_be_lowered():
    assert run([healthy(count=20)], min_messages=20).action == "step_up"


def test_forged_mail_is_not_enough_data():
    d = run([judged("203.0.113.0/24", Verdict.forged, [fail(count=5000)])])
    assert d.reasons == ("No mail of real senders in the reports of the last 90 days.",)


def test_no_reports_holds():
    d = run([])
    assert (d.action, d.policy) == ("hold", "none")


def test_quiet_but_steady_domain_steps_up():
    records = [rec(days_ago=n, count=2, reporter="google.com" if n % 2 else "microsoft.com") for n in range(1, 8)]
    assert run([judged("Microsoft 365", Verdict.yours, records)]).action == "step_up"


def test_quiet_domain_with_one_receiver_holds():
    records = [rec(days_ago=n, count=2) for n in range(1, 8)]
    d = run([judged("Microsoft 365", Verdict.yours, records)])
    assert d.action == "hold"
    assert "14 on 7 days from 1 receiver" in d.reasons[0]


def test_policy_must_be_held_for_14_days():
    since = TODAY - timedelta(days=POLICY_STABILITY_MIN_DAYS - 1)
    d = run([healthy()], policy="quarantine", since=since)
    assert (d.action, d.policy) == ("hold", "quarantine")
    assert d.reasons == ("p=quarantine has been in place for 13 of 14 days.",)

    since = TODAY - timedelta(days=POLICY_STABILITY_MIN_DAYS)
    assert run([healthy()], policy="quarantine", since=since).action == "step_up"


def test_14_days_also_apply_at_none():
    d = run([healthy()], policy="none", since=TODAY - timedelta(days=3))
    assert d.reasons == ("p=none has been in place for 3 of 14 days.",)


def test_unknown_start_falls_back_to_the_policy_in_the_reports():
    recent = [rec(days_ago=n, count=20, policy_p="quarantine") for n in range(1, 6)]
    before = [rec(days_ago=n, count=20, policy_p="none") for n in range(6, 30)]
    d = run([judged("Microsoft 365", Verdict.yours, recent + before)], policy="quarantine", since=None)
    assert d.reasons == ("p=quarantine has been in place for 5 of 14 days.",)

    steady = [rec(days_ago=n, count=20, policy_p="quarantine") for n in range(1, 30)]
    assert run([judged("Microsoft 365", Verdict.yours, steady)], policy="quarantine", since=None).action == "step_up"


def test_unknown_start_without_reports_holds():
    d = run([], policy="quarantine", since=None)
    assert "It is not known since when p=quarantine is in place" in d.reasons[-1]


def test_held_since_stops_at_a_day_with_another_policy():
    stream = judged("A", Verdict.yours, [rec(1, policy_p="none"), rec(2), rec(3, policy_p="reject"), rec(4, policy_p="none")])
    assert held_since([stream], "none") == TODAY - timedelta(days=2)


def test_mailing_list_holds_at_quarantine():
    # Spared by this receiver, but other receivers would bounce it.
    lists = judged("Groups.io", Verdict.forwarded, [fail(count=14, reasons=("mailing_list",))])
    d = run([healthy(), lists], policy="quarantine")
    assert (d.action, d.policy) == ("hold", "quarantine")
    assert len(d.reasons) == 1
    assert d.reasons[0].startswith("Staff mail goes through a mailing list (Groups.io, 14 messages).")
    assert "stays at quarantine" in d.reasons[0]


def test_mailing_list_by_kind_holds_at_quarantine():
    lists = judged("Mailman.example", Verdict.forwarded, [rec(count=3)], kind="Mailing List")
    d = run([healthy(), lists], policy="quarantine")
    assert (d.action, d.policy) == ("hold", "quarantine")


def test_mailing_list_does_not_hold_the_step_to_quarantine():
    lists = judged("Groups.io", Verdict.forwarded, [fail(count=14, reasons=("mailing_list",))])
    assert run([healthy(), lists], policy="none").policy == "quarantine"


def test_forwarded_mail_that_would_bounce_holds_at_quarantine():
    d = run([healthy(), judged("Gmail", Verdict.forwarded, [fail(count=9)])], policy="quarantine")
    assert (d.action, d.policy) == ("hold", "quarantine")
    assert d.reasons == (
        "Gmail passed on 9 messages that reject would bounce; at quarantine they still arrive, in the spam folder.",
    )


def test_forwarded_mail_that_passes_allows_reject():
    d = run([healthy(), judged("Gmail", Verdict.forwarded, [rec(count=9)])], policy="quarantine")
    assert (d.action, d.policy) == ("step_up", "reject")


def test_spf_only_sender_holds_at_quarantine():
    spf_only = judged("Webshop", Verdict.yours, [rec(count=80, dkim=False, spf=True)])
    d = run([healthy(), spf_only], policy="quarantine")
    assert (d.action, d.policy) == ("hold", "quarantine")
    assert d.reasons == (
        "Webshop passes on SPF alone. Forwarded copies of its mail would be rejected; "
        "have it sign with DKIM for example.nl first.",
    )
    assert run([healthy(), spf_only], policy="none").policy == "quarantine"


def test_every_hold_reason_is_given():
    streams = [
        judged("Mailchimp", Verdict.misconfigured, [fail(count=5)]),
        judged("Vps.example", Verdict.unexplained, [fail(count=3)]),
        judged("Groups.io", Verdict.forwarded, [fail(count=2, reasons=("mailing_list",))]),
    ]
    d = run(streams, policy="quarantine", since=TODAY - timedelta(days=2))
    assert (d.action, d.policy) == ("hold", "quarantine")
    assert [r.split()[0] for r in d.reasons] == ["Vps.example", "Mailchimp", "Too", "p=quarantine", "Staff"]


def test_long_lists_of_senders_are_summed_up():
    streams = [healthy()] + [
        judged(f"Host{n}.example", Verdict.unexplained, [fail(count=n)]) for n in range(1, MAX_SENDERS_NAMED + 4)
    ]
    d = run(streams)
    assert len(d.reasons) == MAX_SENDERS_NAMED + 1
    assert d.reasons[0].startswith(f"Host{MAX_SENDERS_NAMED + 3}.example sent")
    assert d.reasons[-1] == "And 3 more senders are not explained (6 messages)."
