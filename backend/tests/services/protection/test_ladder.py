from datetime import date, timedelta

from app.services.protection.ladder import MAX_REASONS, MAX_SENDERS_NAMED, decide, fixed_since, held_since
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
    assert "It is not known since when p=quarantine is in place" in d.reasons[0]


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
    assert [r.split()[0] for r in d.reasons] == ["Mailchimp", "Vps.example", "Staff", "p=quarantine", "Too"]


def test_long_lists_of_senders_are_summed_up():
    streams = [healthy()] + [
        judged(f"Host{n}.example", Verdict.unexplained, [fail(count=n)]) for n in range(1, MAX_SENDERS_NAMED + 4)
    ]
    d = run(streams)
    assert len(d.reasons) == MAX_SENDERS_NAMED + 1
    assert d.reasons[0].startswith(f"Host{MAX_SENDERS_NAMED + 3}.example sent")
    assert d.reasons[-1] == "And 3 more senders not explained (6 messages)."


def test_reasons_are_capped():
    streams = [judged(f"Shop{n}", Verdict.misconfigured, [fail(count=n)]) for n in range(1, 6)]
    streams += [judged(f"Host{n}.example", Verdict.unexplained, [fail(count=n)]) for n in range(1, 6)]
    d = run(streams, policy="quarantine", since=TODAY - timedelta(days=2))
    assert len(d.reasons) == MAX_REASONS
    assert d.reasons[0].startswith("Shop5 sent 5 messages")
    assert d.reasons[3] == "And 2 more senders with mail that would be blocked (3 messages)."
    assert d.reasons[-1] == "And 5 more points."


def test_summary_line_with_one_more_sender():
    streams = [healthy()] + [judged(f"Host{n}.example", Verdict.unexplained, [fail(count=n)]) for n in range(1, MAX_SENDERS_NAMED + 2)]
    assert run(streams).reasons[-1] == "And 1 more sender not explained (1 message)."


# --- unexplained senders that stayed away


def test_quiet_unexplained_sender_no_longer_holds():
    d = run([healthy(), judged("Vps.example", Verdict.unexplained, [fail(days_ago=41, count=12)])])
    assert (d.action, d.policy) == ("step_up", "quarantine")
    assert d.reasons[-1] == "Not seen again for 41 days: Vps.example, 12 messages. Stepping up will block it if it returns."


def test_unexplained_sender_holds_up_to_the_quiet_period():
    at_limit = [healthy(), judged("Vps.example", Verdict.unexplained, [fail(days_ago=30)])]
    assert run(at_limit).action == "hold"
    assert run([healthy(), judged("Vps.example", Verdict.unexplained, [fail(days_ago=31)])]).action == "step_up"
    assert run(at_limit, unexplained_quiet_days=10).action == "step_up"


def test_quiet_counts_from_the_last_day_seen():
    d = run([healthy(), judged("Vps.example", Verdict.unexplained, [fail(days_ago=70), fail(days_ago=3)])])
    assert d.action == "hold"


def test_quiet_senders_are_named_next_to_a_hold():
    streams = [
        healthy(),
        judged("New.example", Verdict.unexplained, [fail(days_ago=2, count=4)]),
        judged("Old.example", Verdict.unexplained, [fail(days_ago=50, count=1)]),
        judged("Older.example", Verdict.unexplained, [fail(days_ago=80, count=7)]),
    ]
    d = run(streams)
    assert d.action == "hold"
    assert d.reasons == (
        "New.example sent 4 messages and it is not clear whose mail this is; approve or block it first.",
        "Not seen again for 50 days or more: Older.example (7 messages), Old.example (1 message). "
        "Stepping up will block them if they return.",
    )


# --- a sender that was fixed


def fixed_stream(verdict=Verdict.misconfigured, clean_days=range(1, 16), clean_count=2):
    records = [fail(days_ago=n, count=10) for n in range(20, 40)] + [rec(days_ago=n, count=clean_count) for n in clean_days]
    return judged("Mailchimp", verdict, records, fix="Sign for example.nl.")


def test_old_failures_of_a_fixed_sender_are_ignored():
    d = run([healthy(), fixed_stream()])
    assert (d.action, d.policy) == ("step_up", "quarantine")
    since = (TODAY - timedelta(days=15)).isoformat()
    assert d.reasons[-1] == f"Mailchimp: fixed since {since}; 200 earlier failures no longer count."
    assert run([healthy(), fixed_stream(Verdict.yours)]).action == "step_up"


def test_clean_run_must_be_long_enough():
    assert run([healthy(), fixed_stream(clean_days=range(1, 14))]).action == "hold"  # 13 days
    assert run([healthy(), fixed_stream(clean_days=(1, 15))]).action == "hold"  # 2 days with mail
    assert run([healthy(), fixed_stream(clean_days=(1, 8, 15), clean_count=3)]).action == "hold"  # 9 messages
    assert run([healthy(), fixed_stream(clean_days=(1, 8, 15), clean_count=4)]).action == "step_up"


def test_sender_that_stopped_after_failing_is_not_fixed():
    d = run([healthy(), fixed_stream(clean_days=())])
    assert d.action == "hold"
    assert d.reasons[0].startswith("Mailchimp sent 200 messages that would be blocked; fix its setup first.")


def test_one_new_failure_ends_the_clean_run():
    stream, judgement = fixed_stream()
    stream.records.append(fail(days_ago=3, count=1))
    d = run([healthy(), (stream, judgement)])
    assert d.action == "hold"
    assert "Mailchimp sent 201 messages" in d.reasons[0]


def test_spared_mail_does_not_end_the_clean_run():
    stream, judgement = fixed_stream()
    stream.records.append(fail(days_ago=3, count=1, reasons=("forwarded",)))
    assert fixed_since(stream, {TODAY - timedelta(days=20): 10}) == TODAY - timedelta(days=15)
    assert run([healthy(), (stream, judgement)]).action == "step_up"


def test_fixed_since_without_hits():
    assert fixed_since(healthy()[0], {}) is None


# --- a real sender that also passes mail on


def provider(records):
    return judged("Microsoft 365", Verdict.yours, records, kind="Email Provider")


def broken_own_signature(days_ago=2, count=3, reasons=()):
    from app.services.protection.types import DkimAuth

    return Record(TODAY - timedelta(days=days_ago), "google.com", "192.0.2.7", count, "example.nl", None, "none", False,
                  False, dkim=(DkimAuth("example.nl", "s1", "fail"),), reasons=reasons)


def test_passed_on_mail_in_a_providers_stream_does_not_hold_quarantine():
    d = run([provider([rec(count=200), broken_own_signature()])])
    assert (d.action, d.policy) == ("step_up", "quarantine")


def test_passed_on_mail_in_a_providers_stream_holds_reject():
    d = run([provider([rec(count=200), broken_own_signature()])], policy="quarantine")
    assert d.action == "hold"
    assert d.reasons == ("Microsoft 365 passed on 3 messages that reject would bounce; at quarantine they still arrive, in the spam folder.",)
    one = run([provider([rec(count=200), broken_own_signature(count=1)])], policy="quarantine")
    assert "1 message that reject would bounce; at quarantine it still arrives" in one.reasons[0]


def test_mailing_list_use_inside_a_providers_stream_holds_reject():
    d = run([provider([rec(count=200), broken_own_signature(reasons=("mailing_list",))])], policy="quarantine")
    assert d.action == "hold"
    assert d.reasons[0].startswith("Staff mail goes through a mailing list (Microsoft 365, 3 messages).")


def test_plain_failures_in_a_providers_stream_still_hold():
    d = run([provider([rec(count=200), fail(count=3)])])
    assert d.action == "hold"
    assert "Microsoft 365 is a known sender, but 3 of its 203 messages failed" in d.reasons[0]


# --- round 3: failures with pauses, remembered senders, step backs, parked domains


def test_sender_that_fails_once_a_month_is_not_fixed_by_two_clean_weeks():
    """Mixed service: daily mail that passes, a monthly run that does not."""
    monthly = [fail(days_ago=n, count=40) for n in (80, 50, 20)]
    daily = [rec(days_ago=n, count=5) for n in range(1, 19)]
    stream, _ = judged("Exact", Verdict.misconfigured, monthly + daily)
    hits = {r.day: r.count for r in monthly}
    assert fixed_since(stream, hits) is None
    assert run([healthy(), judged("Exact", Verdict.misconfigured, monthly + daily)]).action == "hold"
    # One failure, then clean for two weeks: fixed.
    assert fixed_since(stream, {monthly[-1].day: 40}) is not None


def test_remembered_pause_between_failures_counts():
    stream, _ = judged("Exact", Verdict.misconfigured, [fail(days_ago=20, count=40)] + [rec(days_ago=n, count=5) for n in range(1, 19)])
    hits = {stream.records[0].day: 40}
    assert fixed_since(stream, hits) is not None
    assert fixed_since(stream, hits, remembered_gap=90) is None
    d = run([healthy(), (stream, Judgement(Verdict.misconfigured, 0.9, ()))], known={"exact": {"hit_gap": 90}})
    assert d.action == "hold"


def _other(records):
    stream = Stream("example.nl", SenderName("svc:sendgrid/other", "SendGrid (not set up for example.nl)", "Marketing", "ptr"), records)
    return stream, Judgement(Verdict.misconfigured, 0.7, (), "Turn on DKIM.")


def _own_account(records, verdict=Verdict.yours):
    return Stream("example.nl", SenderName("svc:sendgrid", "SendGrid", "Marketing", "ptr"), records), Judgement(verdict, 0.9, ())


def test_part_not_set_up_is_fixed_by_the_clean_run_of_the_own_account():
    old = _other([fail(days_ago=n, count=10) for n in range(20, 40)])
    now = _own_account([rec(days_ago=n, count=10) for n in range(1, 20)])
    d = run([healthy(), old, now])
    assert d.action == "step_up"
    assert d.reasons[-1].startswith("SendGrid (not set up for example.nl): fixed since")
    assert run([healthy(), old]).action == "hold"
    # An own account that is not yours proves nothing.
    assert run([healthy(), old, _own_account(now[0].records, Verdict.unexplained)]).action == "hold"


def test_other_account_that_keeps_coming_is_not_fixed_by_the_own_account():
    """A forger's trickle through the same service every ten days."""
    trickle = _other([fail(days_ago=n, count=2) for n in (45, 35, 25, 15, 5)])
    now = _own_account([rec(days_ago=n, count=10) for n in range(1, 50)])
    d = run([healthy(), trickle, now])
    assert d.action == "hold"
    assert d.reasons[0].startswith("SendGrid (not set up for example.nl) sent 10 messages that would be blocked")


def test_misconfigured_sender_out_of_the_window_still_holds():
    known = {
        "exact": {"name": "Exact", "verdict": "misconfigured", "last": (TODAY - timedelta(days=120)).isoformat(),
                  "open": (TODAY - timedelta(days=120)).isoformat(), "failed": 240},
    }
    d = run([healthy()], known=known)
    assert d.action == "hold"
    since = (TODAY - timedelta(days=120)).isoformat()
    assert d.reasons == (
        f"Exact last mailed on {since} and was never fixed: 240 messages failed the check. "
        f"Open since {since}. Fix its setup, or block it if it is not yours.",
    )
    assert run([healthy()]).action == "step_up"


def test_remembered_sender_stops_holding():
    old = (TODAY - timedelta(days=401)).isoformat()
    closed = {"exact": {"name": "Exact", "verdict": "misconfigured", "last": old, "open": old}}
    assert run([healthy()], known=closed).action == "step_up"  # too long ago
    recent = (TODAY - timedelta(days=120)).isoformat()
    for m in (
        {"name": "Exact", "verdict": "misconfigured", "last": recent},  # fixed or reviewed: not open
        {"name": "Exact", "verdict": "forged", "last": recent, "open": recent},
        {"name": "Vps", "verdict": "unexplained", "last": recent, "open": recent},  # seen once: the quiet rule holds
        {"name": "Vps", "verdict": "unexplained", "last": recent, "open": recent, "gap": 30},  # away for 4 pauses
    ):
        assert run([healthy()], known={"k": m}).action == "step_up", m


def test_unexplained_sender_that_came_back_before_holds_longer():
    away = [healthy(), judged("Vps.example", Verdict.unexplained, [fail(days_ago=41, count=12)])]
    assert run(away).action == "step_up"
    d = run(away, known={"vps.example": {"gap": 30}})
    assert d.action == "hold"  # 30 days between runs: expected back within 52
    assert run(away, known={"vps.example": {"gap": 20}}).action == "step_up"
    # Out of the window, a quarterly sender is still expected.
    last = (TODAY - timedelta(days=100)).isoformat()
    known = {"vps.example": {"name": "Vps.example", "verdict": "unexplained", "last": last, "open": last, "gap": 92, "failed": 12}}
    d = run([healthy()], known=known)
    assert d.action == "hold"
    assert d.reasons[0].startswith(f"Vps.example last mailed on {last} and came back before after 92 days")


def test_long_hold_says_since_when():
    opened = (TODAY - timedelta(days=45)).isoformat()
    streams = [healthy(), judged("Vps.example", Verdict.unexplained, [fail(count=12)])]
    d = run(streams, known={"vps.example": {"open": opened}})
    assert d.reasons[0].endswith(f"approve or block it first. This has held the domain back since {opened}.")
    fresh = run(streams, known={"vps.example": {"open": (TODAY - timedelta(days=5)).isoformat()}})
    assert fresh.reasons[0].endswith("approve or block it first.")
    wrong = [healthy(), judged("Mailchimp", Verdict.misconfigured, [fail(count=5)], fix="Sign for example.nl.")]
    d = run(wrong, known={"mailchimp": {"open": opened}})
    assert d.reasons[0].endswith(f"This has held the domain back since {opened}. Fix it, or block it if it is not yours.")


def _back(days_ago=20, causes=None):
    return {"day": (TODAY - timedelta(days=days_ago)).isoformat(), "from": "quarantine", "to": "none",
            "causes": causes if causes is not None else {"mailchimp": "Mailchimp"}}


def test_no_step_up_after_a_step_back_until_the_cause_runs_clean():
    still_quiet = [healthy(), judged("Mailchimp", Verdict.yours, [rec(days_ago=n, count=5) for n in range(1, 10)])]
    d = run(still_quiet, last_step_back=_back())
    assert d.action == "hold"
    assert d.reasons[0] == (
        f"Stepped back on {(TODAY - timedelta(days=20)).isoformat()} because Mailchimp failed. "
        "No new step until Mailchimp has mailed for 14 days without failures."
    )
    clean = [healthy(), judged("Mailchimp", Verdict.yours, [rec(days_ago=n, count=5) for n in range(1, 20)])]
    assert run(clean, last_step_back=_back()).action == "step_up"
    assert run(still_quiet).action == "step_up"


def test_cause_that_went_silent_holds_for_a_while_only():
    assert run([healthy()], last_step_back=_back(days_ago=20)).action == "hold"
    assert run([healthy()], last_step_back=_back(days_ago=91)).action == "step_up"
    assert run([healthy()], last_step_back=_back(causes={})).action == "step_up"


def test_cause_that_fails_again_starts_the_clean_run_again():
    again = [rec(days_ago=n, count=5) for n in range(1, 20)] + [fail(days_ago=6, count=3)]
    d = run([healthy(), judged("Mailchimp", Verdict.forwarded, again)], last_step_back=_back())
    assert d.action == "hold" and d.reasons[0].startswith("Stepped back on")


def _forgeries(days):
    return judged("Scattered", Verdict.forged, [fail(days_ago=n, count=6) for n in days])


def test_parked_domain_steps_up_on_the_usual_schedule():
    d = run([_forgeries(range(1, 60, 3))])
    assert (d.action, d.policy) == ("step_up", "quarantine")
    assert d.reasons == (
        "Nobody mails for this domain: the reports of the last 90 days show only 120 likely forged messages on 20 days.",
    )
    assert run([_forgeries(range(1, 60, 3))], policy="quarantine").policy == "reject"
    held = run([_forgeries(range(1, 60, 3))], since=TODAY - timedelta(days=3))
    assert held.action == "hold" and held.reasons == ("p=none has been in place for 3 of 14 days.",)


def test_parked_needs_a_month_of_nothing_but_forgeries():
    d = run([_forgeries(range(1, 20))])
    assert d.action == "hold"
    assert d.reasons == ("No mail of real senders in the reports of the last 90 days.",)
    assert run([]).action == "hold"  # no reports at all


def test_domain_with_a_remembered_real_sender_is_not_parked():
    """A seasonal sender out of the window, or one that was never fixed."""
    day = (TODAY - timedelta(days=150)).isoformat()
    assert run([_forgeries(range(1, 60, 3))], known={"shop": {"yours": day, "last": day}}).action == "hold"
    assert run([_forgeries(range(1, 60, 3)), judged("Vps.example", Verdict.unexplained, [fail(days_ago=50)])]).action == "hold"


def test_small_unknown_senders_hold_unless_the_owner_allows():
    """The default stays: never step up with an unexplained sender."""
    stray = judged("Vps.example", Verdict.unexplained, [fail(days_ago=n, count=1) for n in (3, 13, 23)])
    wrong = judged("SendGrid", Verdict.misconfigured, [fail(days_ago=n, count=1) for n in (3, 13)])
    streams = [healthy(1000), stray, wrong]
    assert run(streams).action == "hold"
    d = run(streams, tolerate_share=0.01)
    assert d.action == "step_up"
    assert "Vps.example: 3 messages that never pass, too few to wait for. Stepping up blocks them." in d.reasons
    assert "SendGrid: 2 messages that never pass, too few to wait for. Stepping up blocks them." in d.reasons


def test_tolerance_has_limits():
    stray = judged("Vps.example", Verdict.unexplained, [fail(count=30)])
    assert run([healthy(1000), stray], tolerate_share=0.01).action == "hold"  # 3% of the real mail
    # Approved by the operator: a real sender, always waited for.
    wrong = judged("SendGrid", Verdict.misconfigured, [fail(count=2)])
    assert run([healthy(1000), wrong], tolerate_share=0.01, reviews={"sendgrid": "approved"}).action == "hold"
    # Part of it passes: somebody set it up.
    mixed = judged("Vps.example", Verdict.unexplained, [fail(count=2), rec(count=1)])
    assert run([healthy(1000), mixed], tolerate_share=0.01).action == "hold"
    # Measured against mail that passes, so a forger cannot raise the bar with failing mail.
    noise = judged("Flood", Verdict.misconfigured, [fail(count=5000)])
    assert run([healthy(100), stray, noise], tolerate_share=0.01).action == "hold"


def test_spf_only_google_workspace_is_told_where_to_turn_on_dkim():
    gws = judged("Google Workspace", Verdict.yours, [rec(count=80, dkim=False, spf=True)], kind="Email Provider")
    d = run([gws], policy="quarantine")
    assert d.reasons == (
        "Google Workspace passes on SPF alone. Forwarded copies of its mail would be rejected. "
        "Turn on DKIM signing for example.nl in Google Workspace (Admin console: Apps, Google Workspace, Gmail, Authenticate email).",
    )


# --- round 4


def test_one_receiver_needs_the_full_message_count():
    def quiet(days_ago, count=2):
        return [judged("Microsoft 365", Verdict.yours, [rec(n, count) for n in days_ago])]

    d = run(quiet(range(1, 85, 7)))  # 24 messages on 12 days over 12 weeks
    assert d.action == "hold"
    assert "this one has 24 on 12 days from 1 receiver. With one receiver it takes the full 50 messages." in d.reasons[0]
    assert run(quiet(range(1, 85, 7), count=5)).action == "step_up"  # 60 messages
    two = [judged("Microsoft 365", Verdict.yours, [rec(n, 2, reporter=("google.com", "Yahoo")[n % 2]) for n in range(1, 8)])]
    assert run(two).action == "step_up"


def named_bounce(days_ago, count=13):
    return Record(TODAY - timedelta(days=days_ago), "google.com", "192.0.2.77", count, "example.nl", "example.nl", "none",
                  False, False, ptr="static.host.example")


def test_a_named_server_with_the_own_bounce_address_holds_long_after_it_went_quiet():
    plain = judged("203.0.113.0/24", Verdict.unexplained, [fail(45, 13)])
    assert run([healthy(), plain]).action == "step_up"
    named = judged("static.host.example", Verdict.unexplained, [named_bounce(45)])
    d = run([healthy(), named])
    assert d.action == "hold"
    assert d.reasons[0].endswith("It is a named server that used a bounce address in example.nl.")
    # Out of the window it is remembered.
    known = {"static.host.example": {"name": "static.host.example", "last": (TODAY - timedelta(days=200)).isoformat(),
                                     "open": (TODAY - timedelta(days=200)).isoformat(), "verdict": "unexplained",
                                     "failed": 13, "own_bounce": True}}
    d = run([healthy()], known=known)
    assert d.action == "hold" and "a named server that used a bounce address in your domain" in d.reasons[0]
    known["static.host.example"]["last"] = (TODAY - timedelta(days=401)).isoformat()
    assert run([healthy()], known=known).action == "step_up"


def test_after_a_step_back_for_a_low_rate_the_sender_has_to_be_back_at_its_share():
    def m365(failing):
        rows = [rec(n, 100) for n in range(1, 60)] + [fail(n, failing) for n in range(1, 60)]
        return [judged("Microsoft 365", Verdict.yours, rows)]

    back = {"day": (TODAY - timedelta(days=120)).isoformat(), "from": "reject", "to": "quarantine",
            "causes": {"microsoft 365": "Microsoft 365"}, "low": {"microsoft 365": 0.03}}
    d = run(m365(5), policy="quarantine", last_step_back=back)
    assert d.reasons[0] == (
        f"Stepped back on {back['day']} because Microsoft 365 failed. No new step until Microsoft 365 fails "
        "no more often than before (3% of its mail)."
    )
    # Back at 3%: that hold is gone; what still fails is named by the ladder itself.
    d = run(m365(3), policy="quarantine", last_step_back=back)
    assert not any(r.startswith("Stepped back") for r in d.reasons)
    # A sender that broke stops holding after 90 days, as before.
    del back["low"]
    assert not any(r.startswith("Stepped back") for r in run(m365(5), policy="quarantine", last_step_back=back).reasons)


def test_held_since_follows_sp_for_subdomain_mail():
    from dataclasses import replace

    rows = [replace(rec(n, policy_p="reject"), header_from="news.example.nl", subdomain=True, policy_sp="none") for n in (3, 2, 1)]
    assert held_since([judged("News", Verdict.yours, rows)], "none") == TODAY - timedelta(days=3)


# --- round 5


def test_cause_reviewed_as_not_yours_no_longer_holds_after_a_step_back():
    assert run([healthy()], last_step_back=_back(), reviews={"mailchimp": "blocked"}).action == "step_up"
    assert run([healthy()], last_step_back=_back(), reviews={"mailchimp": "approved"}).action == "hold"


def test_a_server_named_in_the_domain_is_never_too_small_to_wait_for():
    def server(ptr):
        row = Record(TODAY - timedelta(days=1), "google.com", "192.0.2.77", 3, "example.nl", "example.nl", "none", False, False, ptr=ptr)
        return judged("Server", Verdict.misconfigured, [row])

    assert run([healthy(), server(None)], tolerate_share=0.05).action == "step_up"
    assert run([healthy(), server("web01.example.nl")], tolerate_share=0.05).action == "hold"
