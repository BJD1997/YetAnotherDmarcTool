import json
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

from app.services.protection.engine import Analysis, analyse, to_dict
from app.services.protection.simulate import simulate
from app.services.protection.types import Decision, DkimAuth, Judgement, Record, SenderName, SpfAuth, Stream, Verdict

TODAY = date(2026, 12, 20)
BACKEND = Path(__file__).resolve().parents[3]


def test_imports_without_sqlalchemy():
    code = "import sys; sys.modules['sqlalchemy'] = None; import app.services.protection.engine"
    for module in ("simulate", "ladder", "watch"):
        code += f"; import app.services.protection.{module}"
    done = subprocess.run([sys.executable, "-B", "-c", code], cwd=BACKEND, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def _rec(days_ago, count, passes, ip="192.0.2.1"):
    return Record(TODAY - timedelta(days=days_ago), "google.com", ip, count, "example.nl", None, "none", passes, False)


def test_to_dict_shape():
    judged = [
        (
            Stream("example.nl", SenderName("mailchimp.com", "Mailchimp", "Marketing", "spf"), [_rec(2, 7, False)]),
            Judgement(Verdict.misconfigured, 0.8, ("Signs as itself.",), "Add its DKIM records."),
        ),
        (
            Stream(
                "example.nl",
                SenderName("outlook.com", "Microsoft 365", "Email Provider", "ptr"),
                [_rec(1, 60, True), _rec(3, 40, True, ip="192.0.2.2"), _rec(3, 1, False)],
            ),
            Judgement(Verdict.yours, 0.95, ("Nearly all of it passes.",)),
        ),
    ]
    analysis = Analysis(
        domain="example.nl",
        today=TODAY,
        window_days=90,
        current_policy="none",
        judged=judged,
        simulations={p: simulate(judged, p) for p in ("quarantine", "reject")},
        decision=Decision("hold", "none", ("Fix Mailchimp first.",)),
    )
    out = to_dict(analysis)
    json.dumps(out)

    assert {k: out[k] for k in ("domain", "today", "window_days", "current_policy")} == {
        "domain": "example.nl",
        "today": "2026-12-20",
        "window_days": 90,
        "current_policy": "none",
    }
    assert [s["key"] for s in out["senders"]] == ["outlook.com", "mailchimp.com"]
    assert out["senders"][0] == {
        "key": "outlook.com",
        "name": "Microsoft 365",
        "kind": "Email Provider",
        "source": "ptr",
        "verdict": "yours",
        "confidence": 0.95,
        "reasons": ["Nearly all of it passes."],
        "fix": None,
        "volume": 101,
        "passing": 100,
        "days_seen": 2,
        "first_day": "2026-12-17",
        "last_day": "2026-12-19",
        "quiet_days": 1,
        "ips": 2,
        "baseline_rate": None,
    }
    assert out["senders"][1]["fix"] == "Add its DKIM records."
    assert set(out["policies"]) == {"quarantine", "reject"}
    assert out["policies"]["reject"] == {
        "real_hit": 8,
        "forwarded_hit": 0,
        "forged_blocked": 0,
        "unexplained_hit": 0,
        "by_day": [
            {"day": "2026-12-17", "real": 1, "forwarded": 0, "forged": 0, "unexplained": 0},
            {"day": "2026-12-18", "real": 7, "forwarded": 0, "forged": 0, "unexplained": 0},
        ],
    }
    assert out["decision"] == {
        "action": "hold", "policy": "none", "reasons": ["Fix Mailchimp first."], "expected_loss": None,
        "loss_senders": [],
    }
    assert out["attention"] == []


def _own_mail(days_ago, count=10):
    return Record(
        TODAY - timedelta(days=days_ago),
        "google.com" if days_ago % 2 else "microsoft.com",
        "192.0.2.10",
        count,
        "example.nl",
        "example.nl",
        "none",
        True,
        True,
        dkim=(DkimAuth("example.nl", "s1", "pass"),),
        spf=(SpfAuth("example.nl", "mfrom", "pass"),),
        policy_p="none",
        ptr="mail.example.nl",
    )


def _analyse(records, **kwargs):
    pytest.importorskip("app.services.protection.streams")
    pytest.importorskip("app.services.protection.verdict")
    args = dict(domain="example.nl", reviews=None, today=TODAY, current_policy="none", policy_since=None)
    return analyse(records=records, **{**args, **kwargs})


def test_clean_domain_steps_up():
    analysis = _analyse([_own_mail(n) for n in range(1, 40)])
    assert [j.verdict for _, j in analysis.judged] == [Verdict.yours]
    assert analysis.simulations["quarantine"].real_hit() == 0
    assert (analysis.decision.action, analysis.decision.policy) == ("step_up", "quarantine")
    assert to_dict(analysis)["senders"][0]["volume"] == 390


def test_policy_since_is_passed_on():
    analysis = _analyse([_own_mail(n) for n in range(1, 40)], policy_since=TODAY - timedelta(days=2))
    assert analysis.decision.action == "hold"
    assert analysis.decision.reasons == ("p=none has been in place for 2 of 14 days.",)


def test_only_the_window_is_analysed():
    analysis = _analyse([_own_mail(n) for n in range(1, 40)], window_days=10)
    # Today and the nine days before it; there is no mail of today yet.
    assert sum(s.volume for s, _ in analysis.judged) == 90
    assert analysis.window_days == 10


def test_no_records():
    analysis = _analyse([])
    assert analysis.judged == []
    assert analysis.decision.action == "hold"
    assert to_dict(analysis)["senders"] == []


def test_to_dict_counts_per_verdict():
    judged = [
        (Stream("example.nl", SenderName("a", "A", None, "spf"), [_rec(2, 7, False)]), Judgement(Verdict.misconfigured, 0.8, ())),
        (Stream("example.nl", SenderName("b", "B", None, "spf"), [_rec(1, 60, True)]), Judgement(Verdict.yours, 0.9, ())),
        (Stream("example.nl", SenderName("c", "C", None, "spf"), [_rec(40, 5, True)]), Judgement(Verdict.yours, 0.9, ())),
    ]
    out = to_dict(Analysis("example.nl", TODAY, 90, "none", judged, {}, Decision("hold", "none", ())))
    assert out["counts"]["yours"] == {"senders": 2, "messages": 65}
    assert out["counts"]["misconfigured"] == {"senders": 1, "messages": 7}
    assert out["counts"]["forged"] == {"senders": 0, "messages": 0}
    assert set(out["counts"]) == {v.value for v in Verdict}
    assert [s["quiet_days"] for s in out["senders"]] == [1, 2, 40]


def _scattered(days_ago, n, first=1):
    return [_rec(days_ago, 4, False, ip=f"203.0.{first + i}.9") for i in range(n)]


def _healthy():
    return [
        Record(TODAY - timedelta(days=d), r, "192.0.2.1", 20, "example.nl", "example.nl", "none", True, True,
               (DkimAuth("example.nl", "s1", "pass"),), (SpfAuth("example.nl", "mfrom", "pass"),), (), "none")
        for d in range(1, 40) for r in ("google.com", "Outlook.com")
    ]


def test_scattered_forgeries_do_not_hold_the_domain():
    a = analyse(domain="example.nl", records=_healthy() + _scattered(20, 6) + _scattered(5, 5, first=50),
                reviews=None, today=TODAY, current_policy="none", policy_since=None)
    pool = [(s, j) for s, j in a.judged if s.sender.key == "pool:unnamed"]
    assert len(pool) == 1 and pool[0][1].verdict is Verdict.forged and pool[0][0].volume == 44
    assert (a.decision.action, a.decision.policy) == ("step_up", "quarantine")


def test_reviewed_network_stays_out_of_the_pool():
    records = _healthy() + _scattered(5, 5)
    a = analyse(domain="example.nl", records=records, reviews={"ip:203.0.1.0/24": "approved"}, today=TODAY,
                current_policy="none", policy_since=None)
    verdicts = {s.sender.key: j.verdict for s, j in a.judged}
    assert verdicts["ip:203.0.1.0/24"] is Verdict.misconfigured
    assert verdicts["pool:unnamed"] is Verdict.forged
    assert a.decision.action == "hold"


def test_quiet_days_reach_the_ladder():
    records = _healthy() + _scattered(35, 1)
    kwargs = dict(domain="example.nl", records=records, reviews=None, today=TODAY, current_policy="none", policy_since=None)
    assert analyse(**kwargs).decision.action == "step_up"
    assert analyse(**kwargs, unexplained_quiet_days=60).decision.action == "hold"

def test_min_messages_reaches_the_ladder(monkeypatch):
    from app.services.protection import engine

    seen = {}
    monkeypatch.setattr(engine, "decide", lambda **kw: seen.update(kw) or Decision("hold", "none", ()))
    kwargs = dict(domain="example.nl", records=_healthy(), reviews=None, today=TODAY, current_policy="none", policy_since=None)
    analyse(**kwargs)
    assert "min_messages" not in seen and "unexplained_quiet_days" not in seen
    analyse(**kwargs, min_messages=7, unexplained_quiet_days=9)
    assert (seen["min_messages"], seen["unexplained_quiet_days"]) == (7, 9)


# --- round 3: memory, the engine's own watch, new senders


def _m365(day, count=40, policy="none"):
    return [
        Record(day, r, "40.107.1.9", count, "example.nl", "example.nl", "none", True, True,
               (DkimAuth("example.nl", "s1", "pass"),), (SpfAuth("example.nl", "mfrom", "pass"),), (), policy,
               "mail-am6eur05on2040.outbound.protection.outlook.com")
        for r in ("google.com", "Outlook.com")
    ]


def _exact(day, count=200, policy="none"):
    """A run through a service that is not set up for the domain."""
    return Record(day, "google.com", "185.39.128.7", count, "example.nl", "exactonline.nl", "none", False, False,
                  (DkimAuth("exactonline.nl", "s1", "pass"),), (SpfAuth("exactonline.nl", "mfrom", "pass"),), (), policy)


def _mailchimp(day, ok=True, count=30, policy="none"):
    return Record(day, "google.com", "198.2.128.9", count, "example.nl", "mail1.mcsv.net",
                  "none" if ok or policy == "none" else policy, ok, False,
                  (DkimAuth("example.nl", "k1", "pass" if ok else "fail"),), (SpfAuth("mail1.mcsv.net", "mfrom", "pass"),), (),
                  policy, "mail1.atl91.mcsv.net")


def _days(first, last):
    """Days before TODAY, oldest first."""
    return [TODAY - timedelta(days=n) for n in range(first, last, -1)]


def _run(records, today=TODAY, **kwargs):
    args = dict(domain="example.nl", reviews=None, today=today, current_policy="none", policy_since=None)
    return analyse(records=[r for r in records if r.day < today], **{**args, **kwargs})


def test_memory_is_returned_and_goes_to_json():
    a = _run([r for d in _days(40, 0) for r in _m365(d)])
    out = to_dict(a)
    json.dumps(out)
    assert out["memory"] == a.memory and out["new_senders"] == []
    assert a.memory["senders"]["svc:microsoft 365"]["yours"] == TODAY.isoformat()
    assert a.memory["domain"]["policy"] == "none"


def test_unfixed_sender_that_left_the_window_still_holds():
    """A quarterly run through a service that was never set up."""
    records = [r for d in _days(130, 0) for r in _m365(d)] + [_exact(TODAY - timedelta(days=120))]
    memory, decisions = None, {}
    for ago in (110, 80, 50, 20, 0):
        a = _run(records, today=TODAY - timedelta(days=ago), memory=memory)
        memory, decisions[ago] = a.memory, a.decision
    assert all(d.action == "hold" for d in decisions.values())
    assert decisions[110].reasons[0].startswith("Exact (not set up for example.nl) sent 200 messages that would be blocked")
    assert "svc:exact/other" not in {s.sender.key for s, _ in a.judged}
    run_day = (TODAY - timedelta(days=120)).isoformat()
    assert decisions[0].reasons[0] == (
        f"Exact (not set up for example.nl) last mailed on {run_day} and was never fixed: 200 messages failed the check. "
        f"Open since {run_day}. Fix its setup, or block it if it is not yours."
    )
    # Blocked by the operator: no longer waited for.
    blocked = _run(records, memory=memory, reviews={"svc:exact/other": "blocked"})
    assert blocked.decision.action == "step_up"


def test_without_a_memory_the_records_given_rebuild_it():
    """The window limits the simulation, not what is remembered."""
    records = [r for d in _days(130, 0) for r in _m365(d)] + [_exact(TODAY - timedelta(days=120))]
    a = _run(records)
    assert a.decision.action == "hold" and "was never fixed" in a.decision.reasons[0]
    assert a.simulations["reject"].real_hit() == 0  # not in the window
    only_window = _run([r for r in records if r.day > TODAY - timedelta(days=90)])
    assert only_window.decision.action == "step_up"


def test_known_sender_failing_under_a_policy_the_domain_started_with():
    records = [r for d in _days(60, 0) for r in _m365(d, policy="reject")]
    records += [_mailchimp(d, ok=d < TODAY - timedelta(days=2), policy="reject") for d in _days(60, 0)]
    a = _run(records, current_policy="reject")
    assert (a.decision.action, a.decision.policy) == ("step_back", "none")
    since = (TODAY - timedelta(days=2)).isoformat()
    assert a.decision.reasons == (f"Intuit Mailchimp had 60 of 60 messages fail the check since {since}; it passed before the change.",)
    assert to_dict(a)["decision"]["action"] == "step_back"
    # The same failures at none are a hold, not a step back.
    at_none = _run(records, current_policy="none")
    assert at_none.decision.action == "hold"
    # All is well: the strictest policy stays.
    fine = _run([r for r in records if r.dmarc_pass], current_policy="reject")
    assert fine.decision == Decision("hold", "reject", ("Already at reject, the strictest policy.",), expected_loss=0.0)


def test_step_back_goes_to_the_policy_before_the_first_step_seen():
    good = [r for d in _days(60, 0) for r in _m365(d)] + [_mailchimp(d) for d in _days(60, 0)]
    memory = None
    for ago, policy in ((30, "none"), (20, "quarantine"), (10, "reject")):
        memory = _run(good, today=TODAY - timedelta(days=ago), current_policy=policy, memory=memory).memory
    assert memory["domain"]["origin"] == "none"
    broken = [r for r in good if "mcsv" not in (r.ptr or "") or r.day < TODAY - timedelta(days=2)]
    broken += [_mailchimp(TODAY - timedelta(days=n), ok=False, policy="reject") for n in (2, 1)]
    a = _run(broken, current_policy="reject", memory=memory)
    assert (a.decision.action, a.decision.policy) == ("step_back", "none")
    # The day after, at none: the cause is remembered and holds the next step.
    after = _run(broken, current_policy="none", memory=a.memory)
    assert after.memory["domain"]["back"]["causes"] == {"svc:intuit mailchimp": "Intuit Mailchimp"}
    later = TODAY + timedelta(days=40)
    fixed = broken + [r for n in range(0, 40) for r in _m365(TODAY + timedelta(days=n))]
    quiet = _run(fixed, today=later, current_policy="none", policy_since=TODAY, memory=after.memory)
    assert quiet.decision.action == "hold"
    assert any(r.startswith("Stepped back on") for r in quiet.decision.reasons)


def test_sender_first_seen_under_the_strict_policy_never_steps_back_but_is_listed():
    since = TODAY - timedelta(days=20)
    records = [r for d in _days(60, 0) for r in _m365(d, policy="none" if d < since else "quarantine")]
    records += [_exact(TODAY - timedelta(days=n), 50, policy="quarantine") for n in (3, 2, 1)]
    a = _run(records, current_policy="quarantine", policy_since=since)
    assert a.decision.action == "hold"
    assert a.new_senders == [
        {"key": "svc:exact/other", "name": "Exact (not set up for example.nl)", "verdict": "misconfigured",
         "first_day": (TODAY - timedelta(days=3)).isoformat(), "messages": 150}
    ]
    # Seen before the policy began: not new. At none nothing is blocked: no list.
    earlier = _run(records + [_exact(TODAY - timedelta(days=40))], current_policy="quarantine", policy_since=since)
    assert earlier.new_senders == []
    assert _run(records, current_policy="none").new_senders == []


def test_forged_mail_under_a_strict_policy_is_no_new_sender():
    since = TODAY - timedelta(days=20)
    records = [r for d in _days(60, 0) for r in _m365(d, policy="quarantine")]
    burst = [Record(TODAY - timedelta(days=2), "google.com", f"203.0.{i}.9", 5, "example.nl", None, "quarantine", False, False,
                    policy_p="quarantine") for i in range(6)]
    a = _run(records + burst, current_policy="quarantine", policy_since=since)
    assert {s.sender.key: j.verdict for s, j in a.judged}["pool:unnamed"] is Verdict.forged
    assert a.new_senders == []


def test_monthly_server_is_never_pooled_once_it_came_back():
    """Seen alone on its first run, back a month later on a day forgers are busy."""
    def run_of(day, count=30):
        return Record(day, "google.com", "5.44.201.17", count, "example.nl", "example.nl", "none", False, False,
                      (), (SpfAuth("example.nl", "mfrom", "softfail"),), (), "none")

    def burst(day):
        return [Record(day, "google.com", f"203.0.{i}.9", 5, "example.nl", None, "reject", False, False, policy_p="none") for i in range(8)]

    first, second = TODAY - timedelta(days=100), TODAY - timedelta(days=5)
    records = [r for d in _days(130, 0) for r in _m365(d)] + [run_of(first), run_of(second)] + burst(second)
    verdicts = lambda a: {s.sender.key: j.verdict for s, j in a.judged}  # noqa: E731
    # Only the second run in the window and nothing remembered: one of the many.
    alone = _run([r for r in records if r.day > TODAY - timedelta(days=90)])
    assert "ip:5.44.201.0/24" not in verdicts(alone)
    # With the history, or with the memory of it, it stays its own sender and holds the step.
    with_history = _run(records)
    assert verdicts(with_history)["ip:5.44.201.0/24"] is Verdict.unexplained
    assert with_history.decision.action == "hold"
    memory = _run(records, today=TODAY - timedelta(days=60)).memory
    threaded = _run([r for r in records if r.day > TODAY - timedelta(days=90)], memory=memory)
    assert verdicts(threaded)["ip:5.44.201.0/24"] is Verdict.unexplained


def test_parked_domain_is_protected():
    forged = [Record(TODAY - timedelta(days=n), "google.com", f"203.{n}.{i}.9", 5, "example.nl", None, "reject", False, False,
                     policy_p="none") for n in range(1, 60, 3) for i in range(4)]
    a = _run(forged)
    assert (a.decision.action, a.decision.policy) == ("step_up", "quarantine")
    assert a.decision.reasons[0].startswith("Nobody mails for this domain")


def test_tolerance_is_off_unless_given():
    records = [r for d in _days(60, 0) for r in _m365(d)] + [_exact(TODAY - timedelta(days=n), 1) for n in (25, 15, 5)]
    assert _run(records).decision.action == "hold"
    assert _run(records, tolerate_share=0.01).decision.action == "step_up"


def test_new_sender_that_mostly_passes_gives_no_step_back():
    """Set up for the larger part a week ago: named, held for, but no reason to undo the policy."""
    since = TODAY - timedelta(days=40)
    records = [r for d in _days(80, 0) for r in _m365(d, policy="quarantine")]
    for d in _days(7, 0):
        records += [_mailchimp(d, ok=True, count=90, policy="quarantine"), _mailchimp(d, ok=False, count=10, policy="quarantine")]
    a = _run(records, current_policy="quarantine", policy_since=since)
    assert {s.sender.key: j.verdict for s, j in a.judged}["svc:intuit mailchimp"] is Verdict.yours
    assert a.decision.action == "hold"
    assert [s["key"] for s in a.new_senders] == ["svc:intuit mailchimp"]


# --- round 4


def _server(day, count=1, policy="reject", env="example.nl", ptr="static.77.2.0.192.clients.your-server.de"):
    return Record(day, "google.com", "192.0.2.77", count, "example.nl", env, "none" if policy == "none" else policy,
                  False, False, (), (SpfAuth(env, "mfrom", "softfail"),), (), policy, ptr)


def test_a_returning_sender_judged_real_gives_a_step_back_and_is_listed():
    since = TODAY - timedelta(days=40)
    records = [r for d in _days(150, 0) for r in _m365(d, policy="none" if d < since else "reject")]
    records += [_server(TODAY - timedelta(days=120), 3, policy="none", env="bounces.example.org")]
    records += [_server(TODAY - timedelta(days=n)) for n in range(8, 0, -1)]
    a = _run(records, current_policy="reject", policy_since=since)
    key = "static.77.2.0.192.clients.your-server.de"
    assert [(s.sender.key, j.verdict) for s, j in a.judged if s.sender.key == key] == [(key, Verdict.misconfigured)]
    assert (a.decision.action, a.decision.policy) == ("step_back", "none")
    assert a.decision.reasons[0].startswith(f"{key} had 8 of 8 messages fail the check since ")
    assert a.new_senders == []
    assert [(s["key"], s["why"], s["messages"]) for s in a.attention] == [(key, "failing", 8)]
    assert to_dict(a)["attention"] == a.attention
    # First seen under the policy: a new sender, no step back.
    new = [r for r in records if r.day != TODAY - timedelta(days=120)]
    a = _run(new, current_policy="reject", policy_since=since)
    assert a.decision.action == "hold" and [s["key"] for s in a.new_senders] == [key] and a.attention == []


def test_a_named_server_that_used_the_own_bounce_address_holds_the_step_for_months():
    records = [r for d in _days(200, 0) for r in _m365(d)]
    records += [_server(TODAY - timedelta(days=150), 13, policy="none")]
    a = _run(records)
    assert a.decision.action == "hold"
    assert "a named server that used a bounce address in your domain" in a.decision.reasons[0]


def test_own_server_hit_by_a_policy_set_elsewhere_is_listed_for_attention():
    records = [r for d in _days(60, 0) for r in _m365(d, policy="reject")]
    records += [_server(d, 4, ptr="web01.example.nl") for d in _days(60, 0)]
    a = _run(records, current_policy="reject")
    assert a.decision.action == "hold"
    assert a.attention == [
        {"key": "example.nl", "name": "example.nl", "why": "own_name", "messages": 116,
         "since": (TODAY - timedelta(days=60)).isoformat()}
    ]
    assert _run(records, current_policy="none").attention == []
    # A rented name is no proof; approved by the operator it is.
    rented = [r for d in _days(60, 0) for r in _m365(d, policy="reject")] + [_server(d, 4) for d in _days(60, 0)]
    assert _run(rented, current_policy="reject").attention == []
    key = "static.77.2.0.192.clients.your-server.de"
    assert [s["why"] for s in _run(rented, current_policy="reject", reviews={key: "approved"}).attention] == ["approved"]


def test_expected_loss_and_the_share_that_failed_before_are_shown():
    records = [r for d in _days(60, 0) for r in _m365(d)]
    records += [Record(d, "google.com", "40.107.1.9", 12, "example.nl", "example.nl", "none", False, False,
                       (), (SpfAuth("example.nl", "mfrom", "fail"),), (), "none",
                       "mail-am6eur05on2040.outbound.protection.outlook.com") for d in _days(60, 0)[::5]]
    a = _run(records)
    out = to_dict(a)
    assert a.decision.action == "hold" and out["decision"]["expected_loss"] == 70.8  # 144 in 61 days
    assert out["decision"]["loss_senders"] == ["Microsoft 365"]
    (m365,) = out["senders"]
    assert m365["baseline_rate"] == 0.0291
    clean = to_dict(_run([r for r in records if r.dmarc_pass]))
    assert clean["decision"]["expected_loss"] == 0.0 and clean["senders"][0]["baseline_rate"] == 0.0
    assert clean["decision"]["loss_senders"] == []


def test_a_low_rate_steps_back_one_step_at_a_time():
    good = [r for d in _days(60, 0) for r in _m365(d)]
    memory = None
    for ago, policy in ((30, "none"), (20, "quarantine"), (10, "reject")):
        memory = _run(good, today=TODAY - timedelta(days=ago), current_policy=policy, memory=memory).memory
    since = TODAY - timedelta(days=10)
    failing = [Record(TODAY - timedelta(days=n), "google.com", "40.107.1.9", 3, "example.nl", "example.nl", "reject", False,
                      False, (), (SpfAuth("example.nl", "mfrom", "fail"),), (), "reject",
                      "mail-am6eur05on2040.outbound.protection.outlook.com") for n in (3, 2, 1)]
    a = _run(good + failing, current_policy="reject", policy_since=since, memory=memory)
    assert (a.decision.action, a.decision.policy) == ("step_back", "quarantine")
    # The day after, at quarantine: the same failures give no second step.
    after = _run(good + failing, current_policy="quarantine", policy_since=TODAY, memory=a.memory)
    assert after.decision.action == "hold"
    assert after.memory["domain"]["back"]["low"] == {"svc:microsoft 365": 0.0}
    later = _run(good + failing, today=TODAY + timedelta(days=1), current_policy="quarantine", policy_since=TODAY, memory=after.memory)
    assert any("fails no more often than before (0% of its mail)" in r for r in later.decision.reasons)


def test_a_stray_message_is_pooled_and_never_a_new_sender():
    since = TODAY - timedelta(days=60)
    records = [r for d in _days(80, 0) for r in _m365(d, policy="reject")]
    strays = [Record(TODAY - timedelta(days=n), "google.com", f"203.0.{n}.9", 1, "example.nl", None, "reject", False, False,
                     policy_p="reject") for n in (40, 25, 3)]
    a = _run(records + strays, current_policy="reject", policy_since=since)
    assert a.new_senders == []
    verdicts = {s.sender.key: (j.verdict, s.volume) for s, j in a.judged}
    assert verdicts["pool:unnamed"] == (Verdict.forged, 2)
    assert verdicts["ip:203.0.3.0/24"] == (Verdict.unexplained, 1)  # three days old: not pooled yet
    # At none the two that stayed away no longer hold the step; the fresh one does, for a week.
    at_none = [r for d in _days(80, 0) for r in _m365(d)] + strays[:2]
    assert _run(at_none).decision.action == "step_up"


# --- round 5: a sender that starts after the engine's own step


def _stepped(extra=(), since_ago=40, **kwargs):
    """At quarantine since `since_ago` days, a step the engine saw; `extra` rows on top of the Microsoft 365 mail."""
    since = TODAY - timedelta(days=since_ago)
    good = [r for d in _days(100, 0) for r in _m365(d, policy="none" if d < since else "quarantine")]
    before = _run(good, today=since - timedelta(days=1)).memory
    memory = _run(good, today=since + timedelta(days=1), current_policy="quarantine", policy_since=since, memory=before).memory
    assert memory["domain"]["origin"] == "none"
    return _run(good + list(extra), current_policy="quarantine", policy_since=since, memory=memory, **kwargs), good


def test_own_server_that_starts_after_the_step_gives_a_step_back():
    own = [_server(TODAY - timedelta(days=n), 8, policy="quarantine", ptr="web01.example.nl") for n in (2, 1)]
    a, good = _stepped(own)
    assert (a.decision.action, a.decision.policy) == ("step_back", "none")
    assert a.decision.reasons == (
        f"example.nl started mailing after the step and 16 of its 16 messages failed the check since {(TODAY - timedelta(days=2)).isoformat()}.",
    )
    assert [(s["key"], s["why"], s["messages"]) for s in a.attention] == [("example.nl", "own_name", 16)]
    assert [s["key"] for s in a.new_senders] == ["example.nl"]
    # At none afterwards the server holds the next step.
    after = _run(good + own, current_policy="none", memory=a.memory)
    assert after.memory["domain"]["back"]["causes"] == {"example.nl": "example.nl"}
    assert after.decision.action == "hold"


def test_a_few_messages_of_an_own_server_after_the_step_give_no_step_back():
    few = [_server(TODAY - timedelta(days=n), 2, policy="quarantine", ptr="web01.example.nl") for n in (2, 1)]
    a, _ = _stepped(few)
    assert a.decision.action == "hold"
    assert [s["why"] for s in a.attention] == ["own_name"]


def test_approved_sender_that_starts_after_the_step_gives_a_step_back():
    rented = [_server(TODAY - timedelta(days=n), 8, policy="quarantine") for n in (2, 1)]
    key = "static.77.2.0.192.clients.your-server.de"
    a, _ = _stepped(rented, reviews={key: "approved"})
    assert (a.decision.action, a.decision.policy) == ("step_back", "none")
    assert [(s["key"], s["why"]) for s in a.attention] == [(key, "approved")]


def test_unproven_sender_that_starts_after_the_step_gives_no_step_back():
    """A rented name, a service on another account, an unnamed address: a forger can send these."""
    key = "static.77.2.0.192.clients.your-server.de"
    rented, _ = _stepped([_server(TODAY - timedelta(days=n), 8, policy="quarantine") for n in (2, 1)])
    assert rented.decision.action == "hold" and [s["key"] for s in rented.new_senders] == [key]
    service, _ = _stepped([_exact(TODAY - timedelta(days=n), 50, policy="quarantine") for n in (2, 1)])
    assert service.decision.action == "hold" and service.attention == []
    junk, _ = _stepped([_server(TODAY - timedelta(days=n), 8, policy="quarantine", ptr=None) for n in (2, 1)])
    assert junk.decision.action == "hold" and junk.attention == []


def test_own_server_under_a_policy_set_elsewhere_gives_no_step_back():
    since = TODAY - timedelta(days=40)
    records = [r for d in _days(100, 0) for r in _m365(d, policy="quarantine")]
    records += [_server(TODAY - timedelta(days=n), 8, policy="quarantine", ptr="web01.example.nl") for n in (2, 1)]
    a = _run(records, current_policy="quarantine", policy_since=since)
    assert a.decision.action == "hold"
    assert [s["why"] for s in a.attention] == ["own_name"]
