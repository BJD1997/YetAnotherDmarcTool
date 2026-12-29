import json
from datetime import date, timedelta

from app.services.protection import memory as mem
from app.services.protection.types import Judgement, Record, SenderName, Stream, Verdict

TODAY = date(2026, 12, 20)


def day(days_ago):
    return TODAY - timedelta(days=days_ago)


def rec(days_ago, count=10, passes=False, ip="192.0.2.1", reasons=()):
    return Record(day(days_ago), "google.com", ip, count, "example.nl", None, "none", passes, False, reasons=reasons)


def judged(key, verdict, records, kind=None):
    return Stream("example.nl", SenderName(key, key.title(), kind, "spf"), list(records)), Judgement(verdict, 0.9, ())


def note(memory, streams, days_ago=0, **kwargs):
    return mem.update(memory, streams, today=day(days_ago), **kwargs)


def test_first_run_notes_every_sender_and_goes_to_json():
    streams = [judged("shop", Verdict.yours, [rec(3, passes=True), rec(1, passes=True)]),
               judged("exact", Verdict.misconfigured, [rec(5, 40)])]
    m = note(None, streams, current_policy="none", open_real={"exact": {"fixed": None}})
    assert json.loads(json.dumps(m)) == m
    assert m["version"] == mem.VERSION and m["updated"] == TODAY.isoformat()
    assert m["senders"]["shop"] == {
        "name": "Shop", "first": day(3).isoformat(), "last": day(1).isoformat(), "days": 2, "gap": 2,
        "verdict": "yours", "since": TODAY.isoformat(), "yours": TODAY.isoformat(),
    }
    exact = m["senders"]["exact"]
    assert (exact["open"], exact["hit"], exact["failed"], exact["verdict"]) == (day(5).isoformat(), day(5).isoformat(), 40, "misconfigured")
    assert "yours" not in exact
    assert m["domain"] == {"policy": "none", "since": TODAY.isoformat()}


def test_the_given_memory_is_not_changed():
    m = note(None, [judged("shop", Verdict.yours, [rec(3, passes=True)])])
    before = json.dumps(m)
    note(m, [judged("shop", Verdict.misconfigured, [rec(1)])], open_real={"shop": {"fixed": None}})
    assert json.dumps(m) == before


def test_days_and_pauses_add_up_across_runs():
    m = note(None, [judged("vps", Verdict.unexplained, [rec(60)])], days_ago=59)
    m = note(m, [judged("vps", Verdict.unexplained, [rec(60), rec(30)])], days_ago=29)
    m = note(m, [judged("vps", Verdict.unexplained, [rec(30), rec(0)])])
    vps = m["senders"]["vps"]
    assert (vps["days"], vps["gap"], vps["hit_gap"], vps["first"], vps["last"]) == (3, 30, 30, day(60).isoformat(), TODAY.isoformat())
    assert vps["open"] == day(60).isoformat()
    # The same day seen again adds nothing.
    again = note(m, [judged("vps", Verdict.unexplained, [rec(0)])])
    assert again["senders"]["vps"]["days"] == 3


def test_verdict_keeps_the_day_it_began():
    m = note(None, [judged("vps", Verdict.unexplained, [rec(9)])], days_ago=8)
    m = note(m, [judged("vps", Verdict.unexplained, [rec(9), rec(5)])], days_ago=4)
    assert m["senders"]["vps"]["since"] == day(8).isoformat()
    m = note(m, [judged("vps", Verdict.forged, [rec(9), rec(5)])])
    assert (m["senders"]["vps"]["verdict"], m["senders"]["vps"]["since"]) == ("forged", TODAY.isoformat())
    assert "open" not in m["senders"]["vps"]  # a forgery is not waited for


def test_open_ends_when_fixed_reviewed_or_passing():
    start = note(None, [judged("exact", Verdict.misconfigured, [rec(5, 40)])], open_real={"exact": {"fixed": None}})
    assert "open" in start["senders"]["exact"]
    fixed = note(start, [judged("exact", Verdict.misconfigured, [rec(5, 40)])], open_real={"exact": {"fixed": day(3)}})
    assert "open" not in fixed["senders"]["exact"]
    for review in ("blocked", "ignored", "archived"):
        closed = note(start, [], reviews={"exact": review})
        assert "open" not in closed["senders"]["exact"] and "failed" not in closed["senders"]["exact"]
    approved = note(start, [], reviews={"exact": "approved"})
    assert "open" in approved["senders"]["exact"]  # approved and still wrong: still to fix
    passing = note(start, [judged("exact", Verdict.yours, [rec(1, passes=True)])])
    assert "open" not in passing["senders"]["exact"]


def test_sender_out_of_the_window_stays_as_it_was():
    m = note(None, [judged("exact", Verdict.misconfigured, [rec(5, 40)])], days_ago=4, open_real={"exact": {"fixed": None}})
    later = note(m, [judged("shop", Verdict.yours, [rec(1, passes=True)])])
    assert later["senders"]["exact"] == m["senders"]["exact"]


def test_spared_and_passed_on_mail_is_no_failure():
    spared = note(None, [judged("list", Verdict.forwarded, [rec(2, reasons=("mailing_list",))])])
    assert "hit" not in spared["senders"]["list"]


def test_old_senders_are_forgotten():
    m = note(None, [judged("old", Verdict.misconfigured, [rec(mem.FORGET_AFTER_DAYS + 1)]),
                    judged("kept", Verdict.misconfigured, [rec(mem.FORGET_AFTER_DAYS)])])
    assert set(m["senders"]) == {"kept"}


def test_pooled_networks_are_kept_small_and_by_first_day():
    pool = judged(mem.POOL_KEY, Verdict.forged, [rec(4, ip="203.0.113.7"), rec(3, ip="203.0.113.9"), rec(4, ip="198.51.100.1")])
    m = note(None, [pool])
    assert m["senders"] == {}
    assert m["fragments"] == {"ip:203.0.113.0/24": day(4).isoformat(), "ip:198.51.100.0/24": day(4).isoformat()}
    assert mem.first_seen(m) == {"ip:203.0.113.0/24": day(4), "ip:198.51.100.0/24": day(4)}
    # Out of the pool later: a sender of its own, its first day kept.
    own = judged("ip:203.0.113.0/24", Verdict.unexplained, [rec(4, ip="203.0.113.7"), rec(0, ip="203.0.113.7")])
    m = note(m, [own])
    assert "ip:203.0.113.0/24" not in m["fragments"]
    assert mem.first_seen(m)["ip:203.0.113.0/24"] == day(4)


def test_fragments_are_capped(monkeypatch):
    monkeypatch.setattr(mem, "MAX_FRAGMENTS", 3)
    pool = judged(mem.POOL_KEY, Verdict.forged, [rec(n, ip=f"203.0.{n}.7") for n in range(1, 8)])
    m = note(None, [pool])
    assert set(m["fragments"]) == {"ip:203.0.1.0/24", "ip:203.0.2.0/24", "ip:203.0.3.0/24"}  # the latest


def test_known_keys_are_senders_that_were_yours():
    m = note(None, [judged("shop", Verdict.yours, [rec(3, passes=True)]), judged("vps", Verdict.unexplained, [rec(3)]),
                    judged("crm", Verdict.misconfigured, [rec(3)])], reviews={"crm": "approved"})
    m = note(m, [judged("shop", Verdict.misconfigured, [rec(1)])], open_real={"shop": {"fixed": None}})
    assert mem.known_keys(m) == {"shop": "Shop", "crm": "Crm"}
    assert mem.known_keys(m, {"shop": "blocked"}) == {"crm": "Crm"}
    assert mem.known_keys(None) == {} and mem.known_keys({"version": 99}) == {}


def test_step_up_and_step_back_are_noted():
    m = note(None, [], days_ago=40, current_policy="none")
    m = note(m, [], days_ago=30, current_policy="quarantine")
    assert m["domain"] == {"policy": "quarantine", "since": day(30).isoformat(), "origin": "none"}
    m = note(m, [], days_ago=15, current_policy="reject", policy_since=day(16))
    assert (m["domain"]["policy"], m["domain"]["since"], m["domain"]["origin"]) == ("reject", day(16).isoformat(), "none")
    m = note(m, [], days_ago=2, current_policy="none", back_causes={"shop": "Shop"})
    assert m["domain"]["back"] == {"day": day(2).isoformat(), "from": "reject", "to": "none", "causes": {"shop": "Shop"}}
    assert "origin" not in m["domain"]
    # The causes named on the day of the step back stay.
    m = note(m, [], current_policy="none", back_causes={})
    assert m["domain"]["back"]["causes"] == {"shop": "Shop"}


def test_step_back_by_one_keeps_the_origin():
    m = note(None, [], days_ago=40, current_policy="none")
    m = note(m, [], days_ago=30, current_policy="quarantine")
    m = note(m, [], days_ago=20, current_policy="reject")
    m = note(m, [], days_ago=10, current_policy="quarantine")
    assert m["domain"]["origin"] == "none" and m["domain"]["back"]["to"] == "quarantine"


def test_unusable_memory_starts_again():
    for bad in (None, {}, {"version": 0, "senders": {}}, {"version": mem.VERSION}, "x"):
        assert not mem.usable(bad)
        assert note(bad, [])["senders"] == {}


def test_known_keys_can_leave_out_new_senders():
    m = note(None, [judged("shop", Verdict.yours, [rec(50, passes=True)]), judged("new", Verdict.yours, [rec(5, passes=True)])])
    assert set(mem.known_keys(m, seen_before=day(29))) == {"shop"}
