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
        "rate": 0.0, "peak": 0.0,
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


# --- version 2: what failed before the step, named servers, pooled senders


def test_a_version_1_memory_still_loads():
    old = {"version": 1, "updated": day(1).isoformat(), "domain": {"policy": "none", "since": day(50).isoformat()},
           "senders": {"shop": {"name": "Shop", "first": day(50).isoformat(), "last": day(1).isoformat(), "days": 9,
                                "gap": 7, "verdict": "yours", "since": day(50).isoformat(), "yours": day(1).isoformat()}},
           "fragments": {"ip:203.0.113.0/24": day(20).isoformat()}}
    assert mem.usable(old) and mem.known_keys(old) == {"shop": "Shop"}
    m = note(old, [judged("shop", Verdict.yours, [rec(0, passes=True)])], current_policy="none")
    assert m["version"] == 2 == mem.VERSION
    assert (m["senders"]["shop"]["first"], m["senders"]["shop"]["days"]) == (day(50).isoformat(), 10)
    assert m["fragments"] == old["fragments"]
    assert not mem.usable({"version": 3, "senders": {}})


def test_the_share_that_failed_before_is_kept_from_the_step_on():
    shop = [rec(n, 100, passes=True) for n in range(40, 1, -1)] + [rec(20, 120)]  # 3%
    gone = [rec(80, 13)]
    streams = [judged("shop", Verdict.yours, shop), judged("gone", Verdict.unexplained, gone)]
    m = note(None, streams, days_ago=1, current_policy="none")
    assert m["senders"]["shop"]["rate"] == 0.0299 and "base" not in m["senders"]["shop"]
    m = note(m, streams, current_policy="quarantine")
    assert (m["senders"]["shop"]["base"], m["senders"]["shop"]["base_peak"]) == (0.0299, 0.1)
    # Away for more than a month at the step: it was not being hit.
    assert (m["senders"]["gone"]["rate"], m["senders"]["gone"]["base"]) == (1.0, 0.0)
    # A second step keeps the first share; back at none it is dropped.
    worse = [judged("shop", Verdict.yours, shop + [rec(0, 500)])]
    m = note(m, worse, days_ago=-1, current_policy="reject")
    assert m["senders"]["shop"]["base"] == 0.0299
    m = note(m, worse, days_ago=-2, current_policy="none")
    assert "base" not in m["senders"]["shop"] and "base_peak" not in m["senders"]["shop"]


def test_a_step_back_remembers_the_senders_that_failed_the_day_before():
    shop = [judged("shop", Verdict.yours, [rec(1, passes=True)])]
    m = note(None, shop, days_ago=3, current_policy="reject")
    m = note(m, shop, days_ago=2, current_policy="reject", back_causes={"shop": "Shop"}, back_low={"shop": 0.03})
    assert m["domain"]["failing"] == {"day": day(2).isoformat(), "causes": {"shop": "Shop"}, "low": {"shop": 0.03}}
    # The day after, at quarantine, nothing fails yet.
    m = note(m, shop, days_ago=1, current_policy="quarantine")
    assert m["domain"]["back"] == {"day": day(1).isoformat(), "from": "reject", "to": "quarantine",
                                   "causes": {"shop": "Shop"}, "low": {"shop": 0.03}}
    assert "failing" not in m["domain"]


def test_a_named_server_with_the_own_bounce_address_is_marked():
    row = Record(day(3), "google.com", "192.0.2.1", 13, "example.nl", "example.nl", "none", False, False, ptr="static.host.example")
    m = note(None, [judged("static.host.example", Verdict.unexplained, [row])], current_policy="none")
    assert m["senders"]["static.host.example"]["own_bounce"] is True
    m = note(None, [judged("other", Verdict.unexplained, [rec(3)])], current_policy="none")
    assert "own_bounce" not in m["senders"]["other"]


def test_a_pooled_sender_is_remembered_by_its_key_and_keeps_its_first_day():
    from app.services.protection.streams import POOL

    stray = Record(day(9), "google.com", "198.18.1.7", 1, "example.nl", None, "none", False, False)
    own = judged("ip:198.18.1.0/24", Verdict.unexplained, [stray])
    m = note(None, [own], days_ago=8, current_policy="none")
    assert "ip:198.18.1.0/24" in m["senders"]
    pooled = (Stream("example.nl", POOL, [stray]), Judgement(Verdict.forged, 0.4, ()))
    m = note(m, [pooled], days_ago=2, current_policy="none")
    assert "ip:198.18.1.0/24" not in m["senders"]
    assert m["fragments"] == {"ip:198.18.1.0/24": day(9).isoformat()}
    assert mem.first_seen(m) == {"ip:198.18.1.0/24": day(9)}
    # It comes back: its own sender again, first seen on the old day.
    back = Record(day(1), "google.com", "198.18.1.7", 1, "example.nl", None, "none", False, False)
    m = note(m, [judged("ip:198.18.1.0/24", Verdict.unexplained, [back])], current_policy="none")
    assert m["senders"]["ip:198.18.1.0/24"]["first"] == day(9).isoformat() and m["fragments"] == {}
