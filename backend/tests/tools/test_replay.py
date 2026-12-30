"""The replay's own mechanics, on tiny hand-built datasets."""

import json
from datetime import date, timedelta
from types import SimpleNamespace

import pytest

from app.services.protection.types import Decision, DkimAuth, Record, SpfAuth
from tools.replay import replay as rp
from tools.replay import scenarios

D0 = date(2026, 3, 1)
DOMAIN = "klant.example"
REAL_IP, FORGER_IP, FORWARDER_IP = "192.0.2.10", "198.51.100.7", "203.0.113.9"
TRUTH = {f"ip:{REAL_IP}": "real", f"ip:{FORGER_IP}": "forged", f"ip:{FORWARDER_IP}": "forwarded"}


def day(n: int) -> date:
    return D0 + timedelta(days=n)


def ok(n: int, count: int = 10, ip: str = REAL_IP, reporter: str = "google.com") -> Record:
    return Record(day(n), reporter, ip, count, DOMAIN, DOMAIN, "none", True, True,
                  (DkimAuth(DOMAIN, "s1", "pass"),), (SpfAuth(DOMAIN, "mfrom", "pass"),), (), "none")


def bad(n: int, count: int = 10, ip: str = REAL_IP, reasons: tuple = ()) -> Record:
    return Record(day(n), "google.com", ip, count, DOMAIN, DOMAIN, "none", False, False,
                  (), (SpfAuth(DOMAIN, "mfrom", "fail"),), reasons, "none")


class FakeEngine:
    """Stands in for analyse and the watch: scripted answers, calls kept."""

    def __init__(self, monkeypatch, step_up_on=(), step_back_on_failure=False):
        self.step_up_on = {day(n) for n in step_up_on}
        self.step_back_on_failure = step_back_on_failure
        self.calls, self.watch_calls = [], []
        monkeypatch.setattr(rp, "analyse", self.analyse)
        monkeypatch.setattr(rp.watch, "should_step_back", self.should_step_back)

    def analyse(self, *, records, today, current_policy, policy_since, **_):
        self.calls.append(SimpleNamespace(today=today, records=list(records), policy=current_policy, since=policy_since))
        if today in self.step_up_on and current_policy != "reject":
            decision = Decision("step_up", {"none": "quarantine", "quarantine": "reject"}[current_policy], ("go",))
        else:
            decision = Decision("hold", current_policy, ("wait",))
        return SimpleNamespace(judged=[], decision=decision)

    def should_step_back(self, *, records_after, previous_policy, stepped_on, **_):
        self.watch_calls.append(SimpleNamespace(records=list(records_after), stepped_on=stepped_on, previous=previous_policy))
        if self.step_back_on_failure and any(not r.dmarc_pass for r in self.watch_calls[-1].records):
            return Decision("step_back", previous_policy, ("a known sender fails",))
        return None

    def call(self, n: int):
        return next(c for c in self.calls if c.today == day(n))


def run(records, options=rp.Options(warmup_days=2, lag_days=1), truth=TRUTH, start_policy="none"):
    return rp.replay_domain(DOMAIN, {"records": records, "truth": truth, "start_policy": start_policy}, options)


def test_the_engine_sees_only_reports_that_have_arrived(monkeypatch):
    engine = FakeEngine(monkeypatch)
    run([ok(n) for n in range(8)], rp.Options(warmup_days=2, lag_days=1))
    assert [c.today for c in engine.calls] == [day(n) for n in range(2, 8)]
    assert max(r.day for r in engine.call(5).records) == day(4)

    engine = FakeEngine(monkeypatch)
    run([ok(n) for n in range(8)], rp.Options(warmup_days=2, lag_days=3))
    assert engine.call(2).records == []
    assert max(r.day for r in engine.call(7).records) == day(4)


def test_only_the_window_is_passed_on(monkeypatch):
    engine = FakeEngine(monkeypatch)
    run([ok(n) for n in range(12)], rp.Options(warmup_days=2, lag_days=1, window_days=5))
    assert min(r.day for r in engine.call(11).records) >= day(6)


def test_a_step_up_changes_the_policy_the_next_day(monkeypatch):
    engine = FakeEngine(monkeypatch, step_up_on=[4])
    result = run([ok(n) for n in range(10)] + [bad(4, 3), bad(5, 7)])
    assert engine.call(4).policy == "none" and engine.call(4).since is None
    assert engine.call(5).policy == "quarantine" and engine.call(5).since == day(5)
    assert [(e.day, e.action, e.policy) for e in result.timeline if e.action == "step_up"] == [(day(4), "step_up", "quarantine")]
    # The message of day 4 was sent under none, the one of day 5 under quarantine.
    assert result.real_hit == 7
    assert result.days_to_quarantine == 5 and result.days_to_reject is None
    assert result.final_policy == "quarantine" and result.reached == "quarantine"


def test_two_steps_reach_reject(monkeypatch):
    FakeEngine(monkeypatch, step_up_on=[3, 6])
    result = run([ok(n) for n in range(10)])
    assert (result.days_to_quarantine, result.days_to_reject, result.step_ups) == (4, 7, 2)
    assert result.reached == "reject"


def test_hits_come_from_the_truth_not_from_the_disposition(monkeypatch):
    FakeEngine(monkeypatch, step_up_on=[3])
    records = [ok(n) for n in range(10)] + [
        bad(2, 5, FORGER_IP),  # at none: let through
        bad(6, 4),  # real, hit
        bad(6, 2, reasons=("mailing_list",)),  # spared by the receiver
        bad(7, 6, FORGER_IP),  # blocked
        bad(7, 3, FORWARDER_IP),  # forwarded, hit
        bad(8, 9, "192.0.2.200"),  # no truth: not counted
    ]
    result = run(records)
    assert all(r.disposition == "none" for r in records)
    assert (result.real_hit, result.forwarded_hit, result.forged_blocked, result.forged_let_through) == (4, 3, 6, 5)
    (hits,) = result.real_hits
    assert hits.key == "ip:192.0.2.0/24" and hits.by_day == {day(6): 4}


def test_known_senders_with_the_real_engine():
    """A clean small domain steps up on the first decision; a later failure of
    that sender is a hit on a known sender and the watch takes the step back."""
    records = [ok(n, 20, reporter=r) for n in range(30) for r in ("google.com", "Yahoo")]
    records = [r for r in records if r.day < day(20)] + [bad(n, 20) for n in range(20, 30)]
    result = run(records, rp.Options(warmup_days=14, lag_days=1))
    assert result.days_to_quarantine is None  # taken back
    assert [e.action for e in result.timeline if e.action != "hold"] == ["step_up", "step_back"]
    (back,) = result.step_backs
    assert back.day == day(21) and back.first_real_hit == day(20) and back.days_late == 1
    assert back.real_hit == 40 == result.real_hit == result.real_hit_known
    assert result.real_hits[0].verdict_at_step == "yours"
    assert result.final_policy == "none"


def test_a_step_back_is_applied_the_next_day(monkeypatch):
    engine = FakeEngine(monkeypatch, step_up_on=[3], step_back_on_failure=True)
    result = run([ok(n) for n in range(10)] + [bad(n, 2) for n in (2, 5, 6, 7, 8)])
    (back,) = result.step_backs
    # The failure of day 5 is seen on day 6.
    assert (back.day, back.from_policy, back.to_policy, back.stepped_on) == (day(6), "quarantine", "none", day(4))
    # Days 5 and 6 were under quarantine; from day 7 the policy is none again.
    assert back.real_hit == 4 == result.real_hit
    assert back.first_real_hit == day(5) and back.days_late == 1
    assert engine.call(7).policy == "none" and engine.call(7).since == day(7)
    assert result.final_policy == "none" and result.days_to_quarantine is None
    # The watch gets the reports from the first day of the new policy on.
    first = engine.watch_calls[0]
    assert first.stepped_on == day(4) and first.previous == "none"
    assert all(r.day >= day(4) for call in engine.watch_calls for r in call.records)
    # No decision is asked on the day of a step back.
    assert day(6) not in [c.today for c in engine.calls]


def test_the_watch_is_asked_once_a_day_and_says_where_to(monkeypatch):
    FakeEngine(monkeypatch, step_up_on=[3, 5], step_back_on_failure=True)
    result = run([ok(n) for n in range(12)] + [bad(8, 3)])
    # One step down a day; the watch of the first step takes over the day after.
    assert [(b.from_policy, b.to_policy, b.day) for b in result.step_backs] == [
        ("reject", "quarantine", day(9)), ("quarantine", "none", day(10)),
    ]
    assert (result.final_policy, result.real_hit) == ("none", 3)

    # Straight to the policy before the first step when the watch says so.
    def to_origin(*, records_after, origin_policy, **_):
        return Decision("step_back", origin_policy, ("broken",)) if any(not r.dmarc_pass for r in records_after) else None

    monkeypatch.setattr(rp.watch, "should_step_back", to_origin)
    result = run([ok(n) for n in range(12)] + [bad(8, 3)])
    assert [(b.from_policy, b.to_policy) for b in result.step_backs] == [("reject", "none")]
    assert result.final_policy == "none"


def test_reports_arrive_two_days_late_by_default():
    assert rp.Options().lag_days == 2


def test_hits_under_the_starting_policy_are_counted_apart(monkeypatch):
    FakeEngine(monkeypatch)
    result = run([ok(n) for n in range(6)] + [bad(3, 4), bad(4, 2, FORGER_IP)], start_policy="reject")
    assert (result.real_hit, result.real_hit_start_policy, result.forged_blocked_start_policy) == (0, 4, 2)


def test_reports_after_a_step_show_the_new_policy(monkeypatch):
    engine = FakeEngine(monkeypatch, step_up_on=[3])
    run([ok(n) for n in range(8)] + [bad(2, 1), bad(5, 1), bad(5, 1, reasons=("forwarded",))])
    seen = engine.call(7).records
    assert {(r.day, r.policy_p) for r in seen if r.day <= day(3)} == {(day(n), "none") for n in range(4)}
    assert {r.policy_p for r in seen if r.day >= day(4)} == {"quarantine"}
    late = [r for r in seen if r.day == day(5) and not r.dmarc_pass]
    assert sorted(r.disposition for r in late) == ["none", "quarantine"]

    engine = FakeEngine(monkeypatch, step_up_on=[3])
    run([ok(n) for n in range(8)], rp.Options(warmup_days=2, lag_days=1, follow_policy=False))
    assert {r.policy_p for r in engine.call(7).records} == {"none"}


def test_shadow_never_changes_the_policy(monkeypatch):
    engine = FakeEngine(monkeypatch, step_up_on=[3, 4, 6])
    result = run([ok(n) for n in range(9)] + [bad(7, 5)], rp.Options(warmup_days=2, lag_days=1, apply=False))
    assert {c.policy for c in engine.calls} == {"none"}
    assert (result.final_policy, result.real_hit, result.step_ups) == ("none", 0, 0)
    assert result.action_flips == 4  # hold, up, up, hold, up, hold


def test_truth_matchers_most_specific_first():
    truth = rp.Truth(DOMAIN, {
        "ip:192.0.2.0/24": "real", "ip:192.0.2.99": "forged", "env:bounce.lists.example": "forwarded",
        "svc:sendgrid": "real", "*": "forged",
    })
    assert truth.of(bad(0))[0] == "real"
    assert truth.of(bad(0, ip="192.0.2.99"))[0] == "forged"
    listed = Record(D0, "g", "203.0.113.1", 1, DOMAIN, "x@bounce.lists.example", "none", False, False)
    assert truth.of(listed)[0] == "forwarded"
    sendgrid = Record(D0, "g", "203.0.113.2", 1, DOMAIN, "a.example", "none", False, False, ptr="o1.ptr1.sendgrid.net")
    # Nothing of the customer on the row: the part of SendGrid not set up for the domain.
    assert truth.of(sendgrid) == ("real", "svc:sendgrid/other")
    assert truth.of(bad(0, ip="203.0.113.3"))[0] == "forged"
    assert rp.Truth(DOMAIN, None).of(bad(0))[0] is None
    with pytest.raises(ValueError):
        rp.Truth(DOMAIN, {"*": "maybe"})


def test_verdicts_are_scored_against_the_truth():
    records = [ok(n, 20, reporter=r) for n in range(20) for r in ("google.com", "Yahoo")]
    result = run(records, rp.Options(warmup_days=14, lag_days=1))
    assert result.confusion["real"]["yours"] == 19 * 40  # the last day has not arrived
    scored = rp.accuracy([result])
    assert scored["right_share"] == 1.0 and scored["wrong_per_1000"] == 0
    wrong = rp.DomainResult(DOMAIN, "none", "none", D0, D0, 0)
    wrong.confusion = {"real": {"yours": 900, "forged": 50, "unexplained": 30}, "forged": {"misconfigured": 20}, "forwarded": {}}
    scored = rp.accuracy([wrong])
    assert scored["right_share"] == 0.9 and scored["unexplained_share"] == 0.03
    assert (scored["wrong_per_1000"], scored["real_called_forged_per_1000"], scored["forged_called_real_per_1000"]) == (70, 50, 20)


def test_totals_and_json(monkeypatch):
    FakeEngine(monkeypatch, step_up_on=[3])
    result = rp.replay({
        "a.example": {"records": [ok(n) for n in range(8)], "start_policy": "none"},
        "b.example": {"records": [ok(n) for n in range(3)], "start_policy": "none"},
    }, rp.Options(warmup_days=2, lag_days=1))
    out = rp.to_dict(result)
    json.dumps(out)
    assert out["totals"]["reached_strict"] == 1 and out["totals"]["reached_strict_share"] == 0.5
    assert out["totals"]["median_days_to_strict"] == 4
    assert out["domains"]["a.example"]["timeline"][0]["day"] == day(2).isoformat()
    assert out["totals"]["accuracy"] is None
    assert "a.example" in rp.summary(result)


REPORT = """<?xml version="1.0"?>
<feedback>
  <report_metadata><org_name>{reporter}</org_name><date_range><begin>{begin}</begin><end>{end}</end></date_range></report_metadata>
  <policy_published><domain>klant.example</domain><p>{p}</p></policy_published>
  <record>
    <row><source_ip>192.0.2.10</source_ip><count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>{header_from}</header_from><envelope_from>klant.example</envelope_from></identifiers>
    <auth_results><dkim><domain>klant.example</domain><result>pass</result></dkim>
      <spf><domain>klant.example</domain><scope>mfrom</scope><result>pass</result></spf></auth_results>
  </record>
</feedback>"""


def _write_reports(folder, days=18):
    from datetime import datetime, timezone

    (folder / "sub").mkdir()
    for n in range(days):
        begin = int(datetime(2026, 3, 1 + n, tzinfo=timezone.utc).timestamp())
        for reporter in ("google.com", "Yahoo"):
            header_from = "news.klant.example" if n % 2 else "klant.example"
            text = REPORT.format(reporter=reporter, begin=begin, end=begin + 86400, p="quarantine", header_from=header_from)
            (folder / "sub" / f"{reporter}-{n}.xml").write_text(text)
    (folder / "notes.txt").write_text("not a report")


def test_load_dataset_groups_by_organisational_domain(tmp_path):
    _write_reports(tmp_path)
    (tmp_path / "truth.json").write_text(json.dumps({"klant.example": {"ip:192.0.2.10": "real"}}))
    dataset = rp.load_dataset(tmp_path)
    assert list(dataset) == ["klant.example"]
    entry = dataset["klant.example"]
    assert len(entry["records"]) == 36 and entry["start_policy"] == "quarantine"
    assert entry["truth"] == {"ip:192.0.2.10": "real"}

    (tmp_path / "truth.json").write_text(json.dumps({"klant.example": {"truth": {"*": "real"}, "start_policy": "none"}}))
    entry = rp.load_dataset(tmp_path)["klant.example"]
    assert entry["start_policy"] == "none" and entry["truth"] == {"*": "real"}


def test_cli(tmp_path, capsys):
    _write_reports(tmp_path)
    out = tmp_path / "out.json"
    assert rp.main([str(tmp_path), "--json", str(out)]) == 0
    assert "klant.example" in capsys.readouterr().out
    assert json.loads(out.read_text())["totals"]["domains"] == 1
    empty = tmp_path / "empty"
    empty.mkdir()
    assert rp.main([str(empty)]) == 1


def test_scenarios_are_the_same_on_every_build():
    spec = scenarios.SCENARIOS["dkim_breaks_at_quarantine"]
    assert spec["build"]() == spec["build"]()
    (entry,) = spec["build"]().values()
    assert set(entry["truth"].values()) <= set(rp.LABELS)
    small = scenarios.batch(count=3, days=20)
    assert small == scenarios.batch(count=3, days=20) and len(small) == 3
