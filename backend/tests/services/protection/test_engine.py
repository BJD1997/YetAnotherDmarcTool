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
    assert out["decision"] == {"action": "hold", "policy": "none", "reasons": ["Fix Mailchimp first."]}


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
