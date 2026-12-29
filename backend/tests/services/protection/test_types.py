from datetime import date

from app.services.protection.types import DayHit, Record, Simulation, Verdict


def test_real_hit_counts_only_real_senders():
    d = date(2026, 12, 1)
    sim = Simulation("reject", (DayHit(d, "a", Verdict.yours, 3), DayHit(d, "b", Verdict.forged, 9), DayHit(d, "c", Verdict.forwarded, 2)))
    assert sim.real_hit() == 3
    assert sim.forged_blocked() == 9


def test_dmarc_pass():
    r = Record(date(2026, 12, 1), "google.com", "192.0.2.1", 1, "example.nl", None, "none", False, True)
    assert r.dmarc_pass
