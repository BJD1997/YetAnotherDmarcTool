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


def test_sp_covers_mail_for_a_subdomain():
    row = dict(day=date(2026, 12, 1), reporter="google.com", source_ip="192.0.2.1", count=1, envelope_from=None,
               disposition="none", dkim_aligned=False, spf_aligned=False, policy_p="reject")
    assert Record(header_from="example.nl", policy_sp="none", **row).published == "reject"
    assert Record(header_from="news.example.nl", policy_sp="none", subdomain=True, **row).published == "none"
    assert Record(header_from="news.example.nl", subdomain=True, **row).published == "reject"
