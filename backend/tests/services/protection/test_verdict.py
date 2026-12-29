from datetime import date, timedelta

import pytest

from app.services.protection import sender_map
from app.services.protection.types import DkimAuth, Record, SenderName, SpfAuth, Stream, Verdict
from app.services.protection.verdict import features, judge

DOMAIN = "example.nl"
START = date(2026, 11, 1)

MAP = {
    "sendgrid.net": ("SendGrid", "Marketing"),
    "factuurdienst.nl": ("Factuurdienst", "Finance"),
    "outlook.com": ("Microsoft 365", "Email Provider"),
    "google.com": ("Google", "Email Provider"),
    "cheapvps.com": ("CheapVPS", "IaaS"),
    "webhoster.nl": ("Webhoster", "Web Host"),
}

M365 = SenderName("svc:microsoft 365", "Microsoft 365", "Email Provider", "pattern")
GOOGLE = SenderName("svc:google", "Google", "Email Provider", "ptr")
SENDGRID = SenderName("svc:sendgrid", "SendGrid", "Marketing", "pattern")
UNNAMED = SenderName("ip:203.0.113.0/24", "203.0.113.0/24", None, "ip")

OWN_PASS = DkimAuth(DOMAIN, "selector1", "pass")
OWN_FAIL = DkimAuth(DOMAIN, "selector1", "fail")
OWN_SPF_FAIL = SpfAuth(DOMAIN, "mfrom", "softfail")


@pytest.fixture(autouse=True)
def small_map(monkeypatch):
    monkeypatch.setattr(sender_map, "lookup", lambda base: MAP.get(base))


def rec(day=0, ip="203.0.113.5", count=1, *, reporter="google.com", env=None, disp="none", dkim_ok=False, spf_ok=False, dkim=(), spf=(), reasons=(), p="none", ptr=None):
    return Record(START + timedelta(days=day), reporter, ip, count, DOMAIN, env, disp, dkim_ok, spf_ok, tuple(dkim), tuple(spf), tuple(reasons), p, ptr)


def stream(sender, records):
    return Stream(DOMAIN, sender, list(records))


def aligned(day, ip="40.107.1.1", count=20, reporter="google.com"):
    return rec(day, ip, count, reporter=reporter, env=DOMAIN, dkim_ok=True, spf_ok=True, dkim=[OWN_PASS], spf=[SpfAuth(DOMAIN, "mfrom", "pass")])


def plain(day, ip="203.0.113.5", count=1, **kw):
    """Nothing passes for anybody."""
    return rec(day, ip, count, spf=[SpfAuth("random.example", "mfrom", "fail")], **kw)


# --- features


def test_features_counts():
    s = stream(
        M365,
        [
            aligned(0, count=10),
            rec(1, "40.107.1.2", 4, dkim_ok=True, dkim=[OWN_PASS], spf=[OWN_SPF_FAIL]),
            rec(1, "40.107.1.3", 3, reporter="yahoo.com", env=DOMAIN, dkim=[OWN_FAIL], spf=[OWN_SPF_FAIL], reasons=["mailing_list"]),
            rec(2, "40.107.1.3", 2, disp="quarantine", spf=[SpfAuth("other.example", "mfrom", "pass")]),
            rec(2, "40.107.1.4", 1, disp="reject", p="reject"),
        ],
    )
    f = features(s)
    assert (f.volume, f.passing, f.failing) == (20, 14, 6)
    assert (f.dkim_aligned, f.spf_aligned, f.dkim_only, f.own_dkim_pass) == (14, 10, 4, 14)
    assert (f.fail_own_dkim, f.fail_reasoned, f.fail_mailing_list, f.fail_envelope_own) == (3, 3, 3, 3)
    assert (f.fail_other_auth, f.fail_service_auth, f.fail_no_auth) == (2, 0, 4)
    assert f.fail_blocked == 2  # a block under p=reject was not the receiver's own choice
    assert (f.days, f.reporters, f.ips, f.ip_days) == (3, 2, 4, 5)
    assert (f.first_day, f.last_day) == (START, START + timedelta(days=2))
    assert f.top_day_share == 0.5
    assert f.pass_share == 0.7


def test_helo_pass_is_no_authentication():
    f = features(stream(UNNAMED, [rec(spf=[SpfAuth("sendgrid.net", "helo", "pass")])]))
    assert (f.fail_other_auth, f.fail_no_auth) == (0, 1)


def test_parent_domain_signature_is_own():
    s = Stream("mail.example.nl", UNNAMED, [rec(dkim=[OWN_FAIL])])
    assert features(s).fail_own_dkim == 1


# --- yours


def test_clean_m365_is_yours():
    s = stream(M365, [aligned(d, f"40.107.1.{d % 6}", 15, reporter=["google.com", "outlook.com", "yahoo.com"][d % 3]) for d in range(30)])
    j = judge(s)
    assert j.verdict is Verdict.yours
    assert j.confidence > 0.9
    assert j.fix is None
    assert "450 of 450 messages passed DMARC" in j.reasons[0]


def test_small_stream_with_one_failure_is_yours():
    s = stream(M365, [aligned(d, count=3) for d in range(4)] + [plain(2, "40.107.1.1")])
    assert judge(s).verdict is Verdict.yours


def test_two_messages_one_failing_is_not_yours():
    s = stream(M365, [aligned(0, count=1), plain(0, "40.107.1.1")])
    assert judge(s).verdict is not Verdict.yours


def test_mostly_passing_names_the_failing_rest():
    s = stream(SENDGRID, [aligned(d, "149.72.1.1", 9) for d in range(10)] + [rec(d, "149.72.1.1", 1, spf=[SpfAuth("sendgrid.net", "mfrom", "pass")]) for d in range(10)])
    j = judge(s)
    assert j.verdict is Verdict.yours
    assert any("remaining 10 messages failed" in r for r in j.reasons)
    assert j.confidence < judge(stream(SENDGRID, [aligned(d, "149.72.1.1", 10) for d in range(10)])).confidence


def test_mailbox_provider_mostly_yours_rest_looks_forwarded():
    own = [aligned(d, f"40.107.1.{d % 5}", 30) for d in range(20)]
    passed_on = [rec(d, f"40.107.9.{d}", 2, spf=[SpfAuth("tenant.example", "mfrom", "pass")]) for d in range(20)]
    j = judge(stream(M365, own + passed_on))
    assert j.verdict is Verdict.yours
    assert any("passed on" in r for r in j.reasons)


# --- misconfigured


def esp_records(days, per_day=40):
    return [
        rec(d, "149.72.1.1", per_day, env="bounces.sendgrid.net", spf=[SpfAuth("bounces.sendgrid.net", "mfrom", "pass")], dkim=[DkimAuth("sendgrid.net", "smtpapi", "pass")])
        for d in range(days)
    ]


def test_esp_with_own_bounce_domain_and_dkim_is_misconfigured():
    j = judge(stream(SENDGRID, esp_records(12)))
    assert j.verdict is Verdict.misconfigured
    assert "SendGrid" in j.fix and DOMAIN in j.fix and "DKIM" in j.fix
    assert "480 of 480" in j.reasons[0]
    assert any("confirm it is yours" in r for r in j.reasons)


def test_service_known_only_through_the_map():
    """Named by its rented server; the bounce domain is what identifies it."""
    host = SenderName("mta7.cheapvps.com", "mta7.cheapvps.com", "IaaS", "ptr")
    records = [rec(d, "198.51.100.7", 10, spf=[SpfAuth("mail.factuurdienst.nl", "mfrom", "pass")]) for d in range(5)]
    j = judge(stream(host, records))
    assert j.verdict is Verdict.misconfigured
    assert "Factuurdienst" in j.fix


def test_yearly_invoice_run_on_one_day_is_misconfigured():
    finance = SenderName("svc:factuurdienst", "Factuurdienst", "Finance", "spf")
    records = [rec(0, "198.51.100.7", 300, reporter=r, spf=[SpfAuth("out.factuurdienst.nl", "mfrom", "pass")], dkim=[DkimAuth("factuurdienst.nl", "s1", "pass")]) for r in ("google.com", "outlook.com")]
    j = judge(stream(finance, records))
    assert j.verdict is Verdict.misconfigured
    assert j.fix


def web_server(days, **kw):
    return [rec(d, "198.51.100.20", 6, reporter=["google.com", "outlook.com"][d % 2], env=DOMAIN, spf=[OWN_SPF_FAIL], **kw) for d in range(days)]


def test_own_web_server_with_envelope_in_own_domain_is_misconfigured():
    web = SenderName("svc:webhoster", "Webhoster", "Web Host", "ptr")
    j = judge(stream(web, web_server(20)))
    assert j.verdict is Verdict.misconfigured
    assert "198.51.100.20" in j.fix and "SPF" in j.fix
    assert j.fix.startswith("If this is your server")


def test_server_named_in_own_domain_is_misconfigured_on_day_one():
    own_host = SenderName(DOMAIN, DOMAIN, None, "ptr")
    j = judge(stream(own_host, web_server(1, ptr="web01.example.nl")))
    assert j.verdict is Verdict.misconfigured
    assert j.confidence > judge(stream(SenderName("svc:webhoster", "Webhoster", "Web Host", "ptr"), web_server(20))).confidence


def test_half_set_up_service_is_misconfigured():
    s = stream(SenderName("mailer.example", "mailer.example", None, "ptr"), [aligned(d, "198.51.100.9", 5) for d in range(10)] + [plain(d, "198.51.100.9", 5) for d in range(10)])
    j = judge(s)
    assert j.verdict is Verdict.misconfigured
    assert any(r.startswith("Mixed") for r in j.reasons) or any("50 of 100" in r for r in j.reasons)


# --- forwarded


def test_mailing_list_is_forwarded():
    uni = SenderName("svc:universiteit", "Universiteit", "Education", "ptr")
    records = [rec(d, "192.0.2.10", 3, env="lists.uni.example", dkim=[OWN_FAIL], spf=[SpfAuth("lists.uni.example", "mfrom", "pass")], reasons=["mailing_list"]) for d in range(0, 28, 2)]
    j = judge(stream(uni, records))
    assert j.verdict is Verdict.forwarded
    assert "mailing list" in j.reasons[0]
    assert j.fix is None


def test_mailing_list_at_isp_without_receiver_reason():
    isp = SenderName("svc:kabelnet", "Kabelnet", "ISP", "ptr")
    records = [rec(d, f"192.0.2.{d % 4}", 1, dkim=[OWN_FAIL], spf=[OWN_SPF_FAIL], env=DOMAIN) for d in range(12)]
    assert judge(stream(isp, records)).verdict is Verdict.forwarded


def test_plain_forwarding_through_mailbox_provider_is_forwarded():
    records = [rec(d, f"209.85.220.{d}", 2, env=DOMAIN, dkim_ok=True, dkim=[OWN_PASS], spf=[OWN_SPF_FAIL]) for d in range(25)]
    j = judge(stream(GOOGLE, records))
    assert j.verdict is Verdict.forwarded
    assert "50 of 50" in j.reasons[0]


def test_dkim_only_in_volume_from_provider_is_yours():
    """A customer on Google with DKIM but no SPF entry sends in volume per server."""
    records = [rec(d, f"209.85.220.{d % 3}", 80, env=DOMAIN, dkim_ok=True, dkim=[OWN_PASS], spf=[OWN_SPF_FAIL]) for d in range(25)]
    assert judge(stream(GOOGLE, records)).verdict is Verdict.yours


def test_provider_forwarding_under_its_own_bounce_address():
    records = [rec(d, f"209.85.220.{d}", 1, env="gmail.com", spf=[SpfAuth("gmail.com", "mfrom", "pass")]) for d in range(10)]
    j = judge(stream(GOOGLE, records))
    assert j.verdict is Verdict.forwarded
    assert j.confidence < 0.6


def test_mixed_provider_stream_mostly_forwarded_says_so():
    own = [aligned(d, "40.107.1.1", 3) for d in range(10)]
    passed_on = [rec(d, f"40.107.9.{d}", 7, dkim=[OWN_FAIL], spf=[SpfAuth("tenant.example", "mfrom", "pass")], reasons=["forwarded"]) for d in range(10)]
    j = judge(stream(M365, own + passed_on))
    assert j.verdict is Verdict.forwarded
    assert any(r.startswith("Mixed: 30 of 100") for r in j.reasons)


# --- forged


def test_blocked_burst_from_unnamed_addresses_is_forged():
    records = [plain(0, f"203.0.113.{i}", 40, reporter=["google.com", "yahoo.com"][i % 2], disp="reject" if i % 2 else "none") for i in range(8)]
    j = judge(stream(UNNAMED, records))
    assert j.verdict is Verdict.forged
    assert j.fix is None
    assert 1 <= len(j.reasons) <= 4


def test_receivers_blocking_by_themselves_adds_weight():
    quiet = [plain(d, count=2) for d in range(4)]
    blocked = [plain(d, count=2, disp="reject") for d in range(4)]
    assert judge(stream(UNNAMED, quiet)).verdict is Verdict.unexplained
    assert judge(stream(UNNAMED, blocked)).verdict is Verdict.forged


def test_forged_envelope_in_own_domain_from_unnamed_burst_is_forged():
    """Forgers usually put the customer's domain in the bounce address too."""
    records = [rec(0, f"203.0.113.{i}", 50, env=DOMAIN, disp="quarantine", spf=[SpfAuth(DOMAIN, "mfrom", "fail")]) for i in range(4)]
    assert judge(stream(UNNAMED, records)).verdict is Verdict.forged


# --- unexplained


def test_steady_unnamed_sender_stays_unexplained():
    records = [plain(d, "203.0.113.5", 2, reporter=["google.com", "outlook.com", "yahoo.com"][d % 3]) for d in range(0, 40, 2)]
    j = judge(stream(UNNAMED, records))
    assert j.verdict is Verdict.unexplained
    assert any("forgotten server" in r for r in j.reasons)


def test_one_day_unknown_is_unexplained():
    j = judge(stream(UNNAMED, [plain(0, count=3)]))
    assert j.verdict is Verdict.unexplained
    assert any("One day" in r for r in j.reasons)
    named = SenderName("smallhost.example", "smallhost.example", None, "ptr")
    assert judge(stream(named, [plain(0, count=60)])).verdict is Verdict.unexplained


def test_no_records():
    j = judge(stream(UNNAMED, []))
    assert (j.verdict, j.confidence) == (Verdict.unexplained, 0.0)


# --- reviews


def test_approved_and_passing_is_yours():
    j = judge(stream(M365, [aligned(0)]), {M365.key: "approved"})
    assert (j.verdict, j.confidence) == (Verdict.yours, 1.0)


def test_approved_and_failing_is_misconfigured_with_fix():
    records = [plain(0, f"203.0.113.{i}", 40) for i in range(8)]
    j = judge(stream(UNNAMED, records), {UNNAMED.key: "approved"})
    assert j.verdict is Verdict.misconfigured
    assert j.fix == f"Have 203.0.113.0/24 sign with DKIM for {DOMAIN}, or add its servers to SPF."
    j = judge(stream(SENDGRID, esp_records(3)), {SENDGRID.key: "approved"})
    assert j.fix.startswith("In SendGrid, turn on DKIM signing")


def test_blocked_is_forged_even_when_passing():
    j = judge(stream(M365, [aligned(0)]), {M365.key: "blocked"})
    assert (j.verdict, j.confidence) == (Verdict.forged, 1.0)


def test_ignored_archived_and_other_keys_judge_normally():
    s = stream(SENDGRID, esp_records(12))
    for reviews in ({SENDGRID.key: "ignored"}, {SENDGRID.key: "archived"}, {"other": "blocked"}, {}):
        assert judge(s, reviews).verdict is Verdict.misconfigured


# --- what a forger can try


def test_forger_passing_spf_for_own_domain_is_not_misconfigured():
    host = SenderName("vps77.cheapvps.com", "vps77.cheapvps.com", "IaaS", "ptr")
    records = [rec(d, "198.51.100.77", 30, env="bad.example", spf=[SpfAuth("bad.example", "mfrom", "pass")], dkim=[DkimAuth("bad.example", "x", "pass")]) for d in range(10)]
    j = judge(stream(host, records))
    assert j.verdict is Verdict.unexplained
    assert j.fix is None
    assert any("proves nothing" in r for r in j.reasons)


def test_forger_named_by_own_unmapped_domain_is_not_misconfigured():
    named = SenderName("bad.example", "bad.example", None, "spf")
    records = [rec(d, "203.0.113.5", 30, spf=[SpfAuth("bad.example", "mfrom", "pass")]) for d in range(10)]
    assert judge(stream(named, records)).verdict is Verdict.unexplained


def test_pass_for_mailbox_provider_or_rented_host_is_no_service():
    """Anybody can open a mailbox or rent a server."""
    records = [rec(d, "209.85.220.41", 30, spf=[SpfAuth("google.com", "mfrom", "pass")]) for d in range(10)]
    j = judge(stream(GOOGLE, records))
    assert j.verdict is Verdict.unexplained
    host = SenderName("vps77.cheapvps.com", "vps77.cheapvps.com", "IaaS", "ptr")
    records = [rec(d, "198.51.100.77", 30, spf=[SpfAuth("vps77.cheapvps.com", "mfrom", "pass")]) for d in range(10)]
    assert judge(stream(host, records)).verdict is Verdict.unexplained


def test_forger_through_a_real_esp_account_is_misconfigured_with_warning():
    """Reports cannot tell this from the customer's own account: safe side."""
    j = judge(stream(SENDGRID, esp_records(2, per_day=200)))
    assert j.verdict is Verdict.misconfigured
    assert j.fix.startswith("If you send through SendGrid")
    assert any("confirm it is yours" in r for r in j.reasons)


def test_fake_signature_of_own_domain_does_not_make_it_forwarded():
    records = [rec(0, f"203.0.113.{i}", 40, dkim=[OWN_FAIL]) for i in range(8)]
    j = judge(stream(UNNAMED, records))
    assert j.verdict is Verdict.unexplained
    assert any("imitation" in r for r in j.reasons)


def test_forged_envelope_from_named_server_in_burst_is_not_misconfigured():
    named = SenderName("smallhost.example", "smallhost.example", None, "ptr")
    two_days = [rec(d, "198.51.100.20", 80, env=DOMAIN, spf=[OWN_SPF_FAIL]) for d in range(2)]
    assert judge(stream(named, two_days)).verdict is Verdict.unexplained
    blocked = web_server(20, disp="quarantine")
    assert judge(stream(named, blocked)).verdict is not Verdict.misconfigured


def test_envelope_in_own_domain_at_mailbox_provider_is_not_misconfigured():
    """Forwarding keeps the bounce address, so this proves no server of the customer."""
    records = [rec(d, "209.85.220.41", 30, env=DOMAIN, spf=[OWN_SPF_FAIL]) for d in range(10)]
    assert judge(stream(GOOGLE, records)).verdict is Verdict.unexplained


def test_a_little_passing_mail_does_not_whitewash_a_stream():
    records = [aligned(0, "203.0.113.5", 2)] + [plain(d, "203.0.113.5", 49) for d in range(2)]
    j = judge(stream(UNNAMED, records))
    assert j.verdict not in (Verdict.yours, Verdict.misconfigured)


def test_forged_never_when_part_passes():
    records = [aligned(0, "203.0.113.5", 10)] + [plain(0, f"203.0.113.{i}", 40, disp="reject") for i in range(8)]
    assert judge(stream(UNNAMED, records)).verdict is Verdict.unexplained


def test_reasons_are_one_to_four_sentences():
    cases = [
        stream(M365, [aligned(0)]),
        stream(SENDGRID, esp_records(12)),
        stream(UNNAMED, [plain(0, count=3)]),
        stream(UNNAMED, [plain(0, f"203.0.113.{i}", 40, disp="reject") for i in range(8)]),
    ]
    for s in cases:
        j = judge(s)
        assert 1 <= len(j.reasons) <= 4
        assert 0 <= j.confidence <= 1


# --- a new server and the scattered pool


def test_new_unnamed_server_without_receiver_blocks_is_unexplained():
    """Could be the customer's new server on its first days."""
    burst = [plain(d, f"203.0.113.{i}", 40) for d in range(2) for i in range(4)]
    assert judge(stream(UNNAMED, burst)).verdict is Verdict.unexplained
    recurring = [plain(d, "203.0.113.5", 40) for d in range(5)]
    assert judge(stream(UNNAMED, recurring)).verdict is Verdict.unexplained


def test_blocks_under_an_enforcing_policy_are_not_the_receivers_choice():
    records = [plain(0, f"203.0.113.{i}", 40, disp="quarantine", p="quarantine") for i in range(8)]
    assert judge(stream(UNNAMED, records)).verdict is Verdict.unexplained


def pool(networks, count=4, **kw):
    from app.services.protection.streams import POOL

    return stream(POOL, [plain(n % 3, f"198.18.{n}.7", count, **kw) for n in range(networks)])


def test_pool_of_many_networks_is_forged():
    j = judge(pool(27, count=12))
    assert j.verdict is Verdict.forged
    assert j.reasons[0] == (
        "324 messages from 27 separate networks, each seen once or on 2 days in a row and never again, "
        "none passing a check for example.nl."
    )
    assert j.fix is None


def test_pool_of_one_or_two_networks_is_unexplained():
    assert judge(pool(2)).verdict is Verdict.unexplained
    j = judge(pool(1, count=3))
    assert j.verdict is Verdict.unexplained
    assert j.reasons[0].startswith("3 messages from 1 separate network, ")


def test_pool_of_stray_messages_is_forged_whatever_their_number():
    # One or two messages each, a single day each: the pool holds nothing else.
    j = judge(pool(1, count=1))
    assert (j.verdict, j.confidence) == (Verdict.forged, 0.4)
    assert judge(pool(2, count=2)).verdict is Verdict.forged
    # One member with more mail: no longer only strays.
    from app.services.protection.streams import POOL

    mixed = stream(POOL, [plain(0, "198.18.0.7", 1), plain(5, "198.18.1.7", 3)])
    assert judge(mixed).verdict is Verdict.unexplained


def test_pool_blocked_by_receivers_is_forged_and_surer():
    assert judge(pool(2, disp="reject")).verdict is Verdict.forged
    assert judge(pool(27, disp="reject")).confidence > judge(pool(27)).confidence


def test_pool_is_never_real_whatever_the_review():
    for review in ("approved", "ignored", "archived"):
        assert judge(pool(27), {"pool:unnamed": review}).verdict is Verdict.forged
        assert judge(pool(1), {"pool:unnamed": review}).verdict is Verdict.unexplained
    assert judge(pool(1), {"pool:unnamed": "blocked"}).verdict is Verdict.forged


# --- wording with one and with many


def test_plural_forms():
    one = judge(stream(M365, [aligned(0, count=1)]))
    assert one.reasons == (
        "1 of 1 message passed DMARC (1 with your DKIM signature, 1 from servers in your SPF).",
        "Seen on 1 day at 1 receiver from 1 address.",
    )
    many = judge(stream(M365, [aligned(d, f"40.107.1.{d}", 700, reporter=f"r{d}") for d in range(2)]))
    assert many.reasons == (
        "1,400 of 1,400 messages passed DMARC (1,400 with your DKIM signature, 1,400 from servers in your SPF).",
        "Seen on 2 days at 2 receivers from 2 addresses.",
    )
    rest = judge(stream(M365, [aligned(0, count=9), plain(0, "40.107.1.1"), plain(1, "40.107.1.1")]))
    assert "The remaining 2 messages failed" in rest.reasons[1]


# --- round 3: reasons that prove nothing, forwarders, strict policies, memory


def test_local_policy_alone_does_not_make_a_forger_forwarded():
    """A receiver's own exception says nothing about who sent the mail."""
    records = [rec(d, "91.218.114.37", 4, env=DOMAIN, spf=[OWN_SPF_FAIL], reasons=["local_policy"]) for d in range(30)]
    j = judge(stream(SenderName("ip:91.218.114.0/24", "91.218.114.0/24", None, "ip"), records))
    assert j.verdict is Verdict.unexplained
    assert features(stream(UNNAMED, records)).fail_reasoned == 0


def test_local_policy_counts_at_a_forwarder_or_with_the_own_broken_signature():
    at_forwarder = [rec(d, f"209.85.160.{d}", 2, reasons=["local_policy"]) for d in range(6)]
    assert features(stream(GOOGLE, at_forwarder)).fail_reasoned == 12
    assert judge(stream(GOOGLE, at_forwarder)).verdict is Verdict.forwarded
    broken = [rec(d, "203.0.113.5", 2, dkim=[OWN_FAIL], reasons=["local_policy"]) for d in range(6)]
    assert features(stream(UNNAMED, broken)).fail_reasoned == 12


def test_forwarded_and_mailing_list_still_count_everywhere():
    records = [plain(d, "203.0.113.5", 3, reasons=["forwarded"]) for d in range(5)]
    assert judge(stream(UNNAMED, records)).verdict is Verdict.forwarded


UNI = SenderName("svc:university", "University", "Education", "ptr")


def _alumni(unsigned=3, signed=6, per_row=2, days=10):
    rows = []
    for d in range(days):
        rows += [rec(d, f"130.89.{d}.{i}", per_row, env=DOMAIN, dkim_ok=True, dkim=[OWN_PASS], spf=[OWN_SPF_FAIL]) for i in range(signed)]
        rows += [rec(d, f"130.89.{d}.{100 + i}", per_row, env=DOMAIN, spf=[OWN_SPF_FAIL]) for i in range(unsigned)]
    return rows


def test_forwarder_passing_on_unsigned_mail_of_an_own_server():
    j = judge(stream(UNI, _alumni()))
    assert j.verdict is Verdict.forwarded
    assert "does not sign" in j.reasons[1]


def test_unsigned_mail_is_not_forwarded_without_the_signed_mail_next_to_it():
    assert judge(stream(UNI, _alumni(signed=0))).verdict is Verdict.unexplained
    # Under a fifth of the stream passes: too little to show what the forwarder does.
    assert judge(stream(UNI, _alumni(unsigned=30, signed=6))).verdict is Verdict.unexplained


def test_a_forger_at_a_forwarder_in_large_numbers_is_not_forwarded():
    assert judge(stream(UNI, _alumni(unsigned=3, per_row=40))).verdict is not Verdict.forwarded


def test_unsigned_mail_from_a_sender_that_is_no_forwarder_is_not_forwarded():
    vps = SenderName("vps.example", "vps.example", None, "ptr")
    assert judge(stream(vps, _alumni())).verdict is not Verdict.forwarded


def test_unsigned_mail_under_a_foreign_bounce_address_is_not_forwarded():
    rows = [r for r in _alumni() if r.dmarc_pass]
    rows += [rec(d, f"130.89.{d}.{100 + i}", 2, env="x.example", spf=[SpfAuth("x.example", "mfrom", "fail")]) for d in range(10) for i in range(3)]
    assert judge(stream(UNI, rows)).verdict is Verdict.unexplained


GWS = SenderName("svc:google workspace", "Google Workspace", "Email Provider", "pattern")
DEFAULT_SIG = DkimAuth("example-nl.20230601.gappssmtp.com", "20230601", "pass")


def test_default_workspace_signature_shows_passed_on_mail():
    from app.services.protection.verdict import counts_as_passed_on, has_forwarding_evidence

    copy = rec(0, "209.85.208.9", 2, env=DOMAIN, dkim=[DEFAULT_SIG], spf=[OWN_SPF_FAIL])
    assert has_forwarding_evidence(copy, DOMAIN)
    assert counts_as_passed_on("Email Provider", copy, DOMAIN)
    assert not counts_as_passed_on("Marketing", copy, DOMAIN)
    j = judge(stream(GWS, [rec(d, f"209.85.208.{d}", 2, env=DOMAIN, dkim=[DEFAULT_SIG], spf=[OWN_SPF_FAIL]) for d in range(6)]))
    assert j.verdict is Verdict.forwarded


def test_default_signature_of_another_workspace_proves_nothing():
    from app.services.protection.verdict import has_forwarding_evidence

    for name in ("other-nl.20230601.gappssmtp.com", "example-nl.gappssmtp.com.evil.example", "xexample-nl.20230601.gappssmtp.com"):
        copy = rec(0, "209.85.208.9", 2, env=DOMAIN, dkim=[DkimAuth(name, "s", "pass")], spf=[OWN_SPF_FAIL])
        assert not has_forwarding_evidence(copy, DOMAIN, forwarder=False)
    failed = rec(0, "209.85.208.9", 2, dkim=[DkimAuth("example-nl.20230601.gappssmtp.com", "s", "fail")])
    assert not has_forwarding_evidence(failed, DOMAIN, forwarder=False)


def test_local_policy_is_no_forwarding_evidence_without_a_forwarder():
    from app.services.protection.verdict import has_forwarding_evidence

    row = plain(0, reasons=["local_policy"])
    assert not has_forwarding_evidence(row, DOMAIN, forwarder=False)
    assert has_forwarding_evidence(row, DOMAIN)


ZIGGO = SenderName("svc:ziggo", "Ziggo", "ISP", "ptr")


def _home_lines(day, n=20, p="none", disp="none"):
    return [plain(day, f"84.{day}.{i}.9", 5, p=p, disp=disp, ptr=f"{i}-dynamic.ziggo.nl") for i in range(n)]


def test_home_line_botnet_stays_forged_after_the_step():
    """Blocks under a strict policy are not the receivers' choice; the earlier ones still count."""
    before = _home_lines(0, disp="reject") + _home_lines(1, disp="quarantine")
    after = [r for d in (20, 21, 40, 41, 60, 61) for r in _home_lines(d, p="quarantine", disp="quarantine")]
    assert judge(stream(ZIGGO, before)).verdict is Verdict.forged
    assert judge(stream(ZIGGO, before + after)).verdict is Verdict.forged
    # Only mail under the strict policy left in the window.
    j = judge(stream(ZIGGO, after))
    assert j.verdict is Verdict.forged
    assert "on one day" in " ".join(j.reasons)


def test_one_home_line_under_a_strict_policy_is_not_forged():
    """A small sender mailing from a line at home, maybe on a changing address."""
    one = [plain(d, f"84.1.{d}.9", 30, p="quarantine", disp="quarantine", ptr="x-dynamic.ziggo.nl") for d in range(12)]
    assert judge(stream(ZIGGO, one)).verdict is Verdict.unexplained
    same = [plain(d, "84.1.1.9", 30, p="quarantine", disp="quarantine", ptr="x-dynamic.ziggo.nl") for d in range(12)]
    assert judge(stream(ZIGGO, same)).verdict is Verdict.unexplained


def test_unblocked_mail_under_none_is_not_forged_by_later_strict_blocks():
    """Receivers let it through while they could choose: a new server looks the same."""
    before = _home_lines(0) + _home_lines(1)
    after = _home_lines(20, p="reject", disp="reject")
    assert judge(stream(ZIGGO, before + after)).verdict is Verdict.unexplained


RENTED = SenderName("static.1.2.3.4.clients.host.example", "static.1.2.3.4.clients.host.example", "Web Host", "ptr")


def _monthly(days):
    return [rec(d, "5.44.201.17", 100, env=DOMAIN, spf=[OWN_SPF_FAIL], ptr=RENTED.key) for d in days]


def test_monthly_sender_keeps_its_verdict_when_days_leave_the_window():
    assert judge(stream(RENTED, _monthly((0, 30, 60)))).verdict is Verdict.misconfigured
    two_left = stream(RENTED, _monthly((30, 60)))
    assert judge(two_left).verdict is Verdict.unexplained
    assert judge(two_left, known={RENTED.key: {"days": 3}}).verdict is Verdict.misconfigured
    assert features(two_left, seen_days=3).days_ever == 3 and features(two_left).days_ever == 2


def test_remembered_days_do_not_make_a_forger_real():
    """Days seen are no evidence for an unnamed burst that receivers block."""
    burst = [plain(0, f"203.0.113.{i}", 40, disp="reject") for i in range(4)]
    assert judge(stream(UNNAMED, burst), known={UNNAMED.key: {"days": 40}}).verdict is Verdict.forged


OTHER = SenderName("svc:sendgrid/other", "SendGrid (not set up for example.nl)", "Marketing", "pattern")


def _unaligned(days=10):
    return [
        rec(d, "167.89.1.1", 5, env="bounce.sendgrid.net", dkim=[DkimAuth("sendgrid.net", "s1", "pass")],
            spf=[SpfAuth("sendgrid.net", "mfrom", "pass")], ptr="o1.ptr1.sendgrid.net")
        for d in range(days)
    ]


def test_other_account_at_a_service_is_misconfigured_until_reviewed():
    j = judge(stream(OTHER, _unaligned()))
    assert j.verdict is Verdict.misconfigured
    assert "came from SendGrid under its own name" in j.reasons[0]
    assert j.fix.startswith("If you send through SendGrid, turn on DKIM signing")


def test_blocking_a_service_blocks_its_other_part_and_approving_does_not_approve_it():
    s = stream(OTHER, _unaligned())
    assert judge(s, {"svc:sendgrid": "blocked"}).verdict is Verdict.forged
    assert judge(s, {"svc:sendgrid": "approved"}).reasons[0] != "You approved this sender."
    assert judge(s, {"svc:sendgrid/other": "approved"}).reasons[0] == "You approved this sender."
    assert judge(s, {"svc:sendgrid": "blocked", "svc:sendgrid/other": "approved"}).verdict is Verdict.misconfigured


def test_where_to_turn_on_dkim():
    from app.services.protection.verdict import dkim_howto

    assert dkim_howto("Google Workspace", DOMAIN).startswith("Turn on DKIM signing for example.nl in Google Workspace")
    assert dkim_howto("Microsoft 365", DOMAIN).startswith("Turn on DKIM signing for example.nl in Microsoft 365")
    assert dkim_howto("Webshop", DOMAIN) is None


# --- SPF that passes but does not align, rows without DKIM, several signatures


def unaligned(day, ip="198.2.128.9", count=20, dkim=(OWN_FAIL,), aspf="s"):
    from dataclasses import replace

    row = rec(day, ip, count, env="bounce." + DOMAIN, dkim=dkim, spf=[SpfAuth("bounce." + DOMAIN, "mfrom", "pass")])
    return replace(row, policy_aspf=aspf)


def test_spf_passing_without_aligning_is_told_from_spf_not_passing():
    mailchimp = SenderName("svc:mailchimp", "Mailchimp", "Marketing", "pattern")
    j = judge(stream(mailchimp, [unaligned(d) for d in range(5)]))
    assert j.verdict is Verdict.misconfigured
    assert j.reasons[0] == "100 of 100 messages that failed passed SPF for bounce.example.nl: the server is in your SPF record."
    assert j.fix == (
        "The DKIM signature for example.nl fails at Mailchimp: check the key and the selector there. "
        "SPF passes for bounce.example.nl but that does not align with example.nl (the record asks for strict alignment, aspf=s)."
    )
    f = features(stream(mailchimp, [unaligned(0)]))
    assert (f.fail_spf_unaligned, f.own_spf_pass, f.fail_no_auth, f.strict_spf) == (20, 20, 0, True)
    # No signature at all: the fix is to sign or to align.
    j = judge(stream(mailchimp, [unaligned(d, dkim=()) for d in range(5)]))
    assert j.fix.startswith("SPF passes for bounce.example.nl but that does not align with example.nl (the record")
    assert "sign with DKIM for example.nl" in j.fix


def test_a_failing_own_signature_at_a_service_is_named_as_the_fault():
    rows = [
        rec(d, "149.72.1.1", 20, env="em.sendgrid.net", dkim=[OWN_FAIL, DkimAuth("sendgrid.net", "s1", "pass")],
            spf=[SpfAuth("em.sendgrid.net", "mfrom", "pass")])
        for d in range(5)
    ]
    j = judge(stream(SENDGRID, rows))
    assert j.verdict is Verdict.misconfigured
    assert j.fix == "The DKIM signature for example.nl fails at SendGrid: check the key and the selector there."


def test_own_mail_that_passes_spf_for_the_domain_is_not_called_forwarded():
    from dataclasses import replace

    from app.services.protection.verdict import counts_as_passed_on, has_forwarding_evidence

    # A few messages from many addresses, passing on DKIM alone: a forwarder's
    # pattern, but SPF passes for the customer's bounce domain.
    passing = [
        replace(rec(d, f"40.107.{n}.{d + 1}", 2, env="b." + DOMAIN, dkim_ok=True, dkim=[OWN_PASS],
                    spf=[SpfAuth("b." + DOMAIN, "mfrom", "pass")]), policy_aspf="s")
        for d in range(10) for n in range(4)
    ]
    assert judge(stream(M365, passing)).verdict is Verdict.yours
    forwarded = [replace(r, envelope_from=DOMAIN, spf=(OWN_SPF_FAIL,)) for r in passing]
    assert judge(stream(M365, forwarded)).verdict is Verdict.forwarded
    # The same mail with the signature broken is the customer's own fault.
    broken = unaligned(0, "40.107.1.1")
    assert not has_forwarding_evidence(broken, DOMAIN)
    assert not counts_as_passed_on("Email Provider", broken, DOMAIN)
    assert has_forwarding_evidence(replace(broken, spf=(OWN_SPF_FAIL,)), DOMAIN)


def test_rows_without_any_dkim_result_and_rows_with_several():
    spf_only = [rec(d, "192.0.2.8", 20, env=DOMAIN, spf_ok=True, spf=[SpfAuth(DOMAIN, "mfrom", "pass")], ptr="mail.webhoster.nl") for d in range(6)]
    host = SenderName("webhoster.nl", "Webhoster", "Web Host", "ptr")
    assert judge(stream(host, spf_only)).verdict is Verdict.yours
    several = [
        rec(d, "149.72.1.1", 20, env="em.sendgrid.net", dkim_ok=True,
            dkim=[DkimAuth("sendgrid.net", "s1", "pass"), OWN_PASS, DkimAuth(DOMAIN, "old", "fail")],
            spf=[SpfAuth("em.sendgrid.net", "mfrom", "pass")])
        for d in range(6)
    ]
    j = judge(stream(SENDGRID, several))
    assert j.verdict is Verdict.yours
    assert features(stream(SENDGRID, several)).fail_own_dkim == 0


def test_named_own_bounce():
    from app.services.protection.verdict import named_own_bounce

    host = SenderName("static.host.example", "static.host.example", None, "ptr")
    assert named_own_bounce(stream(host, [rec(0, count=13, env=DOMAIN, spf=[OWN_SPF_FAIL], ptr="static.host.example")]))
    assert not named_own_bounce(stream(host, [rec(0, count=13, env="other.example", ptr="static.host.example")]))
    assert not named_own_bounce(stream(UNNAMED, [rec(0, count=13, env=DOMAIN, spf=[OWN_SPF_FAIL])]))
