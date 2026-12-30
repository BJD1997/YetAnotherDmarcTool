import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from app.services.protection import sender_map
from app.services.protection.naming import base_key, name_sender, service_name
from app.services.protection.types import DkimAuth, Record, SenderName, SpfAuth

OWN = "klant.nl"


@pytest.fixture(autouse=True)
def no_extra_file(tmp_path, monkeypatch):
    monkeypatch.delenv("YADT_SENDER_MAP_DIR", raising=False)
    monkeypatch.setattr(sender_map, "EXTRA_PATH", tmp_path / "missing.csv")
    sender_map.set_map_dir(None)
    yield
    monkeypatch.undo()
    sender_map.set_map_dir(None)


def rec(ip="192.0.2.1", ptr=None, spf=(), dkim=(), spf_result="pass", dkim_result="pass", aligned=True, envelope=None):
    """`aligned`: the row passes DMARC through a signature of the customer."""
    return Record(
        day=date(2026, 12, 1),
        reporter="google.com",
        source_ip=ip,
        count=1,
        header_from=OWN,
        envelope_from=envelope,
        disposition="none",
        dkim_aligned=aligned,
        spf_aligned=False,
        dkim=tuple(DkimAuth(d, "s1", dkim_result) for d in dkim),
        spf=tuple(SpfAuth(d, "mfrom", spf_result) for d in spf),
        ptr=ptr,
    )


def named(**kw):
    return name_sender(rec(**kw), OWN)


def test_pattern_on_ptr():
    assert named(ptr="mail-am6eur05on2101.outbound.protection.outlook.com") == SenderName(
        "svc:microsoft 365", "Microsoft 365", "Email Provider", "pattern"
    )


def test_ptr_in_map():
    assert named(ptr="smtp12.ziggo.nl") == SenderName("svc:ziggo", "Ziggo", "ISP", "ptr")


def test_spf_domain_in_map():
    assert named(spf=["bounce.mcsv.net"]) == SenderName("svc:intuit mailchimp", "Intuit Mailchimp", "Marketing", "spf")


def test_dkim_domain_in_map():
    assert named(dkim=["mtasv.net"]) == SenderName("svc:postmark", "Postmark", "SaaS", "dkim")


def test_ptr_goes_before_spf_and_dkim():
    assert named(ptr="smtp12.ziggo.nl", spf=["bounce.mcsv.net"], dkim=["mtasv.net"]).key == "svc:ziggo"
    assert named(spf=["bounce.mcsv.net"], dkim=["mtasv.net"]).key == "svc:intuit mailchimp"


def test_mapped_spf_goes_before_unmapped_ptr_name():
    assert named(ptr="mx.onbekend-bedrijf.nl", spf=["bounce.mcsv.net"]).key == "svc:intuit mailchimp"


def test_failed_spf_and_dkim_name_nothing():
    assert named(spf=["bounce.mcsv.net"], dkim=["mtasv.net"], spf_result="softfail", dkim_result="fail").source == "ip"


def test_microsoft_365_is_one_sender_whatever_the_evidence():
    keys = {
        named(ptr="mail-am6eur05on2101.outbound.protection.outlook.com").key,
        named(ptr="klant-nl.mail.protection.outlook.com").key,
        named(ptr="x.eo.outlook.com").key,
        named(ptr="klant-nl.a-v1.mx.microsoft").key,
        named(spf=["klant.onmicrosoft.com"]).key,
        named(dkim=["klant.onmicrosoft.com"]).key,
        named(dkim=["outlook.com"]).key,
    }
    assert keys == {"svc:microsoft 365"}


def test_google_workspace_via_ptr_and_dkim():
    by_ptr = named(ptr="mail-ed1-f41.google.com")
    by_dkim = named(dkim=["klant-nl.20230601.gappssmtp.com"])
    assert by_ptr.key == by_dkim.key == "svc:google workspace"
    assert by_dkim == SenderName("svc:google workspace", "Google Workspace", "Email Provider", "dkim")


def test_pattern_name_and_map_name_merge():
    by_ptr = named(ptr="o1.ptr2567.sendgrid.net")
    by_spf = named(spf=["sendgrid.net"])
    by_dkim = named(dkim=["sendgrid.com"])
    assert by_ptr.key == by_spf.key == by_dkim.key == "svc:sendgrid"
    assert by_dkim.name == "SendGrid"
    assert named(spf=["eu-west-1.amazonses.com"]).key == named(ptr="a8-19.smtp-out.amazonses.com").key == "svc:amazon ses"


def test_pattern_without_map_entry_gets_kind_by_name():
    assert named(ptr="m42.mailgun.org") == SenderName("svc:mailgun", "Mailgun", "SaaS", "pattern")
    assert named(spf=["mailgun.net"]).key == "svc:mailgun"


def test_own_domain_names_nothing_in_spf_or_dkim():
    sender = named(ip="203.0.113.77", spf=["klant.nl", "bounce.klant.nl"], dkim=["klant.nl", "mail.klant.nl"])
    assert sender == SenderName("ip:203.0.113.0/24", "203.0.113.0/24", None, "ip")


def test_parent_of_own_subdomain_is_own():
    r = rec(spf=["klant.nl"], dkim=["klant.nl"])
    assert name_sender(r, "nieuws.klant.nl").source == "ip"


def test_own_dkim_skipped_foreign_dkim_used():
    assert named(dkim=["klant.nl", "mtasv.net"]).key == "svc:postmark"


def test_own_ptr_is_named():
    assert named(ptr="mail.klant.nl") == SenderName("klant.nl", "klant.nl", None, "ptr")


def test_unmapped_domains_are_their_own_key():
    a = named(ptr="mx1.onbekend-bedrijf.co.uk")
    b = named(spf=["bounce.ander-bedrijf.nl"])
    c = named(dkim=["Derde-Bedrijf.NL."])
    assert a == SenderName("onbekend-bedrijf.co.uk", "onbekend-bedrijf.co.uk", None, "ptr")
    assert b == SenderName("ander-bedrijf.nl", "ander-bedrijf.nl", None, "spf")
    assert c == SenderName("derde-bedrijf.nl", "derde-bedrijf.nl", None, "dkim")


def test_unmapped_ptr_goes_before_unmapped_spf():
    assert named(ptr="mx1.onbekend-bedrijf.nl", spf=["ander-bedrijf.nl"]).key == "onbekend-bedrijf.nl"


def test_rented_host_is_named_by_host_not_provider():
    host = "ec2-3-120-1-2.eu-central-1.compute.amazonaws.com"
    assert named(ptr=host) == SenderName(host, host, "PaaS", "ptr")
    other = named(ptr="ec2-3-120-9-9.eu-central-1.compute.amazonaws.com")
    assert other.key != host
    hetzner = "static.4.3.2.1.clients.your-server.de"
    assert named(ptr=hetzner).key == hetzner


def test_rented_host_with_known_service_in_spf():
    host = "ec2-3-120-1-2.eu-central-1.compute.amazonaws.com"
    assert named(ptr=host, spf=["bounce.mcsv.net"]).key == "svc:intuit mailchimp"
    assert named(ptr=host, spf=["ander-bedrijf.nl"]).key == host


def test_rented_host_in_spf_is_not_the_provider():
    host = "ec2-3-120-1-2.eu-central-1.compute.amazonaws.com"
    assert named(spf=[host]).key == host


def test_ipv4_network():
    assert named(ip="203.0.113.77") == SenderName("ip:203.0.113.0/24", "203.0.113.0/24", None, "ip")
    assert named(ip="::ffff:203.0.113.77").key == "ip:203.0.113.0/24"


def test_ipv6_network():
    assert named(ip="2001:DB8:12:3400::25") == SenderName("ip:2001:db8:12::/48", "2001:db8:12::/48", None, "ip")


def test_bad_ip_and_empty_ptr():
    assert named(ip="not-an-ip", ptr="").key == "ip:not-an-ip"


def test_keys_are_lower_case():
    for sender in (named(ptr="MAIL.Ziggo.NL."), named(ptr="MX.Onbekend.NL"), named(dkim=["X.OnMicrosoft.com"])):
        assert sender.key == sender.key.lower()


def test_extra_file_names_a_sender(tmp_path, monkeypatch):
    path = tmp_path / "extra_senders.csv"
    path.write_text("base_domain,name,kind\nflowmailer.net,Flowmailer,SaaS\noutlook.com,Microsoft 365,Email Provider\n")
    monkeypatch.setattr(sender_map, "EXTRA_PATH", path)
    sender_map.reload()
    assert named(spf=["bounce.flowmailer.net"]) == SenderName("svc:flowmailer", "Flowmailer", "SaaS", "spf")
    assert named(dkim=["outlook.com"]).key == "svc:microsoft 365"


# --- the part of a service that shows nothing of the customer


def test_service_mail_without_anything_of_the_customer_is_a_sender_of_its_own():
    other = named(ptr="o1.ptr2567.sendgrid.net", spf=["sendgrid.net"], dkim=["sendgrid.net"], aligned=False)
    assert other == SenderName("svc:sendgrid/other", "SendGrid (not set up for klant.nl)", "Marketing", "pattern")
    assert base_key(other.key) == "svc:sendgrid" and service_name(other) == "SendGrid"
    assert named(spf=["bounce.mcsv.net"], aligned=False).key == "svc:intuit mailchimp/other"


def test_the_customers_own_account_keeps_the_service_key():
    ptr = "o1.ptr2567.sendgrid.net"
    assert named(ptr=ptr, aligned=True).key == "svc:sendgrid"
    # A broken signature of the customer: their account, set up wrong.
    assert named(ptr=ptr, dkim=["klant.nl"], dkim_result="fail", aligned=False).key == "svc:sendgrid"
    assert named(ptr=ptr, dkim=["mail.klant.nl"], dkim_result="fail", aligned=False).key == "svc:sendgrid"
    # A bounce address in the customer's domain.
    assert named(ptr=ptr, aligned=False, envelope="bounce@em.klant.nl").key == "svc:sendgrid"
    assert named(ptr=ptr, spf=["em.klant.nl"], spf_result="softfail", aligned=False).key == "svc:sendgrid"


def test_look_alike_domain_is_not_the_customer():
    ptr = "o1.ptr2567.sendgrid.net"
    assert named(ptr=ptr, aligned=False, envelope="bounce@nietklant.nl").key == "svc:sendgrid/other"
    assert named(ptr=ptr, dkim=["klant.nl.evil.example"], dkim_result="fail", aligned=False).key == "svc:sendgrid/other"


def test_mailbox_providers_and_unknown_hosts_are_not_split():
    assert named(ptr="mail-am6eur05on2101.outbound.protection.outlook.com", aligned=False).key == "svc:microsoft 365"
    assert named(ptr="smtp12.ziggo.nl", aligned=False).key == "svc:ziggo"
    assert named(ptr="mx.onbekend-bedrijf.nl", aligned=False).key == "onbekend-bedrijf.nl"
    assert base_key("onbekend-bedrijf.nl") == "onbekend-bedrijf.nl"


def test_works_without_parsedmarc_and_sqlalchemy():
    code = """
import sys
for blocked in ("sqlalchemy", "parsedmarc", "publicsuffixlist"):
    sys.modules[blocked] = None
from datetime import date
import app.services.protection.naming as n
from app.services.protection import sender_map
from app.services.protection.types import Record, SpfAuth
sender_map.EXTRA_PATH = sender_map.EXTRA_PATH.with_name("missing.csv")
def rec(**kw):
    return Record(date(2026, 12, 1), "google.com", "192.0.2.1", 1, "klant.nl", None, "none", False, False, **kw)
assert sender_map.lookup("sendgrid.net") is None
print(n.name_sender(rec(ptr="mx1.onbekend-bedrijf.co.uk"), "klant.nl").key)
print(n.name_sender(rec(ptr="o1.ptr2567.sendgrid.net"), "klant.nl").key)
print(n.name_sender(rec(spf=(SpfAuth("klant.onmicrosoft.com", "mfrom", "pass"),)), "klant.nl").key)
print(n.name_sender(rec(), "klant.nl").key)
"""
    backend = Path(__file__).resolve().parents[3]
    out = subprocess.run([sys.executable, "-B", "-c", code], cwd=backend, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ["onbekend-bedrijf.co.uk", "svc:sendgrid", "svc:microsoft 365", "ip:192.0.2.0/24"]
