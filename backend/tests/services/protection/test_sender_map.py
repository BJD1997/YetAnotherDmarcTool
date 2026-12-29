import pytest

from app.services.protection import sender_map


@pytest.fixture(autouse=True)
def no_extra_file(tmp_path, monkeypatch):
    monkeypatch.delenv("YADT_SENDER_MAP_DIR", raising=False)
    monkeypatch.setattr(sender_map, "EXTRA_PATH", tmp_path / "missing.csv")
    sender_map.set_map_dir(None)
    yield
    monkeypatch.undo()
    sender_map.set_map_dir(None)


def write_extra(tmp_path, monkeypatch, text):
    path = tmp_path / "extra_senders.csv"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(sender_map, "EXTRA_PATH", path)
    sender_map.reload()


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("sendgrid.net", ("Twilio SendGrid", "Marketing")),
        ("mcsv.net", ("Intuit Mailchimp", "Marketing")),
        ("outlook.com", ("Outlook (Personal and Microsoft 365)", "Email Provider")),
        ("amazonses.com", ("Amazon SES", "SaaS")),
        ("ziggo.nl", ("Ziggo", "ISP")),
    ],
)
def test_real_entries(domain, expected):
    assert sender_map.lookup(domain) == expected


def test_lookup_ignores_case_and_trailing_dot():
    assert sender_map.lookup("SendGrid.NET.") == ("Twilio SendGrid", "Marketing")


def test_unknown_and_header_are_not_entries():
    assert sender_map.lookup("no-such-sender.example") is None
    assert sender_map.lookup("base_reverse_dns") is None


def test_missing_extra_file_is_fine():
    assert not sender_map.EXTRA_PATH.exists()
    assert sender_map.lookup("hostnet.nl") == ("Hostnet", "Web Host")


def test_extra_file_adds_and_wins(tmp_path, monkeypatch):
    write_extra(
        tmp_path,
        monkeypatch,
        "base_domain,name,kind\nflowmailer.net,Flowmailer,SaaS\nSendGrid.net,SendGrid,Marketing\n\n# note\nbroken\n",
    )
    assert sender_map.lookup("flowmailer.net") == ("Flowmailer", "SaaS")
    assert sender_map.lookup("sendgrid.net") == ("SendGrid", "Marketing")
    assert sender_map.lookup("mcsv.net") == ("Intuit Mailchimp", "Marketing")
    assert sender_map.lookup("base_domain") is None


def test_empty_extra_file(tmp_path, monkeypatch):
    write_extra(tmp_path, monkeypatch, "")
    assert sender_map.lookup("sendgrid.net") == ("Twilio SendGrid", "Marketing")


def test_loaded_once():
    assert sender_map._load() is sender_map._load()


def test_set_map_dir(tmp_path):
    (tmp_path / "base_reverse_dns_map.csv").write_text("base_reverse_dns,name,type\nexample.org,Example,SaaS\n")
    (tmp_path / "psl_overrides.txt").write_text(".shared.example\n")
    sender_map.set_map_dir(tmp_path)
    assert sender_map.lookup("example.org") == ("Example", "SaaS")
    assert sender_map.lookup("sendgrid.net") is None
    assert sender_map.base_domain("a.b.shared.example") == "shared.example"


def test_map_dir_from_env(tmp_path, monkeypatch):
    (tmp_path / "base_reverse_dns_map.csv").write_text("base_reverse_dns,name,type\nexample.org,Example,SaaS\n")
    monkeypatch.setenv("YADT_SENDER_MAP_DIR", str(tmp_path))
    sender_map.reload()
    assert sender_map.lookup("example.org") == ("Example", "SaaS")


def test_map_dir_without_files_keeps_extra_rows(tmp_path, monkeypatch):
    write_extra(tmp_path, monkeypatch, "base_domain,name,kind\nflowmailer.net,Flowmailer,SaaS\n")
    sender_map.set_map_dir(tmp_path / "nowhere")
    assert sender_map.lookup("sendgrid.net") is None
    assert sender_map.lookup("flowmailer.net") == ("Flowmailer", "SaaS")
    assert sender_map.base_domain("web01.example.co.uk") == "example.co.uk"


def test_kind_of():
    assert sender_map.kind_of("mailgun") == "SaaS"
    assert sender_map.kind_of("No Such Service") is None


@pytest.mark.parametrize(
    "host, expected",
    [
        ("mail-am6eur05on2101.outbound.protection.outlook.com", "outlook.com"),
        ("Web01.Example.co.uk.", "example.co.uk"),
        ("mail.gemeente.amsterdam", "gemeente.amsterdam"),
        ("smtp.example.com.tr", "example.com.tr"),
        ("ec2-1-2-3-4.eu-west-1.compute.amazonaws.com", "amazonaws.com"),
        ("example.nl", "example.nl"),
        ("localhost", "localhost"),
        ("", ""),
    ],
)
def test_base_domain(host, expected):
    assert sender_map.base_domain(host) == expected
