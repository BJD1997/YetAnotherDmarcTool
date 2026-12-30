import json

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import httpx
import pytest

from app.config import settings
from app.services.dns_checks.resolver import DnsLookupError
from app.services.protection import hosted_record as hr

ZONE = "dmarc.example.net"
TOKEN = "cf-secret-token-123"
NS_IPS = ["192.0.2.53", "192.0.2.54"]
RECORD = "v=DMARC1; p=none; rua=mailto:r@example.net"


def chunks(text):
    return " ".join(f'"{text[i:i + 255]}"' for i in range(0, len(text), 255))


class FakeCloudflare:
    """The dns_records API of one zone, in memory."""

    def __init__(self):
        self.records: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.fail: dict[str, httpx.Response | Exception] = {}
        self.page_size = 100
        self.next_id = 1
        self.rename = None  # what Cloudflare makes of a posted name

    def add(self, name, content, ttl=300, type_="TXT"):
        record = {"id": f"id{self.next_id}", "type": type_, "name": name, "content": content, "ttl": ttl}
        self.next_id += 1
        self.records.append(record)
        return record

    def at(self, name):
        return [r for r in self.records if r["name"] == name and r["type"] == "TXT"]

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        assert request.url.path.startswith("/client/v4/zones/zone123/dns_records")
        self.calls.append((request.method, request.url.path.rpartition("dns_records")[2]))
        failure = self.fail.get(request.method)
        if failure is not None:
            if isinstance(failure, Exception):
                raise failure
            return failure
        record_id = request.url.path.rpartition("dns_records")[2].lstrip("/")
        if request.method == "GET":
            q = request.url.params
            found = [r for r in self.records if r["type"] == q["type"] and r["name"] == q["name"]]
            page = int(q["page"])
            part = found[(page - 1) * self.page_size : page * self.page_size]
            pages = max(1, -(-len(found) // self.page_size))
            return httpx.Response(200, json={"success": True, "result": part, "result_info": {"total_pages": pages}})
        if request.method == "POST":
            body = json.loads(request.content)
            record = self.add(self.rename or body["name"], body["content"], body["ttl"], body["type"])
            return httpx.Response(200, json={"success": True, "result": record})
        if request.method == "PUT":
            body = json.loads(request.content)
            record = next(r for r in self.records if r["id"] == record_id)
            record.update(content=body["content"], ttl=body["ttl"], name=body["name"])
            return httpx.Response(200, json={"success": True, "result": record})
        if request.method == "DELETE":
            self.records = [r for r in self.records if r["id"] != record_id]
            return httpx.Response(200, json={"success": True, "result": {"id": record_id}})
        raise AssertionError(request.method)


class FakeDns:
    """What the authoritative servers hold: by default what Cloudflare holds."""

    def __init__(self, cf):
        self.cf = cf
        self.stale: dict[str, list[str]] | None = None  # name -> TXT texts, instead of Cloudflare's
        self.extra: dict[tuple[str, str], list[str]] = {}  # (name, type) -> rdata texts
        self.down: set[str] = set()
        self.asked: list[tuple[str, str, str]] = []

    def response(self, name, rdtype, rdatas, aa=True, rcode=dns.rcode.NOERROR):
        query = dns.message.make_query(name, rdtype)
        response = dns.message.make_response(query)
        if aa:
            response.flags |= dns.flags.AA
        response.set_rcode(rcode)
        if rdatas:
            response.answer.append(dns.rrset.from_text(name + ".", 300, "IN", rdtype, *rdatas))
        return response

    async def ask(self, ip, name, rdtype):
        self.asked.append((ip, name, rdtype))
        if ip in self.down:
            raise OSError("unreachable")
        if (name, rdtype) in self.extra:
            return self.response(name, rdtype, self.extra[(name, rdtype)])
        if rdtype == "TXT" and name.endswith(ZONE):
            if self.stale is not None:
                texts = self.stale.get(name, [])
            else:
                texts = [hr._txt_value(r["content"]) for r in self.cf.at(name)]
            return self.response(name, rdtype, [chunks(t) for t in texts])
        return self.response(name, rdtype, [])


class FakeResolver:
    """The recursive resolver, for the customer's side."""

    def __init__(self):
        self.cname: dict[str, str] = {}
        self.txt: dict[str, list[str]] = {}
        self.broken = False

    async def resolve_cname(self, name):
        if self.broken:
            raise DnsLookupError("SERVFAIL")
        return self.cname.get(name)

    async def resolve_txt_strict(self, name):
        if self.broken:
            raise DnsLookupError("SERVFAIL")
        return list(self.txt.get(name, []))


@pytest.fixture
def cf(monkeypatch):
    fake = FakeCloudflare()
    monkeypatch.setattr(settings, "cloudflare_api_token", TOKEN)
    monkeypatch.setattr(settings, "cloudflare_zone_id", "zone123")
    monkeypatch.setattr(settings, "hosted_dmarc_domain", ZONE)
    monkeypatch.setattr(
        hr,
        "_client",
        lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(fake.handler), headers={"Authorization": f"Bearer {settings.cloudflare_api_token}"}
        ),
    )
    monkeypatch.setattr(hr, "CONFIRM_DELAYS", (0, 0, 0))
    hr._name_servers.clear()
    return fake


@pytest.fixture
def zone_dns(cf, monkeypatch):
    fake = FakeDns(cf)

    async def ips(name):
        return NS_IPS

    monkeypatch.setattr(hr, "_nameserver_ips", ips)
    monkeypatch.setattr(hr, "_ask", fake.ask)
    return fake


@pytest.fixture
def recursive(monkeypatch):
    fake = FakeResolver()
    monkeypatch.setattr(hr, "resolve_cname", fake.resolve_cname)
    monkeypatch.setattr(hr, "resolve_txt_strict", fake.resolve_txt_strict)
    return fake


# --- names ---


def test_target_is_the_domain_in_front_of_the_zone(cf):
    assert hr.target_name("Klant.NL.") == f"klant.nl._dmarc.{ZONE}"
    assert hr.target_name("mail.klant.co.uk") == f"mail.klant.co.uk._dmarc.{ZONE}"
    assert hr.target_name("xn--mnchen-3ya.de") == f"xn--mnchen-3ya.de._dmarc.{ZONE}"


def test_look_alike_domains_get_different_targets(cf):
    names = ["a.b-c.tld", "a-b.c.tld", "a-b-c.tld", "a.b.c.tld", "ab.c.tld", "a.bc.tld", "b-c.tld", "c.tld.tld"]
    targets = {hr.target_name(n) for n in names}
    assert len(targets) == len(names)
    for name in names:
        assert hr.domain_for_target(hr.target_name(name)) == name


def test_target_reads_back_to_the_domain(cf):
    assert hr.domain_for_target(f"klant.nl._dmarc.{ZONE}.") == "klant.nl"
    assert hr.domain_for_target(f"klant.nl._report._dmarc.{ZONE}") is None
    assert hr.domain_for_target(f"_dmarc.{ZONE}") is None
    assert hr.domain_for_target("klant.nl._dmarc.other.example") is None


@pytest.mark.parametrize(
    "name",
    ["", "localhost", "klant..nl", "*.klant.nl", "_dmarc.klant.nl", "klant.nl._report", "-a.nl", "a-.nl", "münchen.de", "a b.nl", "a/b.nl", "x" * 64 + ".nl"],
)
def test_bad_names_are_refused(cf, name):
    with pytest.raises(hr.HostedRecordError):
        hr.target_name(name)


def test_a_name_that_cannot_fit_is_refused(cf):
    label = "a" * 63
    fits = ".".join([label, label, label]) + ".nl"
    assert len(hr.target_name(fits)) <= 253
    too_long = ".".join([label, label, label, "b" * 40]) + ".nl"
    with pytest.raises(hr.HostedRecordError, match="too long"):
        hr.target_name(too_long)


def test_zone_falls_back_to_the_hosted_reports_domain(monkeypatch):
    monkeypatch.setattr(settings, "hosted_dmarc_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_address_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_mailbox_address", "reports@Reports.example")
    assert hr.target_name("klant.nl") == "klant.nl._dmarc.reports.example"
    monkeypatch.setattr(settings, "hosted_dmarc_domain", " Hosted.Example. ")
    assert hr.target_name("klant.nl") == "klant.nl._dmarc.hosted.example"


def test_no_zone_no_target(monkeypatch):
    monkeypatch.setattr(settings, "hosted_dmarc_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_address_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_mailbox_address", None)
    with pytest.raises(hr.HostedRecordError):
        hr.target_name("klant.nl")
    assert hr.domain_for_target("klant.nl._dmarc.x.example") is None


# --- the record ---


@pytest.mark.parametrize(
    "record",
    [
        "v=DMARC1; p=none",
        "v=DMARC1;p=reject;sp=quarantine;np=reject;adkim=s;aspf=s",
        "  v=DMARC1; p=quarantine; rua=mailto:a@x.example,mailto:b@y.example!10m;  ",
    ],
)
def test_good_records(record):
    assert hr.validate_record(record) == record.strip()


@pytest.mark.parametrize(
    "record, reason",
    [
        ("", "v=DMARC1"),
        ("p=none; v=DMARC1", "v=DMARC1"),
        ("v=dmarc1; p=none", "v=DMARC1"),
        ("v=DMARC12; p=none", "v=DMARC1"),
        ("v=spf1 -all", "v=DMARC1"),
        ("v=DMARC1", "p=none"),
        ("v=DMARC1; p=block", "p=none"),
        ("v=DMARC1; p=", "p=none"),
        ("v=DMARC1; sp=reject", "p=none"),
        ("v=DMARC1; p=reject; pct=50", "pct="),
        ("v=DMARC1; p=reject; PCT = 100", "pct="),
        ("v=DMARC1; p=reject; sp=strict", "sp="),
        ("v=DMARC1; p=reject; np=x", "np="),
        ("v=DMARC1; p=none; p=reject", "twice"),
        ("v=DMARC1; p=none; junk", "tag=value"),
        ('v=DMARC1; p=none; rua=mailto:"a"@x.example', "ASCII"),
        ("v=DMARC1; p=none\\; rua=mailto:a@x.example", "ASCII"),
        ("v=DMARC1; p=none; rua=mailto:é@x.example", "ASCII"),
        ("v=DMARC1; p=none;\nrua=mailto:a@x.example", "ASCII"),
        ("v=DMARC1; p=none; rua=" + "mailto:a@x.example," * 80, "characters"),
    ],
)
def test_bad_records(record, reason):
    with pytest.raises(hr.HostedRecordError, match=reason):
        hr.validate_record(record)


def test_txt_content_is_quoted_and_split_at_255():
    assert hr._txt_content("v=DMARC1; p=none") == '"v=DMARC1; p=none"'
    long = "v=DMARC1; p=none; rua=" + ",".join(f"mailto:r{i}@reports.example" for i in range(25))
    assert len(long) > 510
    content = hr._txt_content(long)
    parts = content[1:-1].split('" "')
    assert [len(p) for p in parts] == [255, 255, len(long) - 510]
    assert hr._txt_value(content) == long


@pytest.mark.parametrize(
    "content, value",
    [
        ("v=DMARC1; p=none", "v=DMARC1; p=none"),
        ('"v=DMARC1; p=none"', "v=DMARC1; p=none"),
        (' "v=DMARC1; " "p=none" ', "v=DMARC1; p=none"),
        ('"v=DMARC1;""p=none"', "v=DMARC1;p=none"),
        ('"a\\"b"', 'a"b'),
        ("", ""),
    ],
)
def test_txt_value_reads_every_cloudflare_form(content, value):
    assert hr._txt_value(content) == value


# --- writing ---


async def test_first_write_creates_one_record(cf, zone_dns):
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "written"
    assert result.target == f"klant.nl._dmarc.{ZONE}"
    assert result.previous is None
    assert cf.records == [{"id": "id1", "type": "TXT", "name": result.target, "content": f'"{RECORD}"', "ttl": 300}]
    # Read back from the zone's name servers, not from a resolver.
    assert {ip for ip, _, _ in zone_dns.asked} == set(NS_IPS)


async def test_same_record_again_is_unchanged_and_writes_nothing(cf, zone_dns):
    await hr.write_target("klant.nl", RECORD)
    cf.calls.clear()
    result = await hr.write_target("klant.nl", "v=DMARC1;p=none;  rua=mailto:r@example.net;")
    assert result.status == "unchanged"
    assert result.previous == RECORD
    assert [method for method, _ in cf.calls] == ["GET"]


async def test_replace_updates_in_place_and_reports_the_previous(cf, zone_dns):
    await hr.write_target("klant.nl", RECORD)
    cf.calls.clear()
    result = await hr.write_target("klant.nl", "v=DMARC1; p=quarantine")
    assert result.status == "written"
    assert result.previous == RECORD
    assert [r["content"] for r in cf.at(result.target)] == ['"v=DMARC1; p=quarantine"']
    # Never a moment without a record: no delete, no create.
    assert [method for method, _ in cf.calls] == ["GET", "PUT", "GET"]


async def test_extras_are_deleted(cf, zone_dns):
    target = f"klant.nl._dmarc.{ZONE}"
    cf.add(target, "v=DMARC1; p=none")
    cf.add(target, '"v=DMARC1; p=reject"', ttl=1)
    cf.add(target, '"something else"')
    result = await hr.write_target("klant.nl", "v=DMARC1; p=reject")
    assert result.status == "written"
    assert len(cf.at(target)) == 1
    assert hr._txt_value(cf.at(target)[0]["content"]) == "v=DMARC1; p=reject"
    assert cf.at(target)[0]["ttl"] == 300


async def test_matching_record_among_extras_is_kept_without_a_rewrite(cf, zone_dns):
    target = f"klant.nl._dmarc.{ZONE}"
    cf.add(target, '"v=DMARC1; p=none"')
    keep = cf.add(target, '"v=DMARC1; p=reject"')
    result = await hr.write_target("klant.nl", "v=DMARC1; p=reject")
    assert result.status == "written"
    assert cf.at(target) == [keep]
    assert "PUT" not in [m for m, _ in cf.calls] and "POST" not in [m for m, _ in cf.calls]


async def test_unquoted_dashboard_record_counts_as_the_same(cf, zone_dns):
    cf.add(f"klant.nl._dmarc.{ZONE}", RECORD)
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "unchanged"
    assert len(cf.records) == 1


async def test_wrong_ttl_is_rewritten(cf, zone_dns):
    cf.add(f"klant.nl._dmarc.{ZONE}", f'"{RECORD}"', ttl=3600)
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "written"
    assert cf.records[0]["ttl"] == 300


async def test_long_record_round_trips(cf, zone_dns):
    long = "v=DMARC1; p=none; rua=" + ",".join(f"mailto:r{i}@reports.example" for i in range(20))
    assert len(long) > 255
    result = await hr.write_target("klant.nl", long)
    assert result.status == "written"
    assert cf.records[0]["content"].count('" "') == len(long) // 255
    assert await hr.read_target("klant.nl") == long
    assert (await hr.write_target("klant.nl", long)).status == "unchanged"


async def test_a_write_never_touches_another_domains_target(cf, zone_dns):
    others = ["a-b.c.tld", "b-c.tld", "x.a.b-c.tld", "a.b-c.tld.nl"]
    for name in others:
        assert (await hr.write_target(name, "v=DMARC1; p=reject")).status == "written"
    # Not ours at all: the report authorization record and the zone's own DMARC record.
    cf.add(f"a.b-c.tld._report._dmarc.{ZONE}", '"v=DMARC1"')
    cf.add(f"_dmarc.{ZONE}", '"v=DMARC1; p=reject"')
    before = [dict(r) for r in cf.records]

    assert (await hr.write_target("a.b-c.tld", RECORD)).status == "written"
    assert (await hr.write_target("a.b-c.tld", "v=DMARC1; p=quarantine")).status == "written"

    assert [r for r in cf.records if r["name"] != f"a.b-c.tld._dmarc.{ZONE}"] == before
    assert len(cf.at(f"a.b-c.tld._dmarc.{ZONE}")) == 1


async def test_records_cloudflare_returns_for_another_name_are_left_alone(cf, zone_dns, monkeypatch):
    """A name filter that matches too widely must not lead to a delete."""
    other = cf.add(f"sub.klant.nl._dmarc.{ZONE}", '"v=DMARC1; p=reject"')
    real = cf.handler

    def loose(request):
        if request.method == "GET":
            cf.calls.append(("GET", ""))
            return httpx.Response(200, json={"success": True, "result": cf.records, "result_info": {"total_pages": 1}})
        return real(request)

    monkeypatch.setattr(
        hr, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(loose), headers={"Authorization": f"Bearer {TOKEN}"})
    )
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "written"
    assert other in cf.records and other["content"] == '"v=DMARC1; p=reject"'
    assert len(cf.at(f"klant.nl._dmarc.{ZONE}")) == 1


async def test_pagination_finds_every_extra(cf, zone_dns):
    target = f"klant.nl._dmarc.{ZONE}"
    cf.page_size = 2
    for i in range(5):
        cf.add(target, f'"v=DMARC1; p=none; rua=mailto:r{i}@example.net"')
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "written"
    assert [hr._txt_value(r["content"]) for r in cf.at(target)] == [RECORD]


async def test_name_outside_the_zone_is_undone(cf, zone_dns):
    cf.rename = f"klant.nl._dmarc.{ZONE}.otherzone.example"
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed"
    assert "not in the Cloudflare zone" in result.detail
    assert cf.records == []


@pytest.mark.parametrize("record", ["v=DMARC1; p=reject; pct=10", "v=DMARC1", "p=none", "v=DMARC1; p=nope"])
async def test_invalid_record_is_refused_before_any_call(cf, zone_dns, record):
    result = await hr.write_target("klant.nl", record)
    assert result.status == "failed" and not result.retry_later
    assert cf.calls == [] and zone_dns.asked == []


async def test_bad_domain_fails_without_a_call(cf, zone_dns):
    result = await hr.write_target("*.klant.nl", RECORD)
    assert result.status == "failed"
    assert cf.calls == []


async def test_unconfigured_without_token_gives_the_manual_step(cf, zone_dns, monkeypatch):
    monkeypatch.setattr(settings, "cloudflare_api_token", None)
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "unconfigured"
    assert f"klant.nl._dmarc.{ZONE}" in result.detail and RECORD in result.detail
    assert cf.calls == []


async def test_unconfigured_without_a_zone(cf, zone_dns, monkeypatch):
    monkeypatch.setattr(settings, "hosted_dmarc_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_address_domain", None)
    monkeypatch.setattr(settings, "hosted_reports_mailbox_address", None)
    assert (await hr.write_target("klant.nl", RECORD)).status == "unconfigured"
    assert cf.calls == []


@pytest.mark.parametrize("code", [429, 500, 502, 503])
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_rate_limit_and_server_errors_fail_with_retry_later(cf, zone_dns, code, method):
    cf.fail[method] = httpx.Response(code, text="<html>busy</html>")
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed" and result.retry_later
    assert str(code) in result.detail and "try again later" in result.detail
    assert cf.records == []
    assert zone_dns.asked == []


async def test_failed_update_keeps_the_old_record(cf, zone_dns):
    await hr.write_target("klant.nl", RECORD)
    cf.fail["PUT"] = httpx.Response(503)
    result = await hr.write_target("klant.nl", "v=DMARC1; p=reject")
    assert result.status == "failed" and result.retry_later
    assert [hr._txt_value(r["content"]) for r in cf.records] == [RECORD]


async def test_failed_delete_of_an_extra_is_not_called_written(cf, zone_dns):
    target = f"klant.nl._dmarc.{ZONE}"
    cf.add(target, f'"{RECORD}"')
    cf.add(target, '"v=DMARC1; p=reject"')
    cf.fail["DELETE"] = httpx.Response(500)
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed" and result.retry_later
    assert "could not be deleted" in result.detail
    cf.fail.clear()
    assert (await hr.write_target("klant.nl", RECORD)).status == "written"
    assert len(cf.at(target)) == 1


async def test_refused_token_fails_without_leaking_it(cf, zone_dns, caplog):
    cf.fail["GET"] = httpx.Response(403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed" and not result.retry_later
    assert "Authentication error" in result.detail
    assert TOKEN not in result.detail and TOKEN not in caplog.text


async def test_success_false_with_200_fails(cf, zone_dns):
    cf.fail["POST"] = httpx.Response(200, json={"success": False, "errors": [{"message": "Record quota exceeded"}]})
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed"
    assert "quota" in result.detail


async def test_network_error_fails_without_leaking(cf, zone_dns, caplog):
    cf.fail["GET"] = httpx.ConnectError(f"boom Bearer {TOKEN}")
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "failed" and result.retry_later
    assert "ConnectError" in result.detail
    assert TOKEN not in result.detail and TOKEN not in caplog.text


async def test_stale_name_servers_give_unconfirmed(cf, zone_dns):
    await hr.write_target("klant.nl", RECORD)
    zone_dns.stale = {f"klant.nl._dmarc.{ZONE}": [RECORD]}
    result = await hr.write_target("klant.nl", "v=DMARC1; p=reject")
    assert result.status == "unconfirmed" and result.retry_later
    assert result.previous == RECORD
    assert RECORD in result.detail


async def test_empty_read_back_gives_unconfirmed(cf, zone_dns):
    zone_dns.stale = {}
    assert (await hr.write_target("klant.nl", RECORD)).status == "unconfirmed"


async def test_two_records_on_the_name_servers_give_unconfirmed(cf, zone_dns):
    zone_dns.stale = {f"klant.nl._dmarc.{ZONE}": [RECORD, "v=DMARC1; p=reject"]}
    assert (await hr.write_target("klant.nl", RECORD)).status == "unconfirmed"


async def test_one_lagging_name_server_gives_unconfirmed(cf, zone_dns, monkeypatch):
    real = zone_dns.ask

    async def ask(ip, name, rdtype):
        if ip == NS_IPS[1]:
            return zone_dns.response(name, rdtype, ['"v=DMARC1; p=none"'])
        return await real(ip, name, rdtype)

    monkeypatch.setattr(hr, "_ask", ask)
    assert (await hr.write_target("klant.nl", "v=DMARC1; p=reject")).status == "unconfirmed"


async def test_unreachable_name_servers_give_unconfirmed_even_when_unchanged(cf, zone_dns):
    await hr.write_target("klant.nl", RECORD)
    zone_dns.down = set(NS_IPS)
    result = await hr.write_target("klant.nl", RECORD)
    assert result.status == "unconfirmed"


async def test_one_name_server_down_still_confirms(cf, zone_dns):
    zone_dns.down = {NS_IPS[0]}
    assert (await hr.write_target("klant.nl", RECORD)).status == "written"


async def test_read_back_retries_until_the_name_servers_catch_up(cf, zone_dns, monkeypatch):
    real = zone_dns.ask
    rounds = []

    async def ask(ip, name, rdtype):
        rounds.append(ip)
        if len(rounds) <= 2:
            return zone_dns.response(name, rdtype, [])
        return await real(ip, name, rdtype)

    monkeypatch.setattr(hr, "_ask", ask)
    assert (await hr.write_target("klant.nl", RECORD)).status == "written"
    assert len(rounds) == 4


@pytest.mark.parametrize("kind", ["servfail", "not_authoritative"])
async def test_answers_that_are_not_authoritative_do_not_confirm(cf, zone_dns, monkeypatch, kind):
    async def ask(ip, name, rdtype):
        if kind == "servfail":
            return zone_dns.response(name, rdtype, [], rcode=dns.rcode.SERVFAIL)
        return zone_dns.response(name, rdtype, [f'"{RECORD}"'], aa=False)

    monkeypatch.setattr(hr, "_ask", ask)
    assert (await hr.write_target("klant.nl", RECORD)).status == "unconfirmed"


# --- reading ---


async def test_read_target(cf, zone_dns):
    assert await hr.read_target("klant.nl") is None
    await hr.write_target("klant.nl", RECORD)
    assert await hr.read_target("klant.nl") == RECORD
    assert await hr.read_target("ander.nl") is None


async def test_read_target_raises_when_no_server_answers(cf, zone_dns):
    zone_dns.down = set(NS_IPS)
    with pytest.raises(DnsLookupError):
        await hr.read_target("klant.nl")


async def test_read_ignores_records_of_other_names_in_the_answer(cf, zone_dns, monkeypatch):
    async def ask(ip, name, rdtype):
        response = zone_dns.response(name, rdtype, [])
        response.answer.append(dns.rrset.from_text(f"ander.nl._dmarc.{ZONE}.", 300, "IN", "TXT", '"v=DMARC1; p=reject"'))
        return response

    monkeypatch.setattr(hr, "_ask", ask)
    assert await hr.read_target("klant.nl") is None


class _Rdata:
    def __init__(self, target):
        self.target = dns.name.from_text(target)


class _Answer(list):
    def __init__(self, canonical, targets):
        super().__init__(_Rdata(t) for t in targets)
        self.canonical_name = dns.name.from_text(canonical)


async def test_name_servers_are_found_by_walking_up(monkeypatch):
    import dns.resolver

    asked = []

    class Resolver:
        async def resolve(self, name, rdtype):
            asked.append(name)
            if name == "_dmarc.klant.nl":
                # A CNAME here was followed: not a zone.
                return _Answer("klant.nl._dmarc.example.net", ["ns.other.example"])
            if name == "klant.nl":
                return _Answer("klant.nl", ["ns2.host.example.", "ns1.host.example."])
            raise dns.resolver.NXDOMAIN

    async def address(host):
        return {"ns1.host.example": ["192.0.2.1", "2001:db8::1"], "ns2.host.example": ["192.0.2.2"]}[host]

    monkeypatch.setattr(hr.dns_resolver, "_get_resolver", lambda: Resolver())
    monkeypatch.setattr(hr, "resolve_address", address)
    hr._name_servers.clear()
    assert await hr._nameserver_ips("_dmarc.klant.nl") == ["192.0.2.1", "2001:db8::1", "192.0.2.2"]
    assert asked == ["_dmarc.klant.nl", "klant.nl"]
    await hr._nameserver_ips("_dmarc.klant.nl")
    assert len(asked) == 2  # cached
    hr._name_servers.clear()


async def test_no_name_servers_is_a_lookup_error(monkeypatch):
    import dns.resolver

    class Resolver:
        async def resolve(self, name, rdtype):
            raise dns.resolver.NoAnswer

    monkeypatch.setattr(hr.dns_resolver, "_get_resolver", lambda: Resolver())
    hr._name_servers.clear()
    with pytest.raises(DnsLookupError):
        await hr._nameserver_ips("klant.nl")


# --- the customer's side ---

NAME = "_dmarc.klant.nl"
TARGET = f"klant.nl._dmarc.{ZONE}"


def delegate(recursive, zone_dns, record=RECORD):
    recursive.cname[NAME] = TARGET + "."
    recursive.txt[NAME] = [record] if record else []
    zone_dns.extra[(NAME, "CNAME")] = [TARGET + "."]
    zone_dns.extra[(NAME, "TXT")] = []


async def test_delegation_ok(cf, zone_dns, recursive):
    await hr.write_target("klant.nl", RECORD)
    delegate(recursive, zone_dns)
    d = await hr.check_delegation("Klant.nl")
    assert d.status == "ok"
    assert (d.domain, d.name, d.target, d.cname_target) == ("klant.nl", NAME, TARGET, TARGET)
    assert d.target_record == RECORD and d.detail is None


async def test_a_cname_to_an_empty_target_is_never_ok(cf, zone_dns, recursive):
    delegate(recursive, zone_dns, record=None)
    d = await hr.check_delegation("klant.nl")
    assert d.status == "empty" and d.target_record is None and d.current_record is None
    assert d.detail == f"{TARGET} has no DMARC record: klant.nl has no DMARC record right now."
    assert d.instruction is None and hr.instruction_for("klant.nl", "empty") is None
    assert await hr.points_at_target("klant.nl") is True
    # Nothing to copy: the old record is gone.
    assert (await hr.prepare("klant.nl")).status == "already_delegated" and cf.calls == []


async def test_a_target_that_holds_something_else_is_empty_too(cf, zone_dns, recursive):
    delegate(recursive, zone_dns, record=None)
    cf.add(TARGET, '"not a dmarc record"')
    assert (await hr.check_delegation("klant.nl")).status == "empty"


async def test_a_txt_of_its_own_does_not_point_at_the_target(cf, zone_dns, recursive):
    recursive.txt[NAME] = [RECORD]
    assert await hr.points_at_target("klant.nl") is False
    recursive.cname[NAME] = "klant-nl.hosted.othervendor.example"
    assert await hr.points_at_target("klant.nl") is False


async def test_plain_txt_is_not_delegated_and_returns_the_record(cf, zone_dns, recursive):
    recursive.txt[NAME] = ["google-site-verification=abc", "v=DMARC1; p=quarantine; rua=mailto:x@klant.nl"]
    d = await hr.check_delegation("klant.nl")
    assert d.status == "not_delegated"
    assert d.current_record == "v=DMARC1; p=quarantine; rua=mailto:x@klant.nl" and d.record_count == 1
    assert f"delete the TXT record at {NAME}" in d.instruction
    assert f"create a CNAME record at {NAME} pointing to {TARGET}" in d.instruction


async def test_txt_equal_to_ours_is_still_not_delegated(cf, zone_dns, recursive):
    await hr.write_target("klant.nl", RECORD)
    recursive.txt[NAME] = [RECORD]
    assert (await hr.check_delegation("klant.nl")).status == "not_delegated"


async def test_cname_elsewhere_is_wrong_target(cf, zone_dns, recursive):
    recursive.cname[NAME] = "klant-nl.hosted.othervendor.example"
    recursive.txt[NAME] = ["v=DMARC1; p=reject; rua=mailto:x@othervendor.example"]
    d = await hr.check_delegation("klant.nl")
    assert d.status == "wrong_target"
    assert d.cname_target == "klant-nl.hosted.othervendor.example"
    assert d.current_record.startswith("v=DMARC1; p=reject")
    assert f"delete the CNAME record at {NAME}" in d.instruction


async def test_cname_to_another_customers_target_is_wrong_target(cf, zone_dns, recursive):
    recursive.cname[NAME] = f"ander.nl._dmarc.{ZONE}"
    assert (await hr.check_delegation("klant.nl")).status == "wrong_target"


async def test_nothing_there_is_missing(cf, zone_dns, recursive):
    recursive.txt[NAME] = ["not a dmarc record"]
    d = await hr.check_delegation("klant.nl")
    assert d.status == "missing" and d.current_record is None
    assert "delete" not in d.instruction and TARGET in d.instruction


async def test_resolver_failure_is_lookup_failed(cf, zone_dns, recursive):
    recursive.broken = True
    assert (await hr.check_delegation("klant.nl")).status == "lookup_failed"


async def test_txt_beside_the_cname_is_a_conflict(cf, zone_dns, recursive):
    await hr.write_target("klant.nl", RECORD)
    delegate(recursive, zone_dns)
    zone_dns.extra[(NAME, "TXT")] = ['"v=DMARC1; p=none"']
    d = await hr.check_delegation("klant.nl")
    assert d.status == "conflict"
    assert d.current_record == "v=DMARC1; p=none"
    assert "delete the TXT record" in d.instruction


async def test_cname_missing_on_a_name_server_is_inconsistent(cf, zone_dns, recursive, monkeypatch):
    await hr.write_target("klant.nl", RECORD)
    delegate(recursive, zone_dns)
    real = zone_dns.ask

    async def ask(ip, name, rdtype):
        if ip == NS_IPS[1] and (name, rdtype) == (NAME, "CNAME"):
            return zone_dns.response(name, rdtype, [])
        return await real(ip, name, rdtype)

    monkeypatch.setattr(hr, "_ask", ask)
    assert (await hr.check_delegation("klant.nl")).status == "inconsistent"


async def test_customer_name_servers_down_is_lookup_failed(cf, zone_dns, recursive):
    delegate(recursive, zone_dns)
    zone_dns.down = set(NS_IPS)
    assert (await hr.check_delegation("klant.nl")).status == "lookup_failed"


async def test_bad_domain_is_lookup_failed_not_an_exception(cf, zone_dns, recursive):
    d = await hr.check_delegation("*.klant.nl")
    assert d.status == "lookup_failed" and d.target is None


# --- prepare ---


async def test_prepare_copies_the_published_record_and_can_be_repeated(cf, zone_dns, recursive):
    published = "v=DMARC1; p=quarantine; rua=mailto:x@klant.nl"
    recursive.txt[NAME] = [published]
    first = await hr.prepare("klant.nl")
    assert first.status == "copied" and first.record == published
    assert [hr._txt_value(r["content"]) for r in cf.at(TARGET)] == [published]
    second = await hr.prepare("klant.nl")
    assert second.status == "unchanged"
    assert len(cf.records) == 1


async def test_prepare_copies_through_another_vendors_cname(cf, zone_dns, recursive):
    recursive.cname[NAME] = "klant-nl.hosted.othervendor.example"
    recursive.txt[NAME] = ["v=DMARC1; p=reject"]
    result = await hr.prepare("klant.nl")
    assert result.status == "copied"
    assert await hr.read_target("klant.nl") == "v=DMARC1; p=reject"


async def test_prepare_follows_a_changed_record(cf, zone_dns, recursive):
    recursive.txt[NAME] = ["v=DMARC1; p=none"]
    await hr.prepare("klant.nl")
    recursive.txt[NAME] = ["v=DMARC1; p=reject"]
    assert (await hr.prepare("klant.nl")).status == "copied"
    assert [hr._txt_value(r["content"]) for r in cf.at(TARGET)] == ["v=DMARC1; p=reject"]


async def test_prepare_leaves_a_delegated_domain_alone(cf, zone_dns, recursive):
    await hr.write_target("klant.nl", RECORD)
    delegate(recursive, zone_dns)
    cf.calls.clear()
    result = await hr.prepare("klant.nl")
    assert result.status == "already_delegated" and result.record == RECORD
    assert cf.calls == []


async def test_prepare_with_nothing_published(cf, zone_dns, recursive):
    result = await hr.prepare("klant.nl")
    assert result.status == "nothing_to_copy"
    assert cf.calls == []


@pytest.mark.parametrize(
    "published",
    [["v=DMARC1; p=quarantine; pct=25"], ["v=DMARC1; p=none", "v=DMARC1; p=reject"], ["v=DMARC1; rua=mailto:x@klant.nl"]],
)
async def test_prepare_does_not_copy_a_record_it_would_have_to_change(cf, zone_dns, recursive, published):
    recursive.txt[NAME] = published
    result = await hr.prepare("klant.nl")
    assert result.status == "cannot_copy" and result.detail
    assert cf.calls == []


async def test_prepare_says_what_to_do_about_pct(cf, zone_dns, recursive):
    recursive.txt[NAME] = ["v=DMARC1; p=quarantine; PCT = 25; rua=mailto:x@klant.nl"]
    result = await hr.prepare("klant.nl")
    assert result.status == "cannot_copy" and cf.calls == []
    assert result.detail == (
        "The record at _dmarc.klant.nl has pct=, which a hosted record cannot hold. "
        "Remove pct= from that record in the DNS of klant.nl first."
    )
    assert not hr.has_pct("v=DMARC1; p=none; rua=mailto:pct=1@klant.nl") and not hr.has_pct(None)


async def test_prepare_passes_on_a_failed_write(cf, zone_dns, recursive):
    recursive.txt[NAME] = ["v=DMARC1; p=none"]
    cf.fail["POST"] = httpx.Response(429)
    result = await hr.prepare("klant.nl")
    assert result.status == "failed" and result.write.retry_later


async def test_prepare_passes_on_lookup_failures_and_conflicts(cf, zone_dns, recursive):
    recursive.broken = True
    assert (await hr.prepare("klant.nl")).status == "lookup_failed"
    recursive.broken = False
    delegate(recursive, zone_dns)
    zone_dns.extra[(NAME, "TXT")] = ['"v=DMARC1; p=none"']
    assert (await hr.prepare("klant.nl")).status == "blocked"
    assert cf.calls == []
