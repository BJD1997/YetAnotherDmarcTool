from datetime import date

import pytest

from app.services.protection import streams
from app.services.protection.types import DkimAuth, Record, SenderName, SpfAuth

DAY = date(2026, 12, 1)


def rec(ip: str, count: int, header_from: str = "example.nl") -> Record:
    return Record(DAY, "google.com", ip, count, header_from, None, "none", False, False)


@pytest.fixture(autouse=True)
def name_by_first_octet(monkeypatch):
    def fake(record, own_domain):
        key = "net" + record.source_ip.split(".")[0]
        return SenderName(key, key.upper(), None, "ip")

    monkeypatch.setattr(streams, "name_sender", fake)


def test_groups_by_sender_key_largest_first():
    result = streams.build_streams("example.nl", [rec("10.0.0.1", 2), rec("20.0.0.1", 5), rec("10.0.0.2", 1), rec("20.0.0.9", 4)])
    assert [(s.sender.key, s.volume, len(s.records)) for s in result] == [("net20", 9, 2), ("net10", 3, 2)]
    assert all(s.domain == "example.nl" for s in result)


def test_equal_volume_is_ordered_by_key():
    result = streams.build_streams("example.nl", [rec("30.0.0.1", 2), rec("10.0.0.1", 2)])
    assert [s.sender.key for s in result] == ["net10", "net30"]


def test_skips_other_domains_keeps_subdomains():
    records = [
        rec("10.0.0.1", 1, "Mail.Example.NL."),
        rec("10.0.0.1", 1, "other.nl"),
        rec("10.0.0.1", 1, "notexample.nl"),
        rec("10.0.0.1", 1, "example.nl.evil.com"),
    ]
    result = streams.build_streams("Example.nl", records)
    assert len(result) == 1
    assert result[0].volume == 1


def test_own_domain_is_passed_to_naming(monkeypatch):
    seen = []

    def fake(record, own_domain):
        seen.append(own_domain)
        return SenderName("k", "K", None, "ip")

    monkeypatch.setattr(streams, "name_sender", fake)
    streams.build_streams("Example.NL.", [rec("10.0.0.1", 1)])
    assert seen == ["example.nl"]


def test_no_records():
    assert streams.build_streams("example.nl", []) == []


# --- the pool of scattered unnamed servers


def frag(ip, day=0, count=4, **kw):
    fields = dict(envelope_from=None, disposition="none", dkim_aligned=False, spf_aligned=False)
    fields.update(kw)
    return Record(date(2026, 12, 1 + day), "google.com", ip, count, "example.nl", **fields)


@pytest.fixture
def by_network(monkeypatch):
    def fake(record, own_domain):
        if record.ptr:
            return SenderName("host.example", "host.example", None, "ptr")
        net = streams.network_of(record.source_ip)
        return SenderName("ip:" + net, net, None, "ip")

    monkeypatch.setattr(streams, "name_sender", fake)


def keys(result):
    return [s.sender.key for s in result]


def test_scattered_fragments_become_one_stream(by_network):
    records = [frag(f"198.18.{n}.7", day=n % 2) for n in range(12)]
    result = streams.build_streams("example.nl", records)
    assert keys(result) == ["pool:unnamed"]
    assert (result[0].volume, result[0].sender.name, result[0].sender.source) == (48, "Scattered unnamed servers", "ip")


def test_one_or_two_fragments_stay_separate(by_network):
    result = streams.build_streams("example.nl", [frag("198.18.1.7"), frag("198.18.2.7")])
    assert keys(result) == ["ip:198.18.1.0/24", "ip:198.18.2.0/24"]


def test_network_that_comes_back_stays_its_own_stream(by_network):
    """What a forgotten server of the customer looks like."""
    scattered = [frag(f"198.18.{n}.7") for n in range(5)]
    recurring = [frag("203.0.113.9", day=d, count=1) for d in (0, 10, 20)]
    two_days = [frag("203.0.114.9", day=d, count=1) for d in (0, 10)]
    result = streams.build_streams("example.nl", scattered + recurring + two_days)
    assert keys(result) == ["pool:unnamed", "ip:203.0.113.0/24", "ip:203.0.114.0/24"]
    assert result[0].volume == 20


def test_two_days_in_a_row_with_others_on_both_is_a_fragment(by_network):
    records = [frag(f"198.18.{n}.7", day=d) for n in range(4) for d in (0, 1)]
    assert keys(streams.build_streams("example.nl", records)) == ["pool:unnamed"]


def test_network_that_came_alone_is_never_pooled(by_network):
    """A server of the customer on its one run. More forgeries on other days
    do not turn it into one of them."""
    alone = [frag("203.0.113.9", day=3, count=20)]
    assert keys(streams.build_streams("example.nl", alone)) == ["ip:203.0.113.0/24"]
    bursts = [frag(f"198.{18 + d}.{n}.7", day=d) for n in range(6) for d in (0, 9)]
    result = streams.build_streams("example.nl", alone + bursts)
    assert keys(result) == ["pool:unnamed", "ip:203.0.113.0/24"]
    # One other network on its day is not a burst either.
    result = streams.build_streams("example.nl", alone + bursts + [frag("203.0.200.9", day=3)])
    assert "ip:203.0.113.0/24" in keys(result) and "ip:203.0.200.0/24" in keys(result)


def test_forgers_cannot_stay_out_of_the_pool_by_coming_on_many_days(by_network):
    """Each network once, a few every day: still one group."""
    records = [frag(f"198.{18 + d}.{n}.7", day=d) for d in range(10) for n in range(3)]
    assert keys(streams.build_streams("example.nl", records)) == ["pool:unnamed"]


def test_network_remembered_from_before_came_back(by_network):
    from datetime import date

    burst = [frag(f"198.18.{n}.7", day=5) for n in range(6)]
    result = streams.build_streams("example.nl", burst, first_seen={"ip:198.18.2.0/24": date(2026, 9, 1)})
    assert keys(result) == ["pool:unnamed", "ip:198.18.2.0/24"]
    # Remembered from these same days: nothing new.
    same = streams.build_streams("example.nl", burst, first_seen={"ip:198.18.2.0/24": date(2026, 12, 6)})
    assert keys(same) == ["pool:unnamed"]
    day_before = streams.build_streams("example.nl", burst, first_seen={"ip:198.18.2.0/24": date(2026, 12, 5)})
    assert keys(day_before) == ["pool:unnamed"]


def test_anything_passing_keeps_a_network_out(by_network):
    scattered = [frag(f"198.18.{n}.7") for n in range(5)]
    cases = [
        frag("203.0.1.9", dkim_aligned=True),
        frag("203.0.2.9", spf=(SpfAuth("example.nl", "mfrom", "pass"),)),
        frag("203.0.3.9", spf=(SpfAuth("mail.host.example", "helo", "pass"),)),
        frag("203.0.4.9", dkim=(DkimAuth("sub.example.nl", "s", "pass"),)),
    ]
    result = streams.build_streams("example.nl", scattered + cases)
    assert sorted(keys(result)) == ["ip:203.0.1.0/24", "ip:203.0.2.0/24", "ip:203.0.3.0/24", "ip:203.0.4.0/24", "pool:unnamed"]


def test_one_passing_row_keeps_the_whole_network_out(by_network):
    scattered = [frag(f"198.18.{n}.7") for n in range(5)]
    mixed = [frag("203.0.1.9"), frag("203.0.1.10", spf_aligned=True)]
    result = streams.build_streams("example.nl", scattered + mixed)
    assert "ip:203.0.1.0/24" in keys(result)


def test_named_servers_are_never_pooled(by_network):
    records = [frag(f"198.18.{n}.7", ptr=f"vps{n}.host.example") for n in range(5)]
    assert keys(streams.build_streams("example.nl", records)) == ["host.example"]


def test_own_bounce_address_or_fake_signature_keeps_nothing_out(by_network):
    """Both are free to write, so a forger could hold a domain open with them."""
    records = [frag(f"198.18.{n}.7") for n in range(3)]
    records.append(frag("203.0.1.9", envelope_from="example.nl", spf=(SpfAuth("example.nl", "mfrom", "softfail"),)))
    records.append(frag("203.0.2.9", dkim=(DkimAuth("example.nl", "s", "fail"),)))
    assert keys(streams.build_streams("example.nl", records)) == ["pool:unnamed"]


def test_one_off_server_without_any_identity_hides_in_the_pool(by_network):
    """The stated limit: a small run from a server with no name, SPF or DKIM,
    on a day forgers are busy."""
    forgers = [frag(f"198.18.{n}.7") for n in range(10)]
    small_run = [frag("203.0.113.9", count=30, envelope_from="example.nl")]
    assert keys(streams.build_streams("example.nl", forgers + small_run)) == ["pool:unnamed"]
    # Reviewed, it is judged by itself.
    kept = streams.build_streams("example.nl", forgers + small_run, keep={"ip:203.0.113.0/24": "approved"})
    assert keys(kept) == ["pool:unnamed", "ip:203.0.113.0/24"]
    # Alone, it is not pooled.
    assert keys(streams.build_streams("example.nl", small_run)) == ["ip:203.0.113.0/24"]


def test_run_of_mail_under_the_own_bounce_address_stays_out(by_network):
    """An invoice run from a forgotten server, on a day forgers are busy."""
    forgers = [frag(f"198.18.{n}.7") for n in range(10)]
    run = [frag("203.0.113.9", count=streams.OWN_RUN_MIN_MESSAGES, envelope_from="billing@example.nl")]
    assert keys(streams.build_streams("example.nl", forgers + run)) == ["ip:203.0.113.0/24", "pool:unnamed"]
    # Under another bounce address it is one of the many.
    other = [frag("203.0.113.9", count=300, envelope_from="x@other.example")]
    assert keys(streams.build_streams("example.nl", forgers + other)) == ["pool:unnamed"]


def test_many_addresses_with_a_little_each_are_no_run(by_network):
    """A forger cannot leave the pool by spreading a run over a network."""
    forgers = [frag(f"198.18.{n}.7") for n in range(10)]
    spread = [frag(f"203.0.113.{i}", count=10, envelope_from="example.nl") for i in range(1, 30)]
    assert keys(streams.build_streams("example.nl", forgers + spread)) == ["pool:unnamed"]


def test_kept_networks_do_not_count_towards_the_pool(by_network):
    records = [frag(f"198.18.{n}.7") for n in range(3)]
    result = streams.build_streams("example.nl", records, keep=["ip:198.18.0.0/24"])
    assert "pool:unnamed" not in keys(result)


# --- stray messages, weeks apart

WEEK_LATER = date(2026, 12, 8)


def test_a_stray_message_joins_the_pool_after_a_week(by_network):
    records = [frag("198.18.1.7", count=1), frag("203.0.113.9", day=3, count=40)]
    assert keys(streams.build_streams("example.nl", records)) == ["ip:203.0.113.0/24", "ip:198.18.1.0/24"]
    assert "pool:unnamed" not in keys(streams.build_streams("example.nl", records, today=date(2026, 12, 7)))
    result = streams.build_streams("example.nl", records, today=WEEK_LATER)
    assert keys(result) == ["ip:203.0.113.0/24", "pool:unnamed"]
    assert result[1].volume == 1


def test_a_stray_may_pass_for_a_domain_of_its_own_or_have_a_name(by_network):
    theirs = (SpfAuth("shop.example", "mfrom", "pass"),)
    records = [frag("198.18.1.7", count=2, spf=theirs), frag("198.18.2.7", count=1, ptr="mail.shop.example")]
    assert keys(streams.build_streams("example.nl", records, today=WEEK_LATER)) == ["pool:unnamed"]


@pytest.mark.parametrize(
    "row",
    [
        dict(count=3),
        dict(spf=(SpfAuth("bounce.example.nl", "mfrom", "pass"),)),
        dict(dkim=(DkimAuth("example.nl", "s1", "pass"),)),
        dict(dkim_aligned=True),
        dict(ptr="web01.example.nl"),
        dict(ptr="static.host.example", envelope_from="example.nl"),
    ],
)
def test_what_keeps_a_small_sender_out_of_the_pool(by_network, row):
    result = streams.build_streams("example.nl", [frag("198.18.1.7", **{"count": 1, **row})], today=WEEK_LATER)
    assert "pool:unnamed" not in keys(result)


def test_a_stray_that_came_back_or_is_known_stays_out(by_network):
    twice = [frag("198.18.1.7", count=1), frag("198.18.1.7", day=20, count=1)]
    assert keys(streams.build_streams("example.nl", twice, today=date(2026, 12, 30))) == ["ip:198.18.1.0/24"]
    once = [frag("198.18.1.7", day=20, count=1)]
    before = {"ip:198.18.1.0/24": date(2026, 9, 1)}
    assert keys(streams.build_streams("example.nl", once, first_seen=before, today=date(2026, 12, 30))) == ["ip:198.18.1.0/24"]
    assert keys(streams.build_streams("example.nl", once, keep={"ip:198.18.1.0/24"}, today=date(2026, 12, 30))) == ["ip:198.18.1.0/24"]


def test_a_known_service_is_never_a_stray(monkeypatch):
    monkeypatch.setattr(streams, "name_sender", lambda record, own: SenderName("svc:sendgrid/other", "SendGrid", "Marketing", "ptr"))
    assert keys(streams.build_streams("example.nl", [frag("198.18.1.7", count=1)], today=WEEK_LATER)) == ["svc:sendgrid/other"]
