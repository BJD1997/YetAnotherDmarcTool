from datetime import date

import pytest

from app.services.protection import streams
from app.services.protection.types import Record, SenderName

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
