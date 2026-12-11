"""Report mailboxes are public, so oversized messages and reports that
unpack to something huge are refused before they eat the worker's memory."""

import gzip

import httpx
import parsedmarc
import pytest

from app.services.graph import mailbox_poller
from app.services.ingestion import parsedmarc_adapter


def _serve(monkeypatch, body: bytes):
    async def _token(_tenant_id):
        return "token"

    real_client = httpx.AsyncClient
    monkeypatch.setattr(mailbox_poller, "get_graph_token", _token)
    monkeypatch.setattr(
        mailbox_poller.httpx, "AsyncClient",
        lambda **kwargs: real_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=body)), **kwargs),
    )


async def test_oversized_message_is_not_downloaded(monkeypatch):
    monkeypatch.setattr(mailbox_poller, "MAX_MESSAGE_BYTES", 1024)
    _serve(monkeypatch, b"x" * 4096)

    with pytest.raises(mailbox_poller.MessageTooLargeError):
        await mailbox_poller.fetch_message_raw_mime(tenant_id="t", mailbox="m@example.com", message_id="1")


async def test_normal_message_is_downloaded(monkeypatch):
    _serve(monkeypatch, b"x" * 4096)

    assert await mailbox_poller.fetch_message_raw_mime(tenant_id="t", mailbox="m@example.com", message_id="1") == b"x" * 4096


def test_report_that_unpacks_past_25_mb_is_refused():
    assert parsedmarc.MAX_DECOMPRESSED_REPORT_SIZE == parsedmarc_adapter.MAX_DECOMPRESSED_REPORT_BYTES == 25 * 1024 * 1024
    bomb = gzip.compress(b"<feedback>" + b" " * (26 * 1024 * 1024))

    with pytest.raises(parsedmarc.ParserError, match="limit"):
        parsedmarc.extract_report(bomb)


def _aggregate(domain="example.com", records=1, header_from="example.com"):
    record = {"identifiers": {"header_from": header_from}}
    return {"report_type": "aggregate", "report": {"policy_published": {"domain": domain}, "records": [record] * records}}


@pytest.mark.parametrize(
    "result",
    [
        _aggregate(domain="a." * 200 + "example.com"),
        _aggregate(header_from="x" * 64 + ".example.com"),
        _aggregate(records=parsedmarc_adapter.MAX_RECORDS_PER_REPORT + 1),
        {"report_type": "smtp_tls", "report": {"policies": [{"policy_domain": "a..example.com"}]}},
    ],
)
def test_reports_past_dns_or_size_limits_are_unparseable(monkeypatch, result):
    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", lambda raw, offline: result)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError):
        parsedmarc_adapter.parse_report_email(b"")


def test_any_parser_crash_is_unparseable(monkeypatch):
    def _crash(raw, offline):
        raise RecursionError("deep")

    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", _crash)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError):
        parsedmarc_adapter.parse_report_email(b"")


def test_a_normal_report_passes():
    result = _aggregate(records=3, header_from="mail.example.com")
    assert parsedmarc_adapter._check_limits(result) is None
