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


def test_forensic_reports_are_skipped_unless_turned_on(monkeypatch):
    parsed = []

    def _parse(raw, offline):
        parsed.append(raw)
        return {"report_type": "forensic", "report": {"reported_domain": "example.com"}}

    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", _parse)
    marked = b"Content-Type: Message/Feedback-Report\r\n\r\n"

    monkeypatch.setattr(parsedmarc_adapter.settings, "forensic_reports_enabled", False)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError, match="forensic"):
        parsedmarc_adapter.parse_report_email(marked)
    assert parsed == []
    with pytest.raises(parsedmarc_adapter.UnparseableReportError, match="forensic"):
        parsedmarc_adapter.parse_report_email(b"Subject: x\r\n\r\nrecognized by the parser only")

    monkeypatch.setattr(parsedmarc_adapter.settings, "forensic_reports_enabled", True)
    assert parsedmarc_adapter.parse_report_email(marked)["report_type"] == "forensic"


def test_a_normal_report_passes():
    result = _aggregate(records=3, header_from="mail.example.com")
    assert parsedmarc_adapter._check_limits(result) is None


def _nested(depth: int) -> bytes:
    body = "Content-Type: text/plain\n\nhello\n"
    for level in range(depth):
        b = f"b{level}"
        body = f'Content-Type: multipart/mixed; boundary="{b}"\n\n--{b}\n{body}\n--{b}--\n'
    return ("Subject: report\n" + body).encode()


def test_deeply_nested_parts_are_refused_before_parsing(monkeypatch):
    def _never(*args, **kwargs):
        raise AssertionError("parsedmarc was called")

    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", _never)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError, match="nested"):
        parsedmarc_adapter.parse_report_email(_nested(parsedmarc_adapter.MAX_MIME_DEPTH + 2))


def test_too_many_parts_are_refused_before_parsing(monkeypatch):
    def _never(*args, **kwargs):
        raise AssertionError("parsedmarc was called")

    parts = "".join("--b\nContent-Type: text/plain\n\nx\n" for _ in range(parsedmarc_adapter.MAX_MIME_PARTS + 1))
    raw = f'Subject: report\nContent-Type: multipart/mixed; boundary="b"\n\n{parts}--b--\n'.encode()
    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", _never)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError, match="parts"):
        parsedmarc_adapter.parse_report_email(raw)


def test_a_normal_structure_reaches_the_parser(monkeypatch):
    seen = []
    monkeypatch.setattr(parsedmarc_adapter.parsedmarc, "parse_report_email", lambda raw, offline: seen.append(raw) or {"report_type": "smtp_tls", "report": {"policies": []}})
    parsedmarc_adapter.parse_report_email(_nested(3))
    assert seen


async def test_a_parse_that_runs_too_long_is_unparseable(monkeypatch):
    import threading

    release = threading.Event()
    monkeypatch.setattr(parsedmarc_adapter, "PARSE_TIMEOUT_SECONDS", 0.1)
    with pytest.raises(parsedmarc_adapter.UnparseableReportError, match="longer than"):
        await parsedmarc_adapter.in_parse_thread(lambda raw: release.wait(5), b"")
    release.set()


def test_mail_python_cant_read_has_no_recipients(monkeypatch):
    from app.workers.jobs import hosted_reports_poll_job

    def _boom(raw):
        raise IndexError("bad header")

    monkeypatch.setattr(hosted_reports_poll_job.email, "message_from_bytes", _boom)
    assert hosted_reports_poll_job._recipient_addresses(b"x") == []
