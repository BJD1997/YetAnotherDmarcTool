"""The two connections this app makes to customer-controlled hosts: the
STARTTLS probe of a domain's MX hosts and the MTA-STS policy fetch."""

import asyncio

import httpx
import pytest

from app.services.dns_checks import mta_sts, starttls


def _resolves_to(monkeypatch, address: str):
    async def fake_getaddrinfo(host, port, **_kwargs):
        return [(None, None, None, "", (address, port))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize("address", ["10.21.0.5", "127.0.0.1", "169.254.169.254", "172.28.0.3", "::1"])
async def test_starttls_probe_refuses_internal_mx_hosts(monkeypatch, address):
    _resolves_to(monkeypatch, address)
    connected = []

    async def fake_open_connection(*args, **kwargs):
        connected.append(args)
        raise AssertionError("must not connect")

    monkeypatch.setattr(starttls.asyncio, "open_connection", fake_open_connection)

    finding = await starttls._probe_host("mx.attacker.example")

    assert finding.status == "error"
    assert "public address" in finding.summary
    assert connected == []


async def test_starttls_probe_connects_to_the_checked_address(monkeypatch):
    _resolves_to(monkeypatch, "8.8.8.8")
    seen = []

    async def fake_open_connection(host, port):
        seen.append((host, port))
        raise OSError("stop here")

    monkeypatch.setattr(starttls.asyncio, "open_connection", fake_open_connection)

    await starttls._probe_host("mx.example.com")

    # The address already vetted, not the hostname (which could re-resolve).
    assert seen == [("8.8.8.8", 25)]


def _serve(monkeypatch, body: bytes, status: int = 200, seen: list | None = None):
    async def allow(_host, _port):
        return "203.0.113.7"

    def handler(request):
        if seen is not None:
            seen.append((request.url.host, request.headers["host"], request.extensions.get("sni_hostname")))
        return httpx.Response(status, content=body)

    monkeypatch.setattr(mta_sts, "resolve_public_address", allow)
    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient
    monkeypatch.setattr(mta_sts.httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))


async def test_policy_fetch_reads_a_normal_policy(monkeypatch):
    _serve(monkeypatch, b"version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n")

    result = await mta_sts.fetch_policy_file("example.com")

    assert result.error is None
    assert "mode: enforce" in result.body


async def test_policy_fetch_refuses_an_oversized_body(monkeypatch):
    _serve(monkeypatch, b"x" * (mta_sts.MAX_POLICY_BYTES + 1))

    result = await mta_sts.fetch_policy_file("example.com")

    assert result.body is None
    assert "larger than 64 KB" in result.error


async def test_policy_fetch_reports_http_errors(monkeypatch):
    _serve(monkeypatch, b"nope", status=404)

    result = await mta_sts.fetch_policy_file("example.com")

    assert result.error == "MTA-STS policy fetch returned HTTP 404"



async def test_policy_fetch_connects_to_the_checked_address(monkeypatch):
    seen = []
    _serve(monkeypatch, b"version: STSv1\n", seen=seen)

    await mta_sts.fetch_policy_file("example.com")

    assert seen == [("203.0.113.7", "mta-sts.example.com", "mta-sts.example.com")]


async def test_a_refused_address_is_not_shown(monkeypatch):
    _resolves_to(monkeypatch, "172.28.0.3")

    result = await mta_sts.fetch_policy_file("example.com")

    assert "public address" in result.error and "172.28" not in result.error


async def test_an_endless_smtp_reply_is_cut_off():
    reader = asyncio.StreamReader()
    for _ in range(starttls.MAX_REPLY_LINES + 5):
        reader.feed_data(b"220-filler\r\n")

    with pytest.raises(ConnectionError, match="too long"):
        await starttls._read_smtp_response(reader)


async def test_only_the_first_mx_hosts_are_probed(monkeypatch):
    async def many_mx(domain):
        return [(i, f"mx{i}.example.com") for i in range(30)] + [(0, "mx0.example.com")]

    probed = []

    async def fake_probe(host):
        probed.append(host)
        return starttls.Finding(status="pass", summary="ok", subject=host)

    monkeypatch.setattr(starttls, "resolve_mx", many_mx)
    monkeypatch.setattr(starttls, "_probe_host", fake_probe)

    findings = await starttls.check("example.com")

    assert len(findings) == starttls.MAX_MX_HOSTS
    assert probed[0] == "mx0.example.com" and len(set(probed)) == len(probed)


async def test_resolve_mx_keeps_each_host_once_and_only_the_first_few(monkeypatch):
    from app.services.dns_checks import resolver

    class _Rdata:
        def __init__(self, preference, exchange):
            self.preference, self.exchange = preference, exchange

    class _Resolver:
        async def resolve(self, name, rdtype):
            return [_Rdata(i, f"mx{i}.example.com.") for i in range(30)] + [_Rdata(50, "MX0.example.com.")]

    monkeypatch.setattr(resolver, "_get_resolver", lambda: _Resolver())
    hosts = [h for _p, h in await resolver.resolve_mx("example.com")]
    assert hosts == [f"mx{i}.example.com" for i in range(resolver.MAX_MX_HOSTS)]


async def test_dmarc_checks_each_report_domain_once_and_only_a_few(monkeypatch):
    from app.services.dns_checks import dmarc

    looked_up = []

    async def _txt(name):
        looked_up.append(name)
        return ["v=DMARC1"]

    monkeypatch.setattr(dmarc, "resolve_txt_strict", _txt)
    targets = [f"a@r{i}.example.net" for i in range(20)] + ["b@r0.example.net"]
    await dmarc._check_external_destinations("example.com", targets, "rua")
    assert len(looked_up) == dmarc.MAX_EXTERNAL_CHECKS
    assert len(set(looked_up)) == len(looked_up)


def test_mta_sts_policy_keeps_only_the_first_patterns():
    from app.services.dns_checks import mta_sts

    body = "version: STSv1\nmode: enforce\n" + "".join(f"mx: mx{i}.example.com\n" for i in range(500))
    assert len(mta_sts._parse_policy(body)["mx"]) == mta_sts.MAX_MX_PATTERNS


async def test_the_public_only_client_connects_to_the_address_it_checked(monkeypatch):
    import httpx

    from app.services.dns_checks import ssrf_guard

    async with ssrf_guard.public_only_client(timeout=5) as client:
        with pytest.raises(httpx.ConnectError, match="public address"):
            await client.get("http://localhost:9/")

    # A name that passes the check is connected to at the checked address,
    # not looked up again.
    connected = []

    async def _connect(self, host, port, **kwargs):
        connected.append(host)
        raise httpcore.ConnectError("stop")

    import httpcore

    async def _checked(host, port):
        return "93.184.216.34"

    monkeypatch.setattr(ssrf_guard, "resolve_public_address", _checked)
    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", _connect)
    async with ssrf_guard.public_only_client(timeout=5) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get("https://idp.example.com/.well-known/openid-configuration")
    assert connected == ["93.184.216.34"]
