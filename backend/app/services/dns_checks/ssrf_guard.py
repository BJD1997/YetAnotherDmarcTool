"""Guards the connections this app makes to customer-controlled hostnames —
the MTA-STS policy fetch, https://mta-sts.<domain>/... (see
mta_sts.fetch_policy_file), and the STARTTLS probe of a domain's MX hosts on
port 25 (see starttls.py) — against reaching non-public addresses.

A domain only has to prove DNS control to be "verified" here, so an org admin
could point mta-sts.<their-domain> at 169.254.169.254 (cloud metadata),
127.0.0.1, or an internal 10.x/172.28.x host and turn the policy fetch into an
SSRF probe from inside the API container. This resolves the host up front and
refuses if any resolved address is private/loopback/link-local/reserved.

Both callers connect to the exact address checked here
(resolve_public_address), so a DNS rebind in between can't redirect them.
"""

import asyncio
import ipaddress
import socket

import httpcore
import httpx


class BlockedAddressError(Exception):
    """Raised when a host resolves to a non-public address (or can't be
    resolved at all) — callers surface it as a fetch failure, not a crash."""


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _is_public(ip: str) -> bool:
    """Only a globally routable address counts: an allowlist, so ranges like
    carrier-grade NAT (100.64.0.0/10, which Tailscale uses) are refused too.
    IPv6 addresses that carry an IPv4 address (IPv4-mapped, NAT64, 6to4,
    Teredo) are judged by the IPv4 address inside."""
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _NAT64_LOCAL:
            return False
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr in _NAT64:
            addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
        elif addr.teredo is not None:
            addr = addr.teredo[1]
    return addr.is_global and not addr.is_multicast


async def _resolve_public(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    # One message whether the name resolves or not, so it doesn't show
    # which internal names exist.
    refused = BlockedAddressError(f"{host} can't be used: it doesn't resolve to a public address")
    try:
        infos = await loop.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise refused from exc

    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses or not all(_is_public(ip) for ip in addresses):
        raise refused
    return addresses


async def assert_public_host(host: str) -> None:
    """Resolve `host` and raise BlockedAddressError unless every resolved
    address is public. Uses getaddrinfo (the same resolver httpx will use to
    connect), off the event loop so it doesn't block."""
    await _resolve_public(host, 443)


async def resolve_public_address(host: str, port: int) -> str:
    """Like assert_public_host, but returns an address to connect to — so the
    caller connects to exactly what was checked, not a fresh lookup."""
    return (await _resolve_public(host, port))[0]


class _PublicOnlyBackend(httpcore.AsyncNetworkBackend):
    """Connects to the address it checked, so a name can't resolve to a
    public address for the check and a private one for the connection.
    TLS still uses the host name (SNI and certificate check)."""

    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            address = await resolve_public_address(host, port)
        except BlockedAddressError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        return await self._inner.connect_tcp(
            address, port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix sockets aren't allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def public_only_client(**kwargs) -> httpx.AsyncClient:
    """An httpx client that only connects to public addresses."""
    transport = httpx.AsyncHTTPTransport()
    transport._pool._network_backend = _PublicOnlyBackend()
    return httpx.AsyncClient(transport=transport, **kwargs)
