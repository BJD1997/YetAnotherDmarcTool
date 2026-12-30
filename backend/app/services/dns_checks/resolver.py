"""Shared DNS lookup helper, used by domain verification and every Phase 3
checker (SPF/DKIM/DMARC/MX now; MTA-STS/DANE in Phase 4). All lookups route
through the `resolver` container (Unbound, DNSSEC-validating — see
docker-compose.yml and resolver/unbound.conf) rather than whatever
resolver the container's /etc/resolv.conf points at, so DANE's DNSSEC-chain
requirement can eventually be satisfied by trusting the response's AD flag."""

import socket
import time

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.resolver
import dns.reversename

from app.config import settings

_resolver: dns.asyncresolver.Resolver | None = None
_resolver_until = 0.0
# The container can get another address when it's replaced.
_ADDRESS_SECONDS = 60
# Our resolver image listens here: a port that needs no privilege.
_PORT = 5335


def _port(address: str) -> int:
    """5335, or 53 for a resolver that doesn't listen there: one from before
    v0.4.0-beta13, or another resolver."""
    try:
        socket.create_connection((address, _PORT), timeout=1).close()
    except OSError:
        return 53
    return _PORT


class DnsLookupError(Exception):
    """Transient/infra failure (timeout, SERVFAIL, no reachable nameserver) —
    distinct from a definitive negative answer (NXDOMAIN/NoAnswer, which just
    means "this record doesn't exist"). Checkers need this distinction to
    report status=error ("we couldn't determine this") rather than
    status=fail ("we determined it's non-compliant") when DNS itself is
    flaky rather than the domain's configuration being wrong."""


def _get_resolver() -> dns.asyncresolver.Resolver:
    global _resolver, _resolver_until
    if _resolver is None or time.monotonic() > _resolver_until:
        try:
            resolver_ip = socket.gethostbyname(settings.dns_resolver_host)
        except OSError as exc:
            # The resolver container is down or misnamed: a failed lookup
            # like any other, which every caller already handles (and the
            # startup SETUP PROBLEM line explains), not a crash. Not cached,
            # so the next lookup tries again.
            raise DnsLookupError(f"DNS resolver {settings.dns_resolver_host!r} not reachable: {exc}") from exc
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = [resolver_ip]
        r.port = settings.dns_resolver_port or _port(resolver_ip)
        r.timeout = 5
        r.lifetime = 5
        # Confirmed against this exact unbound container (via `drill` inside
        # it): it only copies the AD bit into its reply when the query's
        # EDNS DO ("DNSSEC OK") bit is set — without it, a fully
        # DNSSEC-validated answer comes back with no AD flag at all, which
        # would make resolve_tlsa's dnssec_validated always read False.
        r.use_edns(edns=0, ednsflags=dns.flags.DO)
        _resolver = r
        _resolver_until = time.monotonic() + _ADDRESS_SECONDS
    return _resolver


async def resolve_txt(name: str) -> list[str]:
    """Decoded value of each TXT record at `name`, or [] on NXDOMAIN/no
    answer/lookup error alike — used where "couldn't check" and "doesn't
    exist" are treated the same (e.g. domain ownership verification, where
    the customer just retries either way)."""
    try:
        return await resolve_txt_strict(name)
    except DnsLookupError:
        return []


async def resolve_txt_strict(name: str) -> list[str]:
    resolver = _get_resolver()
    try:
        answer = await resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"TXT lookup for {name} failed: {exc}") from exc
    # NUL can't be stored in Postgres text.
    return [b"".join(rdata.strings).decode("utf-8", errors="replace").replace("\x00", "") for rdata in answer]


# Every checker looks at the first this many MX hosts, by preference.
MAX_MX_HOSTS = 10


async def resolve_mx(name: str) -> list[tuple[int, str]]:
    """[(preference, exchange_hostname), ...] sorted by preference, or []
    if the domain has no MX records (NXDOMAIN/NoAnswer). At most
    MAX_MX_HOSTS, each host once."""
    resolver = _get_resolver()
    try:
        answer = await resolver.resolve(name, "MX")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"MX lookup for {name} failed: {exc}") from exc
    records = sorted((rdata.preference, str(rdata.exchange).rstrip(".")) for rdata in answer)
    seen: set[str] = set()
    unique = []
    for preference, host in records:
        if host.lower() not in seen:
            seen.add(host.lower())
            unique.append((preference, host))
    return unique[:MAX_MX_HOSTS]


async def resolve_cname(name: str) -> str | None:
    """The CNAME target at `name`, or None if there isn't one."""
    resolver = _get_resolver()
    try:
        answer = await resolver.resolve(name, "CNAME")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"CNAME lookup for {name} failed: {exc}") from exc
    return str(answer[0].target).rstrip(".")


async def resolve_tlsa(name: str) -> tuple[list[tuple[int, int, int, str]], bool]:
    """([(usage, selector, matching_type, cert_hex), ...], dnssec_validated)
    at `name` (e.g. _25._tcp.mail.example.com). dnssec_validated reflects the
    resolver's AD flag on the response — DANE is only meaningful when the
    resolver has cryptographically validated the chain (see the `resolver`
    container's DNSSEC-validating unbound config, and the module docstring
    above); an unset AD flag means the TLSA answer can't be trusted even
    though records were returned, since nothing proves an on-path attacker
    didn't inject them."""
    resolver = _get_resolver()
    try:
        answer = await resolver.resolve(name, "TLSA")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], False
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"TLSA lookup for {name} failed: {exc}") from exc
    dnssec_validated = bool(answer.response.flags & dns.flags.AD)
    records = [(rdata.usage, rdata.selector, rdata.mtype, rdata.cert.hex()) for rdata in answer]
    return records, dnssec_validated


async def resolve_ptr(ip: str) -> str | None:
    """Reverse-DNS hostname for `ip`, or None if it has no PTR record.
    Used for source-IP sending-service identification (see
    app/services/source_identification/), not by any DNS checker."""
    resolver = _get_resolver()
    rev_name = dns.reversename.from_address(ip)
    try:
        answer = await resolver.resolve(rev_name, "PTR")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"PTR lookup for {ip} failed: {exc}") from exc
    hostname = answer[0].target.to_text(omit_final_dot=True)
    # Escaped characters (\. or \DDD) aren't a usable hostname.
    if "\\" in hostname or len(hostname) > 253:
        return None
    return hostname


async def resolve_address(name: str) -> list[str]:
    """Combined A + AAAA addresses for `name`, or [] if neither exists."""
    resolver = _get_resolver()
    addresses: list[str] = []
    saw_any_answer = False
    for rdtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(name, rdtype)
            addresses.extend(str(rdata) for rdata in answer)
            saw_any_answer = True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.DNSException as exc:
            if not saw_any_answer and rdtype == "AAAA":
                # Only escalate if we got nothing useful at all — a lone
                # AAAA timeout after a successful A lookup isn't fatal.
                raise DnsLookupError(f"Address lookup for {name} failed: {exc}") from exc
    return addresses
