"""Who sent this report row. Evidence in order: reverse name, the domain SPF
passed for, a passing DKIM signature of somebody else's domain.

Keys: a known service is "svc:<name in lower case>", so one service reached
through different evidence is one stream; an unknown domain is its base
domain; a rented server is its full host name; nothing at all is the IP
network.

Mail of a sending service that shows nothing of the customer (no DMARC pass,
no signature of the customer's domain, no bounce address in it) gets the key
"svc:<name>/other": it may come from somebody else's account at that service,
so it is judged and reviewed apart from the customer's own account."""

import ipaddress

from app.services.protection import sender_map
from app.services.protection.types import Record, SenderName
from app.services.source_identification.patterns import KNOWN_SERVICE_PATTERNS, match_known_service
from app.services.source_identification.registrable_domain import is_rented_host

# Domains that only show up in SPF or DKIM, never as a reverse name.
_SERVICE_DOMAINS = {
    "onmicrosoft.com": "Microsoft 365",
    "gappssmtp.com": "Google Workspace",
}

# Kinds a customer sends through with an account of their own.
SERVICE_KINDS = frozenset({"Marketing", "SaaS", "Email Security", "Finance", "Technology", "MSP", "MSSP"})
OTHER_SUFFIX = "/other"

# Map kinds where the domain says who rents out the server, not who uses it.
_RENTED_KINDS = frozenset({"IaaS", "PaaS"})


def _clean(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".")


_labels_cache: tuple[object, dict[str, str], dict[str, str | None]] | None = None


def _labels() -> tuple[dict[str, str], dict[str, str | None]]:
    """Map name -> pattern label, and pattern label -> kind, so a map hit and
    a pattern hit for the same service give the same name."""
    global _labels_cache
    loaded = sender_map._load()
    if _labels_cache is not None and _labels_cache[0] is loaded:
        return _labels_cache[1], _labels_cache[2]
    by_map_name: dict[str, str] = {}
    kinds: dict[str, str | None] = {}
    for suffix, label in KNOWN_SERVICE_PATTERNS:
        hit = sender_map.lookup(sender_map.base_domain(suffix.lstrip(".")))
        if hit:
            by_map_name.setdefault(hit[0].lower(), label)
            kinds.setdefault(label, hit[1] or None)
    for label in {label for _, label in KNOWN_SERVICE_PATTERNS} | set(_SERVICE_DOMAINS.values()):
        if not kinds.get(label):
            kinds[label] = sender_map.kind_of(label)
    _labels_cache = (loaded, by_map_name, kinds)
    return by_map_name, kinds


def _key(name: str) -> str:
    return "svc:" + " ".join(name.lower().split())


def _service(host: str, source: str, pattern_source: str | None = None) -> SenderName | None:
    """The known service behind a host or domain name, if any."""
    by_map_name, kinds = _labels()
    base = sender_map.base_domain(host)
    label = match_known_service("." + host) or _SERVICE_DOMAINS.get(base)
    if label:
        return SenderName(_key(label), label, kinds.get(label), pattern_source or source)
    hit = sender_map.lookup(base)
    if not hit or _rented(host, hit):
        return None
    name, kind = hit
    name = by_map_name.get(name.lower(), name)
    return SenderName(_key(name), name, kind or None, source)


def _rented(host: str, hit: tuple[str, str] | None) -> bool:
    return is_rented_host(host) or (hit is not None and hit[1] in _RENTED_KINDS)


def _unmapped(host: str, source: str) -> SenderName:
    hit = sender_map.lookup(sender_map.base_domain(host))
    if _rented(host, hit):
        return SenderName(host, host, (hit[1] or None) if hit else None, source)
    base = sender_map.base_domain(host)
    return SenderName(base, base, None, source)


def _is_own(domain: str, own: str) -> bool:
    if domain == own or domain.endswith("." + own):
        return True
    # The organisation's domain above a subdomain is the customer's too.
    return own.endswith("." + domain) and sender_map.base_domain(own) == sender_map.base_domain(domain)


def _shows_customer(record: Record, own: str) -> bool:
    """Passes DMARC, carries a signature of the customer's domain (passing or
    not) or uses a bounce address in it."""
    if record.dmarc_pass:
        return True
    if any(_is_own(_clean(a.domain), own) for a in record.dkim if a.domain):
        return True
    envelope = _clean(record.envelope_from).rpartition("@")[2]
    domains = [envelope] + [_clean(a.domain) for a in record.spf if a.scope != "helo"]
    return any(d and _is_own(d, own) for d in domains)


def base_key(key: str) -> str:
    """The service's key without the mark of the part not set up."""
    return key[: -len(OTHER_SUFFIX)] if key.endswith(OTHER_SUFFIX) else key


def service_name(sender: SenderName) -> str:
    return sender.name.split(" (not set up for ")[0] if sender.key.endswith(OTHER_SUFFIX) else sender.name


def network_of(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return ip.strip().lower()
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network((addr, prefix), strict=False))


def name_sender(record: Record, own_domain: str) -> SenderName:
    own = _clean(own_domain)
    ptr = _clean(record.ptr)
    spf = [d for d in (_clean(a.domain) for a in record.spf if a.result == "pass") if d and not _is_own(d, own)]
    dkim = [d for d in (_clean(a.domain) for a in record.dkim if a.result == "pass") if d and not _is_own(d, own)]

    candidates = ([(ptr, "ptr")] if ptr else []) + [(d, "spf") for d in spf] + [(d, "dkim") for d in dkim]
    for host, source in candidates:
        named = _service(host, source, "pattern" if source == "ptr" else None)
        if named:
            if named.kind in SERVICE_KINDS and not _shows_customer(record, own):
                return SenderName(named.key + OTHER_SUFFIX, f"{named.name} (not set up for {own})", named.kind, named.source)
            return named
    if candidates:
        return _unmapped(*candidates[0])

    net = network_of(record.source_ip)
    return SenderName("ip:" + net, net, None, "ip")
