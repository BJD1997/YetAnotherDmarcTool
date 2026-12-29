"""Group a domain's report rows into one stream per sender.

Forgers mail from many unrelated addresses, each seen once. Such fragments
are merged into one stream, so they are judged together."""

from collections.abc import Collection, Iterable

from app.services.protection.naming import network as network
from app.services.protection.naming import name_sender
from app.services.protection.types import Record, SenderName, Stream

POOL_KEY = "pool:unnamed"
POOL = SenderName(POOL_KEY, "Scattered unnamed servers", None, "ip")
FRAGMENT_MAX_DAYS = 2  # a network that comes back more often stays its own stream
POOL_MIN_NETWORKS = 3  # fewer could be one real server on its yearly run


def _clean(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".")


def is_fragment(stream: Stream) -> bool:
    """No server name, at most FRAGMENT_MAX_DAYS days, nothing passes any check
    for any domain. A bounce address in the customer's domain keeps nothing
    out: anybody can write one."""
    if not stream.sender.key.startswith("ip:"):
        return False
    if len({r.day for r in stream.records}) > FRAGMENT_MAX_DAYS:
        return False
    return not any(
        r.dmarc_pass or r.ptr or any(a.result == "pass" for a in (*r.spf, *r.dkim)) for r in stream.records
    )


def build_streams(domain: str, records: Iterable[Record], keep: Collection[str] = ()) -> list[Stream]:
    """Streams of `domain`, largest first. Rows whose From is not the domain
    or a subdomain of it are skipped. Senders in `keep` (the reviewed ones)
    are never merged into the pool."""
    own = _clean(domain)
    streams: dict[str, Stream] = {}
    for record in records:
        header_from = _clean(record.header_from)
        if header_from != own and not header_from.endswith("." + own):
            continue
        sender = name_sender(record, own)
        stream = streams.get(sender.key)
        if stream is None:
            stream = streams[sender.key] = Stream(own, sender)
        stream.records.append(record)

    fragments = [key for key, stream in streams.items() if key not in keep and is_fragment(stream)]
    if len(fragments) >= POOL_MIN_NETWORKS:
        pool = Stream(own, POOL)
        for key in fragments:
            pool.records.extend(streams.pop(key).records)
        streams[POOL_KEY] = pool
    return sorted(streams.values(), key=lambda s: (-s.volume, s.sender.key))
