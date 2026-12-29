"""Group a domain's report rows into one stream per sender."""

from collections.abc import Iterable

from app.services.protection.naming import name_sender
from app.services.protection.types import Record, Stream


def _clean(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".")


def build_streams(domain: str, records: Iterable[Record]) -> list[Stream]:
    """Streams of `domain`, largest first. Rows whose From is not the domain
    or a subdomain of it are skipped."""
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
    return sorted(streams.values(), key=lambda s: (-s.volume, s.sender.key))
