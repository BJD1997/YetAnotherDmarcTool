"""Group a domain's report rows into one stream per sender.

Forgers mail from many unrelated addresses, each seen once: several on one
day, or one message now and then, weeks apart. Such fragments are merged
into one stream, so they are judged together."""

from collections.abc import Collection, Iterable, Mapping
from datetime import date, timedelta

from app.services.protection.naming import _is_own, name_sender, network_of
from app.services.protection.types import Record, SenderName, Stream

POOL_KEY = "pool:unnamed"
POOL = SenderName(POOL_KEY, "Scattered unnamed servers", None, "ip")
FRAGMENT_MAX_DAYS = 2  # a network that comes back more often stays its own stream
POOL_MIN_NETWORKS = 3  # fewer could be one real server on its yearly run
# This many messages from one address under a bounce address of the customer
# is a run of mail, not a stray forgery: it stays its own stream.
OWN_RUN_MIN_MESSAGES = 50
TRICKLE_MAX_MESSAGES = 2  # a stray forgery is one message, sometimes two
TRICKLE_WAIT_DAYS = 7  # not seen again for this long before it is pooled


def _clean(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".")


def _own_run(stream: Stream) -> bool:
    own = _clean(stream.domain)
    per_ip: dict[str, int] = {}
    for r in stream.records:
        envelope = _clean(r.envelope_from).rpartition("@")[2]
        if envelope == own or envelope.endswith("." + own):
            per_ip[r.source_ip] = per_ip.get(r.source_ip, 0) + r.count
    return any(n >= OWN_RUN_MIN_MESSAGES for n in per_ip.values())


def is_fragment(stream: Stream) -> bool:
    """No server name, one day or two days in a row, nothing passes any check
    for any domain, and no run of mail from one address under the customer's
    bounce address. A small bounce address in the customer's domain keeps
    nothing out: anybody can write one."""
    if not stream.sender.key.startswith("ip:"):
        return False
    days = sorted({r.day for r in stream.records})
    if len(days) > FRAGMENT_MAX_DAYS or (days[-1] - days[0]).days >= FRAGMENT_MAX_DAYS:
        return False
    if any(r.dmarc_pass or r.ptr or any(a.result == "pass" for a in (*r.spf, *r.dkim)) for r in stream.records):
        return False
    return not _own_run(stream)


def is_trickle(stream: Stream) -> bool:
    """One or two messages on a single day, from a network without a name or
    a host that is no known service. Nothing passes SPF or DKIM for the
    customer's domain, and the reverse name is not in it. A named server
    that used the customer's bounce address is left out too."""
    key = stream.sender.key
    if key.startswith("svc:") or key == POOL_KEY or not stream.records:
        return False
    if stream.volume > TRICKLE_MAX_MESSAGES or len({r.day for r in stream.records}) != 1:
        return False
    own = _clean(stream.domain)
    for r in stream.records:
        if r.dmarc_pass:
            return False
        if any(a.result == "pass" and a.domain and _is_own(_clean(a.domain), own) for a in (*r.spf, *r.dkim)):
            return False
        ptr = _clean(r.ptr)
        envelope = _clean(r.envelope_from).rpartition("@")[2]
        if ptr and (_is_own(ptr, own) or (envelope and _is_own(envelope, own))):
            return False
    return True


def _together(fragments: dict[str, Stream]) -> list[str]:
    """Fragments that came with others: on each of their days at least
    POOL_MIN_NETWORKS fragment networks were seen. A network that shows up
    alone may be a server of the customer on its one run; it stays its own
    stream, however many other fragments come on other days."""
    per_day: dict = {}
    for key, stream in fragments.items():
        for day in {r.day for r in stream.records}:
            per_day.setdefault(day, set()).add(key)
    return [
        key
        for key, stream in fragments.items()
        if all(len(per_day[day]) >= POOL_MIN_NETWORKS for day in {r.day for r in stream.records})
    ]


def _seen_before(stream: Stream, first_seen: Mapping[str, date] | None) -> bool:
    first = (first_seen or {}).get(stream.sender.key)
    return first is not None and first < min(r.day for r in stream.records) - timedelta(days=1)


def build_streams(
    domain: str,
    records: Iterable[Record],
    keep: Collection[str] = (),
    first_seen: Mapping[str, date] | None = None,
    today: date | None = None,
) -> list[Stream]:
    """Streams of `domain`, largest first. Rows whose From is not the domain
    or a subdomain of it are skipped. Senders in `keep` (the reviewed ones)
    are never merged into the pool, nor is a sender that `first_seen` (key
    to day, from memory) shows was there before these records: it came back.
    With `today`, a stray one-off sender (is_trickle) joins the pool once it
    has stayed away for TRICKLE_WAIT_DAYS."""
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

    fresh = {key: s for key, s in streams.items() if key not in keep and not _seen_before(s, first_seen)}
    fragments = _together({key: s for key, s in fresh.items() if is_fragment(s)})
    if len(fragments) < POOL_MIN_NETWORKS:
        fragments = []
    if today is not None:
        waited = today - timedelta(days=TRICKLE_WAIT_DAYS)
        fragments += [key for key, s in fresh.items() if key not in fragments and is_trickle(s) and s.records[0].day <= waited]
    if fragments:
        pool = Stream(own, POOL)
        for key in fragments:
            pool.records.extend(streams.pop(key).records)
        streams[POOL_KEY] = pool
    return sorted(streams.values(), key=lambda s: (-s.volume, s.sender.key))
