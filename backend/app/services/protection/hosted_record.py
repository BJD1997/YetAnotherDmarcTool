"""Hosted DMARC record: the customer publishes
`_dmarc.<domain> CNAME <domain>._dmarc.<hosted zone>` once, and the TXT at
that target is written here, in the operator's own Cloudflare zone.

The target always holds exactly one TXT. Every write is read back from the
zone's own name servers before it counts."""

import asyncio
import dataclasses
import logging
import re
import time
from typing import Literal

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import httpx

from app.config import settings
from app.services.dns_checks import resolver as dns_resolver
from app.services.dns_checks.dmarc_record import DMARC_PREFIX_RE
from app.services.dns_checks.resolver import DnsLookupError, resolve_address, resolve_cname, resolve_txt_strict

logger = logging.getLogger(__name__)

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
TTL = 300
MAX_RECORD_LENGTH = 1024
_TXT_STRING_LENGTH = 255
_MAX_NAME_LENGTH = 253
_PAGE_SIZE = 100
_MAX_PAGES = 20

# Seconds to wait before each read-back after a write.
CONFIRM_DELAYS: tuple[float, ...] = (0, 1, 2, 3, 4)
_QUERY_TIMEOUT = 3
_MAX_NAME_SERVERS = 6
_NAME_SERVER_SECONDS = 60

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_POLICIES = ("none", "quarantine", "reject")


class HostedRecordError(ValueError):
    """A domain name or record this module refuses."""


@dataclasses.dataclass(frozen=True)
class WriteResult:
    status: Literal["written", "unchanged", "unconfigured", "failed", "unconfirmed"]
    detail: str | None = None
    target: str | None = None
    record: str | None = None
    # What Cloudflare held at the target before this write.
    previous: str | None = None
    retry_later: bool = False


@dataclasses.dataclass(frozen=True)
class Delegation:
    # empty: the CNAME is right and the target holds no DMARC record, so the
    # domain has none.
    status: Literal[
        "ok", "empty", "not_delegated", "wrong_target", "missing", "conflict", "inconsistent", "lookup_failed"
    ]
    domain: str
    name: str  # _dmarc.<domain>
    target: str | None
    # Where the customer's CNAME points now.
    cname_target: str | None = None
    # The DMARC record the domain publishes now (through a CNAME elsewhere too).
    current_record: str | None = None
    record_count: int = 0
    # ok only: the TXT at our target.
    target_record: str | None = None
    detail: str | None = None
    instruction: str | None = None


@dataclasses.dataclass(frozen=True)
class PrepareResult:
    status: Literal[
        "copied",
        "unchanged",
        "already_delegated",
        "nothing_to_copy",
        "cannot_copy",
        "blocked",
        "lookup_failed",
        "unconfigured",
        "failed",
        "unconfirmed",
    ]
    detail: str | None = None
    record: str | None = None
    delegation: Delegation | None = None
    write: WriteResult | None = None


# --- names ---


def hosted_zone() -> str | None:
    """The domain the targets live under: HOSTED_DMARC_DOMAIN, otherwise
    the hosted reports domain."""
    zone = (settings.hosted_dmarc_domain or "").strip().strip(".").lower()
    return zone or settings.hosted_reports_domain


def configured() -> bool:
    """Whether this server can write hosted records at all."""
    return bool(hosted_zone() and settings.cloudflare_api_token and settings.cloudflare_zone_id)


def _clean_domain(domain_name: str) -> str:
    domain = (domain_name or "").strip().lower().rstrip(".")
    labels = domain.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
        raise HostedRecordError(
            f"{domain_name!r} is not a domain name a hosted record can be made for "
            "(letters, digits and hyphens only; an international name in its xn-- form)"
        )
    return domain


def target_name(domain_name: str) -> str:
    """The name the customer's CNAME points at: the whole domain name, label
    for label, in front of `_dmarc.<hosted zone>`. Two domains never share
    a target, and the domain can be read back from it."""
    zone = hosted_zone()
    if not zone:
        raise HostedRecordError("no hosted DMARC domain is set (HOSTED_DMARC_DOMAIN)")
    domain = _clean_domain(domain_name)
    target = f"{domain}._dmarc.{zone}"
    if len(target) > _MAX_NAME_LENGTH:
        raise HostedRecordError(
            f"{domain} is too long for a hosted record: {target} would be {len(target)} characters, "
            f"a DNS name holds {_MAX_NAME_LENGTH}"
        )
    return target


def domain_for_target(name: str) -> str | None:
    """The domain a target belongs to, or None if `name` isn't one of ours."""
    zone = hosted_zone()
    if not zone:
        return None
    suffix = f"._dmarc.{zone}"
    name = name.strip().lower().rstrip(".")
    if not name.endswith(suffix):
        return None
    try:
        return _clean_domain(name[: -len(suffix)])
    except HostedRecordError:
        return None


def _same_name(a: str | None, b: str | None) -> bool:
    return a is not None and b is not None and a.lower().rstrip(".") == b.lower().rstrip(".")


# --- the record ---


def validate_record(record: str) -> str:
    """The record as it will be written, or HostedRecordError."""
    record = (record or "").strip()
    if not record.startswith("v=DMARC1") or not DMARC_PREFIX_RE.match(record):
        raise HostedRecordError("the record must start with v=DMARC1")
    if len(record) > MAX_RECORD_LENGTH:
        raise HostedRecordError(f"the record is {len(record)} characters, at most {MAX_RECORD_LENGTH} fit")
    if any(not 0x20 <= ord(ch) <= 0x7E or ch in '"\\' for ch in record):
        raise HostedRecordError("the record may hold plain ASCII only, without quotes or backslashes")
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if not sep or not key:
            raise HostedRecordError(f"{part!r} is not a tag=value pair")
        if key in tags:
            raise HostedRecordError(f"the record has {key}= twice")
        tags[key] = value.strip()
    if "pct" in tags:
        raise HostedRecordError("the record must not have pct=")
    if tags.get("p", "").lower() not in _POLICIES:
        raise HostedRecordError("the record needs p=none, p=quarantine or p=reject")
    for key in ("sp", "np"):
        if key in tags and tags[key].lower() not in _POLICIES:
            raise HostedRecordError(f"{key}= must be none, quarantine or reject")
    return record


def is_dmarc(record: str | None) -> bool:
    return bool(record and DMARC_PREFIX_RE.match(record.strip()))


def has_pct(record: str | None) -> bool:
    return any(part.partition("=")[0].strip().lower() == "pct" for part in (record or "").split(";"))


def pct_instruction(domain_name: str) -> str:
    domain = (domain_name or "").strip().lower().rstrip(".")
    return (
        f"The record at _dmarc.{domain} has pct=, which a hosted record cannot hold. "
        f"Remove pct= from that record in the DNS of {domain} first."
    )


def _normalise(record: str) -> str:
    return ";".join(part.strip() for part in record.split(";") if part.strip())


def _same_record(a: str | None, b: str | None) -> bool:
    return a is not None and b is not None and _normalise(a) == _normalise(b)


def same_record(a: str | None, b: str | None) -> bool:
    """Two records that say the same; no record equals no record."""
    return (a is None and b is None) or _same_record(a, b)


def _txt_content(record: str) -> str:
    """Cloudflare's form: each string of at most 255 bytes in quotes."""
    chunks = [record[i : i + _TXT_STRING_LENGTH] for i in range(0, len(record), _TXT_STRING_LENGTH)]
    return " ".join(f'"{chunk}"' for chunk in chunks)


def _txt_value(content: str) -> str:
    """The text of a Cloudflare TXT content: quoted (one or more strings) for
    records made through the API, bare for some made in the dashboard."""
    content = (content or "").strip()
    if not content.startswith('"'):
        return content
    out: list[str] = []
    i, n = 0, len(content)
    while i < n:
        if content[i] != '"':
            i += 1
            continue
        i += 1
        while i < n and content[i] != '"':
            if content[i] == "\\" and i + 1 < n:
                i += 1
            out.append(content[i])
            i += 1
        i += 1
    return "".join(out)


# --- the zone's own name servers ---

_name_servers: dict[str, tuple[float, list[str]]] = {}


async def _nameserver_ips(name: str) -> list[str]:
    """Addresses of the name servers of the zone `name` is in."""
    name = name.lower().rstrip(".")
    cached = _name_servers.get(name)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    resolver = dns_resolver._get_resolver()
    labels = name.split(".")
    for i in range(len(labels) - 1):
        zone = ".".join(labels[i:])
        try:
            answer = await resolver.resolve(zone, "NS")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.DNSException as exc:
            raise DnsLookupError(f"NS lookup for {zone} failed: {exc}") from exc
        # A CNAME at this name was followed: not a zone of its own.
        if answer.canonical_name != dns.name.from_text(zone):
            continue
        ips: list[str] = []
        for host in sorted(str(rdata.target).rstrip(".") for rdata in answer):
            try:
                ips.extend(await resolve_address(host))
            except DnsLookupError:
                continue
        ips = ips[:_MAX_NAME_SERVERS]
        if not ips:
            raise DnsLookupError(f"the name servers of {zone} have no address")
        _name_servers[name] = (time.monotonic() + _NAME_SERVER_SECONDS, ips)
        return ips
    raise DnsLookupError(f"no name servers found for {name}")


async def _ask(ip: str, name: str, rdtype: str) -> dns.message.Message:
    query = dns.message.make_query(name, rdtype)
    query.flags &= ~dns.flags.RD
    response = await dns.asyncquery.udp(query, ip, timeout=_QUERY_TIMEOUT)
    if response.flags & dns.flags.TC:
        response = await dns.asyncquery.tcp(query, ip, timeout=_QUERY_TIMEOUT)
    return response


async def _records_from(ip: str, name: str, rdtype: str) -> list[str] | None:
    """The records of `rdtype` at exactly `name` as this server holds them,
    or None when it gave no authoritative answer."""
    try:
        response = await _ask(ip, name, rdtype)
    except (dns.exception.DNSException, OSError):
        return None
    if response.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) or not response.flags & dns.flags.AA:
        return None
    owner = dns.name.from_text(name)
    wanted = dns.rdatatype.from_text(rdtype)
    found: list[str] = []
    for rrset in response.answer:
        if rrset.name != owner or rrset.rdtype != wanted:
            continue
        for rdata in rrset:
            if wanted == dns.rdatatype.TXT:
                found.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
            else:
                found.append(str(rdata.target).rstrip("."))
    return found


async def _authoritative(zone_of: str, name: str, rdtype: str) -> list[list[str]]:
    """One list of records per name server that answered. DnsLookupError
    when none did."""
    ips = await _nameserver_ips(zone_of)
    answers = await asyncio.gather(*(_records_from(ip, name, rdtype) for ip in ips))
    answered = [a for a in answers if a is not None]
    if not answered:
        raise DnsLookupError(f"none of the name servers for {name} answered")
    return answered


async def _target_answers(target: str) -> list[list[str]]:
    return await _authoritative(hosted_zone() or target, target, "TXT")


async def read_target(domain_name: str) -> str | None:
    """The TXT now at the domain's target, asked from the hosted zone's own
    name servers. None when there is none. Raises DnsLookupError when no
    name server answered, HostedRecordError for a name that has no target."""
    records = (await _target_answers(target_name(domain_name)))[0]
    dmarc = [r for r in records if DMARC_PREFIX_RE.match(r.strip())]
    return (dmarc or records or [None])[0]


async def _confirm(target: str, record: str) -> str | None:
    """None once every name server that answers holds exactly `record`,
    otherwise what was seen last."""
    seen = "no read-back was done"
    for delay in CONFIRM_DELAYS:
        await asyncio.sleep(delay)
        try:
            answers = await _target_answers(target)
        except DnsLookupError as exc:
            seen = str(exc)
            continue
        if all(len(a) == 1 and _same_record(a[0], record) for a in answers):
            return None
        wrong = next(a for a in answers if not (len(a) == 1 and _same_record(a[0], record)))
        seen = f"a name server holds {len(wrong)} TXT record(s) at {target}" + (f", first: {wrong[0]}" if wrong else "")
    return seen


# --- Cloudflare ---


class _ProviderError(Exception):
    def __init__(self, detail: str, retry_later: bool = False):
        super().__init__(detail)
        self.detail = detail
        self.retry_later = retry_later


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15, headers={"Authorization": f"Bearer {settings.cloudflare_api_token}"})


async def _cf(client: httpx.AsyncClient, method: str, path: str = "", **kwargs) -> dict:
    url = f"{CLOUDFLARE_API_BASE}/zones/{settings.cloudflare_zone_id}/dns_records{path}"
    response = await client.request(method, url, **kwargs)
    code = response.status_code
    if code == 429 or code >= 500:
        raise _ProviderError(f"Cloudflare answered HTTP {code}; try again later", retry_later=True)
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise _ProviderError(f"Cloudflare answered HTTP {code} without a readable body")
    if code not in (200, 201) or not body.get("success"):
        errors = body.get("errors") or []
        messages = "; ".join(str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errors)
        raise _ProviderError(f"Cloudflare refused the request (HTTP {code}): {messages or 'no reason given'}"[:300])
    return body


async def _list(client: httpx.AsyncClient, target: str) -> list[dict]:
    """Every TXT record at exactly `target`."""
    records: list[dict] = []
    for page in range(1, _MAX_PAGES + 1):
        body = await _cf(client, "GET", params={"type": "TXT", "name": target, "per_page": _PAGE_SIZE, "page": page})
        result = body.get("result") or []
        records.extend(r for r in result if r.get("type") == "TXT" and _same_name(r.get("name"), target) and r.get("id"))
        total_pages = (body.get("result_info") or {}).get("total_pages") or 1
        if page >= total_pages or not result:
            return records
    raise _ProviderError(f"Cloudflare lists more than {_MAX_PAGES} pages of TXT records at {target}")


async def _put_single(client: httpx.AsyncClient, target: str, record: str) -> tuple[str | None, bool]:
    """Leaves exactly one TXT at `target`. Returns (what was there, whether
    anything changed). The record to keep is written before any other is
    deleted, so the name is never empty in between."""
    existing = await _list(client, target)
    previous = _txt_value(existing[0].get("content", "")) if existing else None

    def right(r: dict) -> bool:
        return _same_record(_txt_value(r.get("content", "")), record) and r.get("ttl") == TTL

    if len(existing) == 1 and right(existing[0]):
        return previous, False

    body = {"type": "TXT", "name": target, "content": _txt_content(record), "ttl": TTL}
    keep = next((r for r in existing if right(r)), None)
    if keep is None and existing:
        keep = existing[0]
        await _cf(client, "PUT", f"/{keep['id']}", json=body)
    elif keep is None:
        keep = (await _cf(client, "POST", json=body)).get("result") or {}
        if not keep.get("id"):
            raise _ProviderError("Cloudflare made a record without an id")
        if not _same_name(keep.get("name"), target):
            # A name outside the zone gets the zone name stuck behind it.
            await _cf(client, "DELETE", f"/{keep['id']}")
            raise _ProviderError(f"{target} is not in the Cloudflare zone (check HOSTED_DMARC_DOMAIN and CLOUDFLARE_ZONE_ID)")

    after = await _list(client, target)
    if not any(r["id"] == keep["id"] for r in after):
        raise _ProviderError(f"the record at {target} was gone right after the write; try again later", retry_later=True)
    for extra in after:
        if extra["id"] == keep["id"]:
            continue
        try:
            await _cf(client, "DELETE", f"/{extra['id']}")
        except _ProviderError as exc:
            raise _ProviderError(
                f"the record is written, but another TXT record at {target} could not be deleted: {exc.detail}",
                retry_later=True,
            ) from exc
    return previous, True


_locks: dict[str, asyncio.Lock] = {}


async def write_target(domain_name: str, record: str) -> WriteResult:
    """Makes `record` the one TXT at the domain's target and reads it back.
    Only `written` and `unchanged` mean the name servers hold it."""
    if not hosted_zone():
        return WriteResult(status="unconfigured", detail="No hosted DMARC domain is set (HOSTED_DMARC_DOMAIN).")
    try:
        target = target_name(domain_name)
        record = validate_record(record)
    except HostedRecordError as exc:
        return WriteResult(status="failed", detail=str(exc))
    if not settings.cloudflare_api_token or not settings.cloudflare_zone_id:
        return WriteResult(
            status="unconfigured",
            detail=(
                f"No Cloudflare token or zone is set. By hand, in the DNS of {hosted_zone()}: keep exactly one TXT record "
                f'at {target}, TTL {TTL}, with the value "{record}".'
            ),
            target=target,
            record=record,
        )

    async with _locks.setdefault(target, asyncio.Lock()):
        try:
            async with _client() as client:
                previous, changed = await _put_single(client, target, record)
        except _ProviderError as exc:
            logger.warning("hosted record write for %s failed: %s", target, exc.detail)
            return WriteResult(status="failed", detail=exc.detail, target=target, record=record, retry_later=exc.retry_later)
        except httpx.HTTPError as exc:
            logger.warning("hosted record write for %s failed: %s", target, type(exc).__name__)
            return WriteResult(
                status="failed",
                detail=f"Cloudflare could not be reached ({type(exc).__name__}); try again later",
                target=target,
                record=record,
                retry_later=True,
            )
        seen = await _confirm(target, record)

    if seen is not None:
        logger.warning("hosted record at %s not confirmed: %s", target, seen)
        return WriteResult(
            status="unconfirmed",
            detail=f"Cloudflare accepted the record, but the name servers don't show it yet: {seen}",
            target=target,
            record=record,
            previous=previous,
            retry_later=True,
        )
    return WriteResult(status="written" if changed else "unchanged", target=target, record=record, previous=previous)


# --- the customer's side ---


def _instruction(domain: str, name: str, target: str, delete: str | None) -> str:
    if delete == "TXT":
        first = f"delete the TXT record at {name} (the one starting with v=DMARC1), then "
    elif delete == "CNAME":
        first = f"delete the CNAME record at {name}, then "
    else:
        first = ""
    return (
        f"In the DNS of {domain}: {first}create a CNAME record at {name} pointing to {target}. "
        f"Nothing else may exist at {name}. Do it in one change if the DNS panel allows it."
    )


def instruction_for(domain_name: str, status: str | None) -> str | None:
    """What the customer has to do in DNS for a delegation with this status."""
    try:
        domain = _clean_domain(domain_name)
        target = target_name(domain)
    except HostedRecordError:
        return None
    name = f"_dmarc.{domain}"
    if status == "conflict":
        return f"In the DNS of {domain}: delete the TXT record at {name} and keep only the CNAME to {target}."
    if status in ("ok", "empty", "inconsistent"):
        return None
    return _instruction(domain, name, target, {"not_delegated": "TXT", "wrong_target": "CNAME"}.get(status))


async def check_delegation(domain_name: str) -> Delegation:
    """Whether `_dmarc.<domain>` is a CNAME to our target and nothing else.
    Never raises for a lookup problem."""
    try:
        domain = _clean_domain(domain_name)
        target = target_name(domain)
    except HostedRecordError as exc:
        name = f"_dmarc.{(domain_name or '').strip().lower().rstrip('.')}"
        return Delegation(status="lookup_failed", domain=domain_name, name=name, target=None, detail=str(exc))
    name = f"_dmarc.{domain}"

    def result(status, **fields) -> Delegation:
        return Delegation(status=status, domain=domain, name=name, target=target, **fields)

    # Asked as a CNAME, so a TXT equal to ours is not taken for a delegation.
    try:
        cname = await resolve_cname(name)
        published = [r for r in await resolve_txt_strict(name) if DMARC_PREFIX_RE.match(r.strip())]
    except DnsLookupError as exc:
        return result("lookup_failed", detail=str(exc))
    cname = cname.rstrip(".").lower() if cname else None
    current = published[0] if published else None

    if cname is None:
        if not published:
            return result(
                "missing",
                detail=f"{name} has no DMARC record and no CNAME.",
                instruction=_instruction(domain, name, target, None),
            )
        detail = f"{name} is a TXT record of its own. It has to be copied to {target} before the CNAME replaces it."
        if len(published) > 1:
            detail = f"{name} has {len(published)} DMARC records; receivers ignore all of them. " + detail
        return result(
            "not_delegated",
            current_record=current,
            record_count=len(published),
            detail=detail,
            instruction=_instruction(domain, name, target, "TXT"),
        )

    if not _same_name(cname, target):
        return result(
            "wrong_target",
            cname_target=cname,
            current_record=current,
            record_count=len(published),
            detail=f"{name} is a CNAME to {cname}, not to {target}.",
            instruction=_instruction(domain, name, target, "CNAME"),
        )

    # A resolver follows the CNAME, so a TXT beside it only shows on the
    # domain's own name servers.
    try:
        cnames = await _authoritative(name, name, "CNAME")
        txts = await _authoritative(name, name, "TXT")
    except DnsLookupError as exc:
        return result("lookup_failed", cname_target=cname, detail=str(exc))
    beside = [r for answer in txts for r in answer]
    if beside:
        return result(
            "conflict",
            cname_target=cname,
            current_record=beside[0],
            record_count=len(beside),
            detail=f"{name} has a TXT record beside the CNAME. Receivers may use either.",
            instruction=f"In the DNS of {domain}: delete the TXT record at {name} and keep only the CNAME to {target}.",
        )
    if not all(len(answer) == 1 and _same_name(answer[0], target) for answer in cnames):
        return result(
            "inconsistent",
            cname_target=cname,
            detail=f"Not every name server of {domain} has the CNAME at {name} yet. Check again in a few minutes.",
        )

    try:
        target_record = await read_target(domain)
    except DnsLookupError as exc:
        return result("lookup_failed", cname_target=cname, detail=str(exc))
    if not is_dmarc(target_record):
        return result(
            "empty",
            cname_target=cname,
            detail=f"{target} has no DMARC record: {domain} has no DMARC record right now.",
        )
    return result(
        "ok", cname_target=cname, current_record=target_record, record_count=1, target_record=target_record
    )


async def points_at_target(domain_name: str) -> bool:
    """Whether `_dmarc.<domain>` is a CNAME to the domain's target. Raises
    DnsLookupError when the lookup fails."""
    try:
        target = target_name(domain_name)
    except HostedRecordError:
        return False
    return _same_name(await resolve_cname(f"_dmarc.{_clean_domain(domain_name)}"), target)


async def prepare(domain_name: str) -> PrepareResult:
    """Before the customer switches: copies the record the domain publishes
    now to the target, so the switch changes nothing. Safe to repeat."""
    delegation = await check_delegation(domain_name)

    def result(status, detail=None, **fields) -> PrepareResult:
        return PrepareResult(status=status, detail=detail or delegation.detail, delegation=delegation, **fields)

    if delegation.status == "lookup_failed":
        return result("lookup_failed")
    if delegation.status in ("conflict", "inconsistent"):
        return result("blocked")
    if delegation.status in ("ok", "empty"):
        return result("already_delegated", record=delegation.target_record)
    record = delegation.current_record
    if record is None:
        return result("nothing_to_copy", f"{delegation.name} publishes no DMARC record to copy.")
    if delegation.record_count > 1:
        return result("cannot_copy", f"{delegation.name} has {delegation.record_count} DMARC records; it must be one.", record=record)
    if has_pct(record):
        return result("cannot_copy", pct_instruction(delegation.domain), record=record)
    try:
        record = validate_record(record)
    except HostedRecordError as exc:
        return result("cannot_copy", f"The record at {delegation.name} can't be copied as it is: {exc}.", record=record)

    write = await write_target(domain_name, record)
    status = {"written": "copied"}.get(write.status, write.status)
    return result(status, write.detail, record=record, write=write)
