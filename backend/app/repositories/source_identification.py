import ipaddress

from sqlalchemy import any_, delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.arrays import INSERT_CHUNK, inet_array
from app.models.source_ip_identity import SourceIpIdentity


async def get_cached_identities(db: AsyncSession, ips: list[str]) -> dict[str, SourceIpIdentity]:
    """Cache rows for any of `ips` already resolved, keyed by the bare IP
    string. source_ip is INET; comparing it against a Python str list needs
    some cast, but CAST(inet AS text) (unlike inet's default display
    format) includes a "/32" or "/128" netmask suffix and would never match
    a bare address string — confirmed directly against this table's real
    data. host(inet) returns the bare address as text with no such suffix.

    asyncpg round-trips INET columns as ipaddress.IPv4Address/IPv6Address,
    not str — normalize to str so lookups against the plain-string `ips`
    argument actually hit (an IPv4Address key would never equal a str key)."""
    if not ips:
        return {}
    # One array parameter (not one per address, which tops out at 32,767),
    # compared as inet so the primary key index is used.
    rows = (
        (await db.execute(select(SourceIpIdentity).where(SourceIpIdentity.source_ip == any_(inet_array(ips)))))
        .scalars()
        .all()
    )
    # Keyed by the caller's own spelling: str() of an IPv4-mapped IPv6
    # address differs between Python versions.
    by_address = {_address(ip): ip for ip in ips}
    found = {}
    for row in rows:
        ip = by_address.get(_address(str(row.source_ip)))
        if ip is not None:
            found[ip] = row
    return found


def _address(ip: str):
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return ip


async def upsert_resolved_identities(db: AsyncSession, rows: list[dict]) -> None:
    """`rows` entries must have exactly the keys source_ip, ptr_hostname,
    service_label, match_method, fcrdns_valid, resolved_at — the caller
    (service_identifier.py's identify_many) builds this list from its own
    SourceIdentity dataclass instances; this function stays primitive
    (plain dicts, no service-layer types) so the repository layer never
    imports from app/services/."""
    for start in range(0, len(rows), INSERT_CHUNK):
        stmt = pg_insert(SourceIpIdentity).values(rows[start:start + INSERT_CHUNK])
        stmt = stmt.on_conflict_do_update(
            index_elements=[SourceIpIdentity.source_ip],
            set_={
                "ptr_hostname": stmt.excluded.ptr_hostname,
                "service_label": stmt.excluded.service_label,
                "match_method": stmt.excluded.match_method,
                "fcrdns_valid": stmt.excluded.fcrdns_valid,
                "resolved_at": stmt.excluded.resolved_at,
            },
        )
        await db.execute(stmt)


async def delete_identities_resolved_before(db: AsyncSession, cutoff) -> int:
    result = await db.execute(delete(SourceIpIdentity).where(SourceIpIdentity.resolved_at < cutoff))
    return result.rowcount
