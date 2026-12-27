"""Lists sent to Postgres as one array parameter: one bind parameter per
item tops out at 32,767 (the driver's limit)."""

import ipaddress

from sqlalchemy import String, bindparam, cast
from sqlalchemy.dialects.postgresql import ARRAY, INET

# Rows per INSERT: each row binds several parameters.
INSERT_CHUNK = 1000


def inet_array(ips: list[str]):
    """Only valid addresses: one bad value would fail the whole cast."""
    valid = []
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        valid.append(ip)
    return cast(bindparam(None, valid, type_=ARRAY(String)), ARRAY(INET))
