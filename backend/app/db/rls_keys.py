"""Stores the keys the row-level security policies check signatures with.
Called by alembic/env.py after every migration run, so a new FERNET_KEY is
picked up by the next start."""

import logging

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.db.rls import context_keys

logger = logging.getLogger("alembic.rls_keys")


def _blocks(key: bytes) -> tuple[bytes, bytes]:
    padded = key.ljust(64, b"\0")
    return bytes(b ^ 0x36 for b in padded), bytes(b ^ 0x5C for b in padded)


def sync_context_keys(connection: Connection) -> None:
    if connection.execute(text("SELECT to_regclass('public.rls_context_keys')")).scalar_one() is None:
        return
    wanted = {_blocks(key) for key in context_keys()}
    if not wanted:
        logger.warning("FERNET_KEY is missing or invalid: the tenant context can't be signed")
        return
    stored = {
        (bytes(row.inner_block), bytes(row.outer_block))
        for row in connection.execute(text("SELECT inner_block, outer_block FROM rls_context_keys"))
    }
    if stored == wanted:
        return
    connection.execute(text("DELETE FROM rls_context_keys"))
    for inner, outer in wanted:
        connection.execute(
            text("INSERT INTO rls_context_keys (inner_block, outer_block) VALUES (:i, :o)"), {"i": inner, "o": outer}
        )
