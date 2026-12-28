"""Moves every stored secret to the newest FERNET_KEY, so the previous one
can be removed. Runs as the `secrets_reencrypt` background job."""

import logging
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy import Table, select, type_coerce, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.types import String

import app.models  # noqa: F401  (registers every table)
from app.db import session as db_session
from app.db.base import Base
from app.db.rls import set_platform_admin_context
from app.services.auth.totp_secret import EncryptedSecret
from app.services.crypto import secrets

logger = logging.getLogger(__name__)
SECRETS_REENCRYPT_INTERVAL_SECONDS = 24 * 60 * 60


@dataclass
class KeyStatus:
    old_keys: int
    remaining: int  # still under an older key
    unreadable: int  # under a key that isn't configured anymore


def _columns() -> list[tuple[Table, str]]:
    return [
        (table, column.name)
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, EncryptedSecret)
    ]


def _opens(key: Fernet | MultiFernet, token: str) -> bool:
    try:
        key.decrypt(token.encode("ascii"))
        return True
    except (InvalidToken, ValueError):
        return False


async def _stored(db: AsyncSession, table: Table, name: str) -> list:
    column = type_coerce(table.c[name], String)
    return list((await db.execute(select(*table.primary_key.columns, column.label("token")).where(column.is_not(None)))).all())


async def key_status(db: AsyncSession) -> KeyStatus | None:
    """None with a single key: nothing to rotate."""
    keys = secrets.fernet_keys()
    if len(keys) < 2:
        return None
    await set_platform_admin_context(db, is_admin=True)
    newest, every = Fernet(keys[0]), secrets.fernet()
    result = KeyStatus(old_keys=len(keys) - 1, remaining=0, unreadable=0)
    for table, name in _columns():
        for row in await _stored(db, table, name):
            if _opens(newest, row.token):
                continue
            if _opens(every, row.token):
                result.remaining += 1
            else:
                result.unreadable += 1
    return result


async def reencrypt_secrets() -> int:
    keys = secrets.fernet_keys()
    if len(keys) < 2:
        return 0
    newest, moved = Fernet(keys[0]), 0
    async with db_session.async_session_factory() as db:
        await set_platform_admin_context(db, is_admin=True)
        for table, name in _columns():
            column = type_coerce(table.c[name], String)
            for row in await _stored(db, table, name):
                if _opens(newest, row.token):
                    continue
                try:
                    token = secrets.fernet().rotate(row.token.encode("ascii")).decode("ascii")
                except (InvalidToken, ValueError):
                    continue
                same_row = [key == getattr(row, key.name) for key in table.primary_key.columns]
                # Only when unchanged: someone may have just saved a new one.
                done = await db.execute(
                    update(table).where(*same_row, column == row.token).values({name: type_coerce(token, String)})
                )
                moved += done.rowcount
        await db.commit()
    if moved:
        logger.info("moved %d stored secret(s) to the newest FERNET_KEY", moved)
    return moved
