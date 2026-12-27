import hashlib
import hmac
import time
from functools import lru_cache

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.crypto.secrets import fernet_key_problem

# CAVEAT: `set_config(..., is_local=true)` (like `SET LOCAL`) only lasts for
# the current transaction. SQLAlchemy's AsyncSession auto-begins a new
# transaction lazily after a commit — so if a route calls `db.commit()`
# mid-request and then runs more RLS-protected queries afterward, the
# context set here is gone and every row will be (safely, but confusingly)
# hidden. Call set_org_context()/set_platform_admin_context() again after
# any mid-request commit, or simply do all RLS-protected work before the
# one commit at the end of the request (the pattern used everywhere so far).
#
# Both values are signed, and the policies check the signature (migration
# 0056): any role may set these variables, so without it one query with
# injected SQL could switch organization or turn RLS off.

# How long a signature counts, compared with the start of the transaction.
# Generous, so clocks that differ between app and database do no harm.
_SIGNATURE_TTL_SECONDS = 3600


def context_keys() -> list[bytes]:
    """One signing key per FERNET_KEY key, newest first. Empty without a usable one."""
    if fernet_key_problem():
        return []
    keys = [key.strip() for key in (settings.fernet_key or "").split(",") if key.strip()]
    return [hmac.new(key.encode(), b"yadt tenant context v1", hashlib.sha256).digest() for key in keys]


@lru_cache(maxsize=1)
def _signing_key() -> bytes | None:
    keys = context_keys()
    return keys[0] if keys else None


def _sign(subject: str) -> str:
    key = _signing_key()
    if key is None:
        return ""
    expiry = int(time.time()) + _SIGNATURE_TTL_SECONDS
    return f"{expiry}:{hmac.new(key, f'{subject}:{expiry}'.encode(), hashlib.sha256).hexdigest()}"


async def set_org_context(db: AsyncSession, organization_id) -> None:
    """The organization this transaction may see. Bound as a parameter, never
    put into the SQL text."""
    await db.execute(
        text("SELECT set_config('app.current_org_id', :val, true), set_config('app.org_signature', :sig, true)"),
        {"val": str(organization_id), "sig": _sign(f"org:{organization_id}")},
    )


async def set_platform_admin_context(db: AsyncSession, *, is_admin: bool) -> None:
    await db.execute(
        text("SELECT set_config('app.is_platform_admin', :val, true), set_config('app.admin_signature', :sig, true)"),
        {"val": "true" if is_admin else "false", "sig": _sign("admin") if is_admin else ""},
    )


async def enforce_signed_context(db: AsyncSession) -> bool:
    """Stops the policies from accepting unsigned values. False when the
    database doesn't know this FERNET_KEY."""
    await set_platform_admin_context(db, is_admin=True)
    enforced = (await db.execute(text("SELECT rls_enforce_signed()"))).scalar_one()
    await db.commit()
    return enforced
