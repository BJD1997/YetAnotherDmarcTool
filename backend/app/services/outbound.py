"""Live DNS, SMTP or HTTPS work started by a request.

A request holds a pooled database connection for as long as its
transaction is open, and a lookup can take as long as the domain's owner
makes it. So the connection goes back to the pool first, the lookups get a
time limit, and each user a rate limit."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import TypeVar

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_org_context
from app.services.auth.rate_limit import RateLimiter, enforce

# Builders, rechecks, Ask AI: per user.
live_dns_limiter = RateLimiter("live-dns", max_events=60, window_seconds=300)
# A full recheck runs every check: per organization.
recheck_limiter = RateLimiter("recheck", max_events=10, window_seconds=300)

LIVE_DNS_TIMEOUT = 30
# List pages: lookups for many domains at once.
LIST_DNS_TIMEOUT = 20
LIST_DNS_PARALLEL = 8

T = TypeVar("T")


@asynccontextmanager
async def outside_transaction(
    db: AsyncSession,
    organization_id,
    *,
    limit: tuple[RateLimiter, str] | None = None,
    seconds: float = LIVE_DNS_TIMEOUT,
) -> AsyncIterator[None]:
    """Commits (the connection goes back to the pool), runs the block within
    `seconds`, then sets the organization context again for what follows.
    Read what the block needs before entering it."""
    if limit is not None:
        await enforce(*limit, "too many requests — please wait and try again")
    await db.commit()
    try:
        async with asyncio.timeout(seconds):
            yield
    except TimeoutError:
        raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT, "the DNS lookups took too long — try again") from None
    finally:
        await set_org_context(db, organization_id)


async def gather_bounded(calls: dict[object, Callable[[], Awaitable[T]]]) -> dict[object, T | BaseException]:
    """Runs the calls LIST_DNS_PARALLEL at a time within LIST_DNS_TIMEOUT.
    Each key gets its result, its exception, or TimeoutError if time ran out."""
    slots = asyncio.Semaphore(LIST_DNS_PARALLEL)
    results: dict[object, T | BaseException] = {key: TimeoutError() for key in calls}

    async def _one(key, call):
        async with slots:
            try:
                results[key] = await call()
            except Exception as exc:
                results[key] = exc

    tasks = [asyncio.create_task(_one(key, call)) for key, call in calls.items()]
    if tasks:
        _done, pending = await asyncio.wait(tasks, timeout=LIST_DNS_TIMEOUT)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    return results
