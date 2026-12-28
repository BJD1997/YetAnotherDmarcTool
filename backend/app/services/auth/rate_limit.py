# backend/app/services/auth/rate_limit.py
"""Per-client sliding-window rate limiter for the auth endpoints.

Two backends, chosen by `settings.rate_limit_backend`:

- **memory** (default) — a process-local sliding window. Correct when there's a
  single api process (one uvicorn worker per container, no `--workers`); state
  resets on restart, which only ever *forgives* counters, never wrongly blocks.
- **postgres** — a shared window in `rate_limit_hits`, so the limit is correct
  across multiple api replicas. Switch to this when scaling the api horizontally
  (see Production considerations in the README). Auth-endpoint volume is tiny, so
  the extra query per attempt is negligible — and cheaper than the Argon2 it gates.

Keyed on the real client IP, which is only trustworthy once the reverse-proxy
chain populates it correctly (FORWARDED_ALLOW_IPS, plus the edge's real-IP config).
Enforced as a pre-handler dependency, so it also caps how much Argon2 CPU a single
IP can burn (each login attempt is a deliberately expensive verify).
"""

import hashlib
import ipaddress
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request, status
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.db.session import async_session_factory
from app.repositories.rate_limits import (
    acquire_bucket_lock,
    count_recent_hits,
    earliest_hit_retry_after,
    prune_hits_older_than,
    record_hit,
)


# rate_limit_hits.bucket is String(320).
MAX_BUCKET_LENGTH = 320


class _InMemoryWindow:
    """Process-local sliding window (deque of hit timestamps per key)."""

    def __init__(self, *, max_events: int, window_seconds: float) -> None:
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()
        self._last_sweep = time.monotonic()

    def _sweep(self, cutoff: float) -> None:
        """Drops keys with no hit inside the window, so memory doesn't grow
        with every client ever seen."""
        for key in [k for k, hits in self._hits.items() if not hits or hits[-1] <= cutoff]:
            del self._hits[key]

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            cutoff = now - self.window_seconds
            if now - self._last_sweep > self.window_seconds:
                self._sweep(cutoff)
                self._last_sweep = now
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_events:
                retry_after = int(self.window_seconds - (now - bucket[0])) + 1
                return False, max(retry_after, 1)
            bucket.append(now)
            return True, 0


async def _postgres_check(bucket: str, *, max_events: int, window_seconds: float) -> tuple[bool, int]:
    """Shared sliding window in `rate_limit_hits`. A transaction-scoped advisory
    lock on the bucket serializes concurrent checks for the same key across
    replicas, so the limit is exact rather than racy. All timing is done in the
    DB (no app/DB clock skew)."""
    async with async_session_factory() as db:
        async with db.begin():
            try:
                await acquire_bucket_lock(db, bucket)
            except DBAPIError:
                # Lock wait ran out: refuse rather than queue up.
                return False, 5
            count = await count_recent_hits(db, bucket, window_seconds)
            if count >= max_events:
                retry_after = await earliest_hit_retry_after(db, bucket, window_seconds)
                return False, max(int(retry_after or 1), 1)
            await record_hit(db, bucket)
            return True, 0


class RateLimiter:
    """A named limiter that dispatches to the configured backend at call time
    (so RATE_LIMIT_BACKEND can be set per-deployment without code changes)."""

    def __init__(self, name: str, *, max_events: int, window_seconds: float) -> None:
        self.name = name
        self.max_events = max_events
        self.window_seconds = window_seconds
        self._memory = _InMemoryWindow(max_events=max_events, window_seconds=window_seconds)

    async def check(self, key: str) -> tuple[bool, int]:
        if settings.rate_limit_backend == "postgres":
            bucket = f"{self.name}:{key}"
            if len(bucket) > MAX_BUCKET_LENGTH:
                bucket = f"{self.name}:{hashlib.sha256(key.encode()).hexdigest()}"
            return await _postgres_check(bucket, max_events=self.max_events, window_seconds=self.window_seconds)
        return self._memory.check(key)


def client_key(request: Request) -> str:
    """Bucket key from the client IP — the full address for IPv4, the /64 for
    IPv6 (a single client controls a whole /64, so limiting per-address would be
    trivially evaded)."""
    host = request.client.host if request.client else "unknown"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if ip.version == 6:
        return str(ipaddress.ip_network(f"{host}/64", strict=False).network_address)
    return host


def rate_limiter(limiter: "RateLimiter"):
    """Build a FastAPI dependency enforcing `limiter` per client IP. Raises 429
    with a Retry-After header when the window is exhausted."""

    async def _dep(request: Request) -> None:
        allowed, retry_after = await limiter.check(client_key(request))
        if not allowed:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "too many attempts — please wait and try again",
                headers={"Retry-After": str(retry_after)},
            )

    return _dep


async def prune_rate_limit_hits(max_age_seconds: int = 86400) -> None:
    """Delete rate_limit_hits older than any window cares about — run periodically
    by the `rate_limit_prune` background job. No-op when the memory backend is
    used (the table is simply empty)."""
    async with async_session_factory() as db:
        await prune_hits_older_than(db, max_age_seconds)
        await db.commit()


# Module-level singletons so every request shares one limiter. Generous enough
# that no human trips them, tight enough to make online brute force impractical
# and to bound per-IP Argon2 CPU. login_limiter is shared by the local and
# platform-admin password endpoints; otp_limiter by both verify-otp endpoints.
login_limiter = RateLimiter("login", max_events=10, window_seconds=300)
otp_limiter = RateLimiter("otp", max_events=10, window_seconds=300)
# The login page's lookups (company email → provider, direct links): no
# password involved, and a whole office may share one IP, so roomier than
# login_limiter — still far too few to guess random links or probe many
# domains.
sign_in_lookup_limiter = RateLimiter("sign-in-lookup", max_events=60, window_seconds=300)
# Per ACCOUNT, not per IP: someone who already has the password can spread
# code guesses over many IPs, which otp_limiter alone doesn't stop. 10
# guesses per 15 minutes puts a 6-digit code out of reach for centuries
# while leaving a real user plenty of room for typos.
otp_account_limiter = RateLimiter("otp-account", max_events=10, window_seconds=900)
# And per day, so guessing doesn't just continue at 10 per 15 minutes.
otp_account_daily_limiter = RateLimiter("otp-account-day", max_events=50, window_seconds=86400)
# Password guesses per account, on top of per IP: spreading guesses over many
# addresses doesn't help.
password_account_limiter = RateLimiter("password-account", max_events=10, window_seconds=900)



async def check_account_otp(key: str) -> tuple[bool, int]:
    allowed, retry_after = await otp_account_limiter.check(key)
    if allowed:
        allowed, retry_after = await otp_account_daily_limiter.check(key)
    return allowed, retry_after


async def enforce(limiter: RateLimiter, key: str, message: str = "too many attempts — please wait and try again") -> None:
    allowed, retry_after = await limiter.check(key)
    if not allowed:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            message,
            headers={"Retry-After": str(retry_after)},
        )


async def enforce_password_account(email: str) -> None:
    """429 after too many password attempts for one email address, whether
    or not an account exists for it."""
    await enforce(password_account_limiter, email.strip().lower())

# Calls that reach Cloudflare with the operator's token, per organization.
hosted_address_limiter = RateLimiter("hosted-address", max_events=60, window_seconds=3600)
# Live DNS from builders, rua-check and Ask AI, per user.
live_dns_limiter = RateLimiter("live-dns", max_events=60, window_seconds=300)
# A full recheck runs every check: per organization.
recheck_limiter = RateLimiter("recheck", max_events=10, window_seconds=300)
# Adding domains, per organization.
domain_add_limiter = RateLimiter("domain-add", max_events=60, window_seconds=3600)
# Adding local teammates, per organization.
teammate_add_limiter = RateLimiter("teammate-add", max_events=30, window_seconds=3600)
# MSP staff asking customers for access, per user.
msp_request_limiter = RateLimiter("msp-request", max_events=30, window_seconds=3600)
# Live DNS walks from the SPF builder, per user.
spf_evaluate_limiter = RateLimiter("spf-evaluate", max_events=60, window_seconds=300)

ALL_LIMITERS = (
    login_limiter, otp_limiter, sign_in_lookup_limiter, otp_account_limiter, otp_account_daily_limiter,
    password_account_limiter, hosted_address_limiter, spf_evaluate_limiter,
    live_dns_limiter, recheck_limiter, domain_add_limiter, teammate_add_limiter, msp_request_limiter,
)
