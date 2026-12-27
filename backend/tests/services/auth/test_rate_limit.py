# backend/tests/services/auth/test_rate_limit.py
"""Rate-limiter tests. The in-memory backend test needs no database (runs
everywhere); the Postgres shared-window test is gated on TEST_DATABASE_URL.
"""

from app.services.auth import rate_limit as rl


async def test_memory_backend_enforces_window():
    # Default backend is "memory"; no DB involved.
    limiter = rl.RateLimiter("mem", max_events=2, window_seconds=100)
    assert (await limiter.check("k"))[0] is True
    assert (await limiter.check("k"))[0] is True
    allowed, retry = await limiter.check("k")
    assert allowed is False
    assert retry >= 1
    # A different key has its own bucket.
    assert (await limiter.check("other"))[0] is True


async def test_postgres_backend_shares_window_across_sessions(app_sessionmaker, monkeypatch):
    # Each check opens its own session (as multiple api replicas would) — the
    # shared rate_limit_hits table must still enforce one window.
    monkeypatch.setattr(rl.settings, "rate_limit_backend", "postgres")
    monkeypatch.setattr(rl, "async_session_factory", app_sessionmaker)
    limiter = rl.RateLimiter("t", max_events=3, window_seconds=60)

    for _ in range(3):
        allowed, _ = await limiter.check("1.2.3.4")
        assert allowed is True
    allowed, retry = await limiter.check("1.2.3.4")
    assert allowed is False
    assert retry >= 1

    # Independent key, independent window.
    assert (await limiter.check("5.6.7.8"))[0] is True


def test_memory_backend_forgets_idle_keys(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(rl.time, "monotonic", lambda: clock[0])
    window = rl._InMemoryWindow(max_events=5, window_seconds=60)
    for i in range(1000):
        window.check(f"client-{i}")
    assert len(window._hits) == 1000

    clock[0] += 120
    window.check("new")
    assert list(window._hits) == ["new"]


async def test_password_attempts_are_capped_per_email():
    for _ in range(rl.password_account_limiter.max_events):
        await rl.enforce_password_account("Someone@Example.com")
    try:
        await rl.enforce_password_account("someone@example.com ")
    except rl.HTTPException as exc:
        assert exc.status_code == 429
    else:
        raise AssertionError("expected 429")
    await rl.enforce_password_account("other@example.com")


async def test_code_attempts_are_capped_per_day(monkeypatch):
    monkeypatch.setattr(rl.otp_account_limiter._memory, "max_events", 10_000)
    for _ in range(rl.otp_account_daily_limiter.max_events):
        assert (await rl.check_account_otp("user:1"))[0] is True
    assert (await rl.check_account_otp("user:1"))[0] is False


async def test_postgres_bucket_lock_doesnt_share_the_workers_lock_keys(app_sessionmaker, monkeypatch):
    """A one-key advisory lock (like the worker's leader lock) on the same hash
    as the bucket must not make the limiter wait."""
    import asyncio

    from sqlalchemy import text

    monkeypatch.setattr(rl.settings, "rate_limit_backend", "postgres")
    monkeypatch.setattr(rl, "async_session_factory", app_sessionmaker)
    limiter = rl.RateLimiter("lock", max_events=3, window_seconds=60)

    async with app_sessionmaker() as holder:
        await holder.execute(text("SELECT pg_advisory_lock(hashtext('lock:k')::bigint)"))
        try:
            allowed, _ = await asyncio.wait_for(limiter.check("k"), timeout=5)
        finally:
            await holder.execute(text("SELECT pg_advisory_unlock_all()"))
    assert allowed is True


async def test_postgres_bucket_for_a_very_long_key_fits(app_sessionmaker, monkeypatch):
    monkeypatch.setattr(rl.settings, "rate_limit_backend", "postgres")
    monkeypatch.setattr(rl, "async_session_factory", app_sessionmaker)
    limiter = rl.RateLimiter("password-account", max_events=3, window_seconds=60)
    assert (await limiter.check("x" * 320 + "@example.com"))[0] is True
