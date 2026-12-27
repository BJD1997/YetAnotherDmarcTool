import asyncio
import time

from app.services.auth import password


async def test_password_checks_dont_block_the_event_loop(monkeypatch):
    monkeypatch.setattr(password, "verify_password", lambda pw, h: time.sleep(0.3) or False)
    gaps = []

    async def _tick():
        last = time.monotonic()
        for _ in range(10):
            await asyncio.sleep(0.02)
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    ticker = asyncio.create_task(_tick())
    await asyncio.sleep(0.03)
    await password.verify_password_async("x", "y")
    await ticker
    assert max(gaps) < 0.15
