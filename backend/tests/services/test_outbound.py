import asyncio
import uuid

import pytest
from fastapi import HTTPException

from app.services import outbound


class _FakeSession:
    def __init__(self):
        self.calls = []

    async def commit(self):
        self.calls.append("commit")


@pytest.fixture
def org_context(monkeypatch):

    async def _set(db, organization_id):
        db.calls.append("set_org_context")

    monkeypatch.setattr(outbound, "set_org_context", _set)


async def test_commits_before_and_sets_the_context_after(org_context):
    db = _FakeSession()
    async with outbound.outside_transaction(db, uuid.uuid4()):
        db.calls.append("lookup")
    assert db.calls == ["commit", "lookup", "set_org_context"]


async def test_too_slow_is_a_504_and_the_context_is_back(org_context):
    db = _FakeSession()
    with pytest.raises(HTTPException) as exc:
        async with outbound.outside_transaction(db, uuid.uuid4(), seconds=0.01):
            await asyncio.sleep(1)
    assert exc.value.status_code == 504
    assert db.calls[-1] == "set_org_context"


async def test_gather_bounded_gives_each_key_a_result_an_error_or_a_timeout(monkeypatch):
    monkeypatch.setattr(outbound, "LIST_DNS_TIMEOUT", 0.2)

    async def _ok():
        return "ok"

    async def _fails():
        raise ValueError("nope")

    async def _hangs():
        await asyncio.sleep(10)

    results = await outbound.gather_bounded({"a": _ok, "b": _fails, "c": _hangs})
    assert results["a"] == "ok"
    assert isinstance(results["b"], ValueError)
    assert isinstance(results["c"], TimeoutError)


async def test_gather_bounded_runs_a_few_at_a_time(monkeypatch):
    running = 0
    most = 0

    async def _lookup():
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.01)
        running -= 1

    await outbound.gather_bounded({i: _lookup for i in range(30)})
    assert most == outbound.LIST_DNS_PARALLEL
