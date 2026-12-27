import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete

from app.models.enums import SourceMatchMethod
from app.models.source_ip_identity import SourceIpIdentity
from app.repositories.source_identification import get_cached_identities, upsert_resolved_identities
from app.services.source_identification import service_identifier as si

# 198.51.100.0/24 (TEST-NET-2): not used by other tests, which rely on
# 203.0.113.x staying ip_fallback in the shared cache.
IP = "198.51.100.61"


async def _clear(owner_factory, *ips):
    async with owner_factory() as db:
        await db.execute(delete(SourceIpIdentity).where(SourceIpIdentity.source_ip.in_(ips)))
        await db.commit()


def _counting_resolver(monkeypatch, identity):
    calls = []

    async def _resolve(ip, semaphore):
        calls.append(ip)
        return ip, identity

    monkeypatch.setattr(si, "_resolve_one", _resolve)
    return calls


async def test_an_unconfirmed_ptr_is_not_looked_up_again_within_the_hour(api, monkeypatch):
    _client, owner_factory = api
    await _clear(owner_factory, IP)
    calls = _counting_resolver(
        monkeypatch,
        si.SourceIdentity(
            service_label=IP, match_method=SourceMatchMethod.ip_fallback, ptr_hostname="slow.example", fcrdns_valid=None
        ),
    )
    for _ in range(2):
        async with owner_factory() as db:
            await si.identify_many(db, [IP])
    assert calls == [IP]


async def test_an_unfinished_lookup_keeps_the_old_label_and_waits_an_hour(api, monkeypatch):
    _client, owner_factory = api
    await _clear(owner_factory, IP)
    old = datetime.now(timezone.utc) - si.CACHE_FRESHNESS - timedelta(days=1)
    async with owner_factory() as db:
        await upsert_resolved_identities(
            db,
            [
                {
                    "source_ip": IP,
                    "ptr_hostname": "mx.example.net",
                    "service_label": "example.net",
                    "match_method": SourceMatchMethod.ptr_domain.value,
                    "fcrdns_valid": True,
                    "resolved_at": old,
                }
            ],
        )
        await db.commit()

    async def _hangs(ip, semaphore):
        await asyncio.sleep(10)

    monkeypatch.setattr(si, "_resolve_one", _hangs)
    async with owner_factory() as db:
        result = await si.identify_many(db, [IP], time_budget_seconds=0.05)
    assert result[IP].service_label == "example.net"

    calls = _counting_resolver(monkeypatch, si.SourceIdentity(service_label=IP, match_method=SourceMatchMethod.ip_fallback))
    async with owner_factory() as db:
        result = await si.identify_many(db, [IP])
    assert calls == []
    assert result[IP].service_label == "example.net"


async def test_only_so_many_new_addresses_per_call(api, monkeypatch):
    _client, owner_factory = api
    monkeypatch.setattr(si, "MAX_MISSES_PER_CALL", 2)
    ips = ["198.51.100.71", "198.51.100.72", "198.51.100.73"]
    await _clear(owner_factory, *ips)
    calls = _counting_resolver(monkeypatch, si.SourceIdentity(service_label="x", match_method=SourceMatchMethod.ip_fallback))
    async with owner_factory() as db:
        result = await si.identify_many(db, ips)
    assert calls == ips[:2]
    assert result[ips[2]].match_method == SourceMatchMethod.ip_fallback


async def test_the_cache_is_written_without_the_callers_transaction(api, monkeypatch):
    _client, owner_factory = api
    await _clear(owner_factory, IP)
    _counting_resolver(monkeypatch, si.SourceIdentity(service_label="example.org", match_method=SourceMatchMethod.ptr_domain))
    async with owner_factory() as db:
        await si.identify_many(db, [IP])
        await db.rollback()
    async with owner_factory() as db:
        cached = await get_cached_identities(db, [IP])
    assert cached[IP].service_label == "example.org"


async def test_a_failed_reverse_lookup_keeps_the_old_label(api, monkeypatch):
    _client, owner_factory = api
    await _clear(owner_factory, IP)
    old = datetime.now(timezone.utc) - si.CACHE_FRESHNESS - timedelta(days=1)
    async with owner_factory() as db:
        await upsert_resolved_identities(db, [{
            "source_ip": IP, "ptr_hostname": "mx.example.net", "service_label": "example.net",
            "match_method": SourceMatchMethod.ptr_domain.value, "fcrdns_valid": True, "resolved_at": old,
        }])
        await db.commit()
    calls = _counting_resolver(monkeypatch, None)

    async with owner_factory() as db:
        result = await si.identify_many(db, [IP])
    assert result[IP].service_label == "example.net"
    async with owner_factory() as db:
        await si.identify_many(db, [IP])
    assert calls == [IP]  # tried again only after RETRY_AFTER
