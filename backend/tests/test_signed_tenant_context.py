"""What injected SQL can and can't do to the tenant context (migration 0056).
Everything runs as dmarc_app, the role the api and worker use."""

import time

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.db import rls, rls_keys
from app.db import session as db_session
from app.db.rls import enforce_signed_context, set_org_context, set_platform_admin_context
from app.models.domain import Domain
from tests.test_rls import _seed_two_orgs


async def _names(app) -> set[str]:
    return {d.name for d in (await app.execute(select(Domain))).scalars()}


async def _set(app, name: str, value: str) -> None:
    await app.execute(text("SELECT set_config(:n, :v, true)"), {"n": name, "v": value})


async def test_an_org_cannot_turn_rls_off(rls_sessions):
    owner, app = rls_sessions
    org_a, _ = await _seed_two_orgs(owner, app)
    await set_org_context(app, org_a.id)
    await _set(app, "app.is_platform_admin", "true")
    assert await _names(app) == {"a.example.com"}

    # Nor by reusing its own signature.
    own = (await app.execute(text("SELECT current_setting('app.org_signature')"))).scalar_one()
    await _set(app, "app.admin_signature", own)
    assert await _names(app) == {"a.example.com"}
    await app.rollback()


async def test_an_org_cannot_switch_to_another(rls_sessions):
    owner, app = rls_sessions
    org_a, org_b = await _seed_two_orgs(owner, app)
    await set_org_context(app, org_a.id)
    await _set(app, "app.current_org_id", str(org_b.id))
    assert await _names(app) == set()
    await app.rollback()


async def test_an_expired_signature_does_not_count(rls_sessions, monkeypatch):
    owner, app = rls_sessions
    await _seed_two_orgs(owner, app)
    real_time = time.time
    monkeypatch.setattr(rls.time, "time", lambda: real_time() - 2 * rls._SIGNATURE_TTL_SECONDS)
    await set_platform_admin_context(app, is_admin=True)
    assert await _names(app) == set()
    await app.rollback()


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM rls_context_keys",
        "SELECT * FROM rls_context_state",
        "UPDATE rls_context_state SET enforced = false",
        "INSERT INTO rls_context_keys VALUES ('a', 'b')",
        "ALTER TABLE domains DISABLE ROW LEVEL SECURITY",
    ],
)
async def test_the_app_role_cannot_touch_the_keys(rls_sessions, statement):
    _, app = rls_sessions
    with pytest.raises(DBAPIError, match="permission denied|must be owner"):
        await app.execute(text(statement))
    await app.rollback()


async def test_unsigned_values_count_until_enforcement(rls_sessions):
    """The previous version keeps working while an update is under way."""
    owner, app = rls_sessions
    await _seed_two_orgs(owner, app)
    await owner.execute(text("UPDATE rls_context_state SET enforced = false"))
    await owner.commit()
    try:
        await _set(app, "app.is_platform_admin", "true")
        assert len(await _names(app)) == 2
        assert (await app.execute(text("SELECT rls_enforce_signed()"))).scalar_one() is False
        await app.rollback()

        assert await enforce_signed_context(app) is True
        await _set(app, "app.is_platform_admin", "true")
        assert await _names(app) == set()
        await app.rollback()
    finally:
        await owner.execute(text("UPDATE rls_context_state SET enforced = true"))
        await owner.commit()


async def test_every_policy_checks_the_signature(rls_sessions):
    owner, _ = rls_sessions
    policies = (await owner.execute(text("SELECT tablename, qual, with_check FROM pg_policies"))).all()
    assert len(policies) >= 16
    for policy in policies:
        for condition in (policy.qual, policy.with_check):
            assert "rls_is_admin()" in condition, policy.tablename
            assert "current_setting" not in condition, policy.tablename


async def test_a_new_fernet_key_is_stored_and_the_old_one_still_counts(rls_sessions, monkeypatch):
    owner, app = rls_sessions
    from tests.conftest import RLS_FERNET_KEY

    async def sync(value):
        monkeypatch.setattr(settings, "fernet_key", value)
        connection = await owner.connection()
        await connection.run_sync(rls_keys.sync_context_keys)
        await owner.commit()

    async def accepted() -> bool:
        await set_platform_admin_context(app, is_admin=True)
        result = (await app.execute(text("SELECT rls_is_admin()"))).scalar_one()
        await app.rollback()
        return result

    new = Fernet.generate_key().decode()
    try:
        await sync(f"{new},{RLS_FERNET_KEY}")
        assert await accepted()
        await sync(new)
        assert not await accepted()
        # No key: keep what's there instead of opening up.
        await sync(None)
        assert (await owner.execute(text("SELECT count(*) FROM rls_context_keys"))).scalar_one() == 1
    finally:
        await sync(RLS_FERNET_KEY)
    assert await accepted()


async def test_the_app_refuses_to_start_with_another_fernet_key(migrated_db, app_db_url, monkeypatch):
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    engine = create_async_engine(app_db_url, poolclass=NullPool)
    monkeypatch.setattr(db_session, "engine", engine)
    monkeypatch.setattr(db_session, "_read_engine", None)
    monkeypatch.setattr(rls, "_signing_key", lambda: b"x" * 32)
    with pytest.raises(RuntimeError, match="FERNET_KEY"):
        await db_session.assert_rls_enforced()
    await engine.dispose()
