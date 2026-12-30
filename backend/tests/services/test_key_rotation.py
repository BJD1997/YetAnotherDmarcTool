import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from app.config import settings
from app.models.server_setting import ServerSetting
from app.models.user import User
from app.services.crypto import rotation
from app.services.crypto import secrets as crypto_secrets
from tests.conftest import seed_org_and_user


@pytest.fixture(autouse=True)
def _forget_keys():
    yield
    crypto_secrets._fernet.cache_clear()


def _use(monkeypatch, *keys):
    monkeypatch.setattr(settings, "fernet_key", ",".join(keys))
    crypto_secrets._fernet.cache_clear()


async def _raw(owner_factory):
    async with owner_factory() as db:
        users = (await db.execute(text("SELECT otp_secret FROM users WHERE otp_secret IS NOT NULL"))).scalars().all()
        saved = (await db.execute(text("SELECT value FROM server_settings"))).scalars().all()
    return [*users, *saved]


async def test_everything_moves_to_the_new_key(api, monkeypatch):
    _, owner_factory = api
    new, old, newer = (Fernet.generate_key().decode() for _ in range(3))
    _use(monkeypatch, old)
    _, user = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        # What earlier tests left, under keys of their own.
        for table, name in rotation._columns():
            if table.name != "server_settings":
                await db.execute(text(f"UPDATE {table.name} SET {name} = NULL"))
        await db.execute(text("DELETE FROM server_settings"))
        (await db.get(User, user.id)).otp_secret = "JBSWY3DPEHPK3PXP"
        db.add(ServerSetting(key="cloudflare_api_token", value='"token"'))
        await db.commit()
        assert await rotation.key_status(db) is None

    _use(monkeypatch, new, old)
    async with owner_factory() as db:
        status = await rotation.key_status(db)
        assert (status.old_keys, status.remaining, status.unreadable) == (1, 2, 0)
    assert await rotation.reencrypt_secrets() == 2
    assert await rotation.reencrypt_secrets() == 0
    async with owner_factory() as db:
        assert (await rotation.key_status(db)).remaining == 0
    assert all(Fernet(new).decrypt(token.encode()) for token in await _raw(owner_factory))

    # The old key can go.
    _use(monkeypatch, new)
    async with owner_factory() as db:
        assert (await db.get(User, user.id)).otp_secret == "JBSWY3DPEHPK3PXP"

    # Under a key nobody has anymore: reported, left as it is.
    _use(monkeypatch, newer, new)
    async with owner_factory() as db:
        await db.execute(text("UPDATE server_settings SET value = :v"), {"v": Fernet(Fernet.generate_key()).encrypt(b"x").decode()})
        await db.commit()
        status = await rotation.key_status(db)
        assert (status.remaining, status.unreadable) == (1, 1)
    async with owner_factory() as db:
        await db.execute(text("DELETE FROM server_settings"))
        await db.commit()


def test_every_encrypted_column_is_covered():
    assert {f"{table.name}.{name}" for table, name in rotation._columns()} == {
        "users.otp_secret", "platform_admins.otp_secret", "mailbox_connections.imap_password",
        "organizations.oidc_client_secret", "server_settings.value", "dns_connections.credential",
    }
