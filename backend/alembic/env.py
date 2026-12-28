import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import settings
from app.db.base import Base
from app.db.rls_keys import sync_context_keys
from app.services.crypto.wrapped_key import use_wrapped_key
import app.models  # noqa: F401  (registers all models on Base.metadata)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    # Not through the config file's ConfigParser: a % in the password would
    # break it, and its error prints the whole URL.
    context.configure(
        url=settings.database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    # Report and user tables have FORCE RLS, and the migration role may not
    # bypass it (Azure). Session-level, so it holds for every migration.
    connection.exec_driver_sql("SELECT set_config('app.is_platform_admin', 'true', false)")
    connection.commit()
    with connection.begin():
        use_wrapped_key(connection)
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()
    with connection.begin():
        use_wrapped_key(connection, create=True)
        sync_context_keys(connection)


async def run_migrations_online() -> None:
    connectable = create_async_engine(settings.database_url, poolclass=pool.NullPool)
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
