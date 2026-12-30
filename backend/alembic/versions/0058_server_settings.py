"""Server settings page

Values are encrypted with FERNET_KEY. Both tables are closed to everything
that runs for an organization. The sessions get a short window in which
settings can be changed, opened with password and 2FA code.

Revision ID: 0058_server_settings
Revises: 0057_v040_cleanups
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0058_server_settings"
down_revision = "0057_v040_cleanups"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "server_settings",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "server_setting_changes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("actor_email", sa.String(320), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("key", sa.String(80), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
    )
    op.create_index("ix_server_setting_changes_changed_at", "server_setting_changes", ["changed_at"])
    for table in ("server_settings", "server_setting_changes"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY platform_admin_only ON {table} "
            "USING ((SELECT rls_is_admin())) WITH CHECK ((SELECT rls_is_admin()))"
        )
    for table in ("platform_admin_sessions", "user_sessions"):
        op.add_column(table, sa.Column("elevated_until", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for table in ("platform_admin_sessions", "user_sessions"):
        op.drop_column(table, "elevated_until")
    op.drop_table("server_setting_changes")
    op.drop_table("server_settings")
