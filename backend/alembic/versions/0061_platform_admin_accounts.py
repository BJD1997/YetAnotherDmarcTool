"""Setup links for platform admins, and when a settings unlock started

Revision ID: 0061_platform_admin_accounts
Revises: 0060_wrapped_keys
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0061_platform_admin_accounts"
down_revision = "0060_wrapped_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "platform_admin_setup_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "platform_admin_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("platform_admins.id", ondelete="CASCADE"), nullable=False, index=True,
        ),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True)),
    )
    for table in ("platform_admin_sessions", "user_sessions"):
        op.add_column(table, sa.Column("elevated_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for table in ("platform_admin_sessions", "user_sessions"):
        op.drop_column(table, "elevated_since")
    op.drop_table("platform_admin_setup_tokens")
