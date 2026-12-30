"""Passkeys for local accounts and platform admins

Revision ID: 0059_passkeys
Revises: 0058_server_settings
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0059_passkeys"
down_revision = "0058_server_settings"
branch_labels = None
depends_on = None


def _owner_columns() -> list:
    return [
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), index=True),
        sa.Column(
            "platform_admin_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("platform_admins.id", ondelete="CASCADE"), index=True,
        ),
    ]


def upgrade() -> None:
    op.create_table(
        "passkeys",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        *_owner_columns(),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False, unique=True),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("num_nonnulls(user_id, platform_admin_id) = 1", name="ck_passkeys_one_owner"),
    )
    op.create_table(
        "passkey_challenges",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("challenge", sa.LargeBinary(), nullable=False),
        sa.Column("purpose", sa.String(20), nullable=False),
        *_owner_columns(),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
    )
    op.add_column(
        "organizations", sa.Column("require_passkey", sa.Boolean(), nullable=False, server_default="false")
    )


def downgrade() -> None:
    op.drop_column("organizations", "require_passkey")
    op.drop_table("passkey_challenges")
    op.drop_table("passkeys")
