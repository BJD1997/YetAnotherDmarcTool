"""Drop organizations.hosted_mailbox_opt_in, encrypt leftover plaintext 2FA secrets

The column has been unused since v0.3.0-beta21. 0020 encrypted the 2FA
secrets, but where RLS hid the rows (Azure) it changed none, and the app no
longer reads plaintext ones.

Revision ID: 0057_v040_cleanups
Revises: 0056_signed_tenant_context
"""
import sqlalchemy as sa
from alembic import op

from app.services.crypto.secrets import encrypt_secret

revision = "0057_v040_cleanups"
down_revision = "0056_signed_tenant_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("SELECT set_config('app.is_platform_admin', 'true', true)")
    bind = op.get_bind()
    for table, column in (
        ("users", "otp_secret"),
        ("platform_admins", "otp_secret"),
        ("mailbox_connections", "imap_password"),
        ("organizations", "oidc_client_secret"),
    ):
        # Every Fernet token starts with gAAAAA.
        rows = bind.execute(
            sa.text(f"SELECT id, {column} AS secret FROM {table} WHERE {column} IS NOT NULL AND {column} NOT LIKE 'gAAAAA%'")
        ).all()
        for row in rows:
            bind.execute(
                sa.text(f"UPDATE {table} SET {column} = :secret WHERE id = :id"),
                {"secret": encrypt_secret(row.secret).decode("ascii"), "id": row.id},
            )
    op.drop_column("organizations", "hosted_mailbox_opt_in")


def downgrade() -> None:
    op.add_column(
        "organizations", sa.Column("hosted_mailbox_opt_in", sa.Boolean(), nullable=False, server_default="false")
    )
