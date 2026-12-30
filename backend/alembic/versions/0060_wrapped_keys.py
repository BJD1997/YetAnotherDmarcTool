"""The key for stored secrets, wrapped by an Azure Key Vault key

Revision ID: 0060_wrapped_keys
Revises: 0059_passkeys
"""

from alembic import op

revision = "0060_wrapped_keys"
down_revision = "0059_passkeys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TABLE wrapped_keys (only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one), "
        "key_id text NOT NULL, wrapped text NOT NULL, created_at timestamptz NOT NULL DEFAULT now())"
    )
    # The app reads it, only the migrate step writes it.
    op.execute("REVOKE ALL ON wrapped_keys FROM dmarc_app, PUBLIC")
    op.execute("GRANT SELECT ON wrapped_keys TO dmarc_app")


def downgrade() -> None:
    # Dropping the key would lose every secret encrypted with it.
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM wrapped_keys) THEN "
        "RAISE EXCEPTION 'stored secrets still need the key in wrapped_keys'; END IF; END $$"
    )
    op.execute("DROP TABLE wrapped_keys")
