"""Index for clearing old sender lookups

source_ip_identities.resolved_at: the daily retention job deletes lookups
not refreshed in 90 days.

Revision ID: 0054_identity_resolved_at_index
Revises: 0053_trusted_reporter_rules
"""

from alembic import op

revision = "0054_identity_resolved_at_index"
down_revision = "0053_trusted_reporter_rules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_source_ip_identities_resolved_at", "source_ip_identities", ["resolved_at"])


def downgrade() -> None:
    op.drop_index("ix_source_ip_identities_resolved_at", table_name="source_ip_identities")
