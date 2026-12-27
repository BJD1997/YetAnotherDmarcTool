"""When the daily DNS check last failed for a domain

domains.dns_check_failed_at: a domain whose checks failed or timed out
waits as long as a checked one before the sweep tries it again.

Revision ID: 0050_domain_check_failed_at
Revises: 0049_domain_ownership_recheck
"""

import sqlalchemy as sa
from alembic import op

revision = "0050_domain_check_failed_at"
down_revision = "0049_domain_ownership_recheck"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("domains", sa.Column("dns_check_failed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("domains", "dns_check_failed_at")
