"""Re-check domain ownership when the MX records change

domains.verified_mx: the MX hosts seen while the domain was verified.
domains.ownership_recheck_since: when the verification record was found
missing after an MX change; 30 days later the domain goes back to pending.

Revision ID: 0049_domain_ownership_recheck
Revises: 0048_update_request_id
"""

import sqlalchemy as sa
from alembic import op

revision = "0049_domain_ownership_recheck"
down_revision = "0048_update_request_id"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("domains", sa.Column("verified_mx", sa.Text(), nullable=True))
    op.add_column("domains", sa.Column("ownership_recheck_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("domains", "ownership_recheck_since")
    op.drop_column("domains", "verified_mx")
