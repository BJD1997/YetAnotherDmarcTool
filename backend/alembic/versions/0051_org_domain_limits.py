"""Per-organization domain limits, sweep time budget and sweep timings

organizations.max_domains / max_pending_domains / sweep_budget_minutes:
set in the admin console; empty means the default.
organizations.dns_sweep_stats / verify_sweep_stats: what the last sweep
run that included this organization took.

Revision ID: 0051_org_domain_limits
Revises: 0050_domain_check_failed_at
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0051_org_domain_limits"
down_revision = "0050_domain_check_failed_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("max_domains", sa.Integer(), nullable=True))
    op.add_column("organizations", sa.Column("max_pending_domains", sa.Integer(), nullable=True))
    op.add_column("organizations", sa.Column("sweep_budget_minutes", sa.Integer(), nullable=True))
    op.add_column("organizations", sa.Column("dns_sweep_stats", postgresql.JSONB(), nullable=True))
    op.add_column("organizations", sa.Column("verify_sweep_stats", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    for column in ("verify_sweep_stats", "dns_sweep_stats", "sweep_budget_minutes", "max_pending_domains", "max_domains"):
        op.drop_column("organizations", column)
