"""MSP mode: skipping DNS verification for one customer, until a date

Revision ID: 0064_skip_verification
Revises: 0063_msp_approval_and_log
"""
import sqlalchemy as sa
from alembic import op

revision = "0064_skip_verification"
down_revision = "0063_msp_approval_and_log"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("verification_off_until", sa.DateTime(timezone=True)))
    op.add_column(
        "domains",
        sa.Column("added_without_verification", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    # Without the mark these would count as proven: back to waiting. Off for
    # this transaction: the owner is bound by row-level security too.
    op.execute("ALTER TABLE domains NO FORCE ROW LEVEL SECURITY")
    op.execute(
        "UPDATE domains SET verification_status = 'pending', verified_at = NULL WHERE added_without_verification"
    )
    op.execute("ALTER TABLE domains FORCE ROW LEVEL SECURITY")
    op.drop_column("domains", "added_without_verification")
    op.drop_column("organizations", "verification_off_until")
