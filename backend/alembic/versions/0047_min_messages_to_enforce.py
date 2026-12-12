"""Messages needed before a stricter DMARC policy is recommended

organizations.min_messages_to_enforce (default 50, the old fixed value) and
an optional per-domain override, domains.min_messages_to_enforce.

Revision ID: 0047_min_messages_to_enforce
Revises: 0046_scrub_error_urls
"""

import sqlalchemy as sa
from alembic import op

revision = "0047_min_messages_to_enforce"
down_revision = "0046_scrub_error_urls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("min_messages_to_enforce", sa.Integer(), nullable=False, server_default="50"))
    op.add_column("domains", sa.Column("min_messages_to_enforce", sa.Integer(), nullable=True))
    op.create_check_constraint(
        "ck_organizations_min_messages_to_enforce", "organizations", "min_messages_to_enforce IN (10, 25, 50, 100)"
    )
    op.create_check_constraint(
        "ck_domains_min_messages_to_enforce", "domains", "min_messages_to_enforce IN (10, 25, 50, 100)"
    )


def downgrade() -> None:
    op.drop_constraint("ck_domains_min_messages_to_enforce", "domains", type_="check")
    op.drop_constraint("ck_organizations_min_messages_to_enforce", "organizations", type_="check")
    op.drop_column("domains", "min_messages_to_enforce")
    op.drop_column("organizations", "min_messages_to_enforce")
