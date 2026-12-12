"""An id for each update request

The Azure updater job runs on a schedule and handles each request once,
by this id.

Revision ID: 0048_update_request_id
Revises: 0047_min_messages_to_enforce
"""

import sqlalchemy as sa
from alembic import op

revision = "0048_update_request_id"
down_revision = "0047_min_messages_to_enforce"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("update_check_state", sa.Column("request_id", sa.String(36), nullable=True))


def downgrade() -> None:
    op.drop_column("update_check_state", "request_id")
