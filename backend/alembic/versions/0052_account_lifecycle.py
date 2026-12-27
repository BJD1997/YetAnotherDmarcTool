"""Why an account is disabled; expected admin email used once

users.disabled_reason: an account an admin disabled stays out when the
organization switches sign-in provider. organizations.expected_admin_email
is cleared once that person has an account.

Revision ID: 0052_account_lifecycle
Revises: 0051_org_domain_limits
"""

import sqlalchemy as sa
from alembic import op

revision = "0052_account_lifecycle"
down_revision = "0051_org_domain_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("disabled_reason", sa.String(32), nullable=True))
    op.execute(
        """
        UPDATE organizations o SET expected_admin_email = NULL
        WHERE expected_admin_email IS NOT NULL
          AND EXISTS (
            SELECT 1 FROM users u
            WHERE u.organization_id = o.id AND lower(u.email) = lower(o.expected_admin_email)
              AND u.auth_method <> 'local'
          )
        """
    )


def downgrade() -> None:
    op.drop_column("users", "disabled_reason")
