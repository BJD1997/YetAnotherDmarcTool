"""MSP mode: roles for MSP staff, and their visits to customer organizations

Revision ID: 0062_msp_mode
Revises: 0061_platform_admin_accounts
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0062_msp_mode"
down_revision = "0061_platform_admin_accounts"
branch_labels = None
depends_on = None

_UUID = postgresql.UUID(as_uuid=True)
_CONDITION = "organization_id = (SELECT rls_org_id()) OR (SELECT rls_is_admin())"


def upgrade() -> None:
    op.add_column("organizations", sa.Column("msp_access", sa.Boolean(), nullable=False, server_default="false"))
    op.add_column("users", sa.Column("msp_role", sa.String(16)))
    op.create_check_constraint("ck_users_msp_role", "users", "msp_role IN ('engineer', 'viewer')")
    op.create_table(
        "msp_visits",
        sa.Column("id", _UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", _UUID, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", _UUID, sa.ForeignKey("users.id", ondelete="SET NULL"), index=True),
        sa.Column("user_email", sa.String(320), nullable=False),
        sa.Column("msp_name", sa.String(255), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("ip_address", sa.String(64)),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_msp_visits_org_started", "msp_visits", ["organization_id", "started_at"])
    op.execute("ALTER TABLE msp_visits ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE msp_visits FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON msp_visits USING ({_CONDITION}) WITH CHECK ({_CONDITION})")
    op.add_column(
        "user_sessions", sa.Column("visit_id", _UUID, sa.ForeignKey("msp_visits.id", ondelete="SET NULL"), index=True)
    )
    # The customer, so the visit can be read under that organization's context.
    op.add_column("user_sessions", sa.Column("visit_organization_id", _UUID))


def downgrade() -> None:
    op.drop_column("user_sessions", "visit_organization_id")
    op.drop_column("user_sessions", "visit_id")
    op.drop_table("msp_visits")
    op.drop_constraint("ck_users_msp_role", "users")
    op.drop_column("users", "msp_role")
    op.drop_column("organizations", "msp_access")
