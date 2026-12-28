"""MSP mode: approving each visit, and the log of what visitors did

Revision ID: 0063_msp_approval_and_log
Revises: 0062_msp_mode
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0063_msp_approval_and_log"
down_revision = "0062_msp_mode"
branch_labels = None
depends_on = None

_UUID = postgresql.UUID(as_uuid=True)
_CUSTOMER = "organization_id = (SELECT rls_org_id()) OR (SELECT rls_is_admin())"
# The MSP reads its own staff's rows; only the customer's context writes them.
_EITHER = f"{_CUSTOMER} OR msp_organization_id = (SELECT rls_org_id())"


def _who_columns() -> list[sa.Column]:
    return [
        sa.Column("id", _UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", _UUID, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("msp_organization_id", _UUID, sa.ForeignKey("organizations.id", ondelete="SET NULL")),
        sa.Column("user_id", _UUID, sa.ForeignKey("users.id", ondelete="SET NULL"), index=True),
        sa.Column("user_email", sa.String(320), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    ]


_KINDS = "'domain_detected', 'dkim_selector_detected'"


def _notification_kinds(kinds: str) -> None:
    op.drop_constraint("ck_notifications_kind", "notifications")
    op.create_check_constraint("ck_notifications_kind", "notifications", f"kind IN ({kinds})")


def upgrade() -> None:
    _notification_kinds(f"{_KINDS}, 'msp_request'")
    op.alter_column("organizations", "msp_access", server_default=None)
    op.alter_column(
        "organizations", "msp_access", type_=sa.String(8), server_default="off",
        postgresql_using="CASE WHEN msp_access THEN 'always' ELSE 'off' END",
    )
    op.create_check_constraint("ck_organizations_msp_access", "organizations", "msp_access IN ('always', 'ask', 'off')")
    op.create_table(
        "msp_requests",
        *_who_columns(),
        sa.Column("msp_name", sa.String(255), nullable=False),
        sa.Column("reason", sa.String(300), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decided_by", sa.String(320)),
        sa.Column("approved", sa.Boolean()),
        sa.Column("used_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_msp_requests_org_created", "msp_requests", ["organization_id", "created_at"])
    op.create_table(
        "msp_events",
        *_who_columns(),
        sa.Column("visit_id", _UUID, sa.ForeignKey("msp_visits.id", ondelete="SET NULL"), index=True),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False, server_default=""),
        sa.Column("details", sa.String(300), nullable=False, server_default=""),
        sa.Column("result", sa.String(8), nullable=False),
        sa.Column("ip_address", sa.String(64)),
    )
    op.create_index("ix_msp_events_org_created", "msp_events", ["organization_id", "created_at", "id"])
    op.create_index("ix_msp_events_msp_created", "msp_events", ["msp_organization_id", "created_at", "id"])
    op.create_index(
        "uq_msp_events_view", "msp_events", ["visit_id", "action", "subject"], unique=True,
        postgresql_where=sa.text("kind = 'view'"),
    )
    for table in ("msp_requests", "msp_events"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({_EITHER}) WITH CHECK ({_CUSTOMER})")


def downgrade() -> None:
    # Off for this transaction: the owner is bound by row-level security too.
    op.execute("ALTER TABLE notifications NO FORCE ROW LEVEL SECURITY")
    op.execute("DELETE FROM notifications WHERE kind = 'msp_request'")
    op.execute("ALTER TABLE notifications FORCE ROW LEVEL SECURITY")
    _notification_kinds(_KINDS)
    op.drop_table("msp_events")
    op.drop_table("msp_requests")
    op.drop_constraint("ck_organizations_msp_access", "organizations")
    op.alter_column("organizations", "msp_access", server_default=None)
    op.alter_column(
        "organizations", "msp_access", type_=sa.Boolean(), server_default="false",
        postgresql_using="msp_access = 'always'",
    )
