"""Protection: stored analyses, reviews by sender key, hosted record state, known senders of a step, notification kinds

Revision ID: 0066_protection_live
Revises: 0065_protection
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0066_protection_live"
down_revision = "0065_protection"
branch_labels = None
depends_on = None

_UUID = postgresql.UUID(as_uuid=True)
_TENANT = "organization_id = (SELECT rls_org_id()) OR (SELECT rls_is_admin())"
_OLD_KINDS = "'domain_detected', 'dkim_selector_detected', 'msp_request'"
_NEW_KINDS = "'protection_proposal', 'policy_changed', 'policy_stepped_back', 'protection_attention'"


def _columns() -> list[sa.Column]:
    return [
        sa.Column("id", _UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("organization_id", _UUID, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("domain_id", _UUID, sa.ForeignKey("domains.id", ondelete="CASCADE"), nullable=False),
    ]


def _notification_kinds(kinds: str) -> None:
    op.drop_constraint("ck_notifications_kind", "notifications")
    op.create_check_constraint("ck_notifications_kind", "notifications", f"kind IN ({kinds})")


def upgrade() -> None:
    op.create_table(
        "protection_analyses",
        *_columns(),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("result", postgresql.JSONB(), nullable=False),
        sa.UniqueConstraint("domain_id", name="uq_protection_analyses_domain"),
    )
    op.create_table(
        "protection_reviews",
        *_columns(),
        sa.Column("sender_key", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reviewed_by", _UUID, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("domain_id", "sender_key", name="uq_protection_reviews_domain_sender"),
        sa.CheckConstraint("status IN ('approved', 'blocked')", name="ck_protection_reviews_status"),
    )
    for table in ("protection_analyses", "protection_reviews"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({_TENANT}) WITH CHECK ({_TENANT})")

    op.add_column("domains", sa.Column("hosted_dmarc_status", sa.Text()))
    op.add_column("domains", sa.Column("hosted_dmarc_checked_at", sa.DateTime(timezone=True)))
    op.add_column("policy_changes", sa.Column("known_senders", postgresql.JSONB()))
    _notification_kinds(f"{_OLD_KINDS}, {_NEW_KINDS}")


def downgrade() -> None:
    op.execute(f"DELETE FROM notifications WHERE kind IN ({_NEW_KINDS})")
    _notification_kinds(_OLD_KINDS)
    op.drop_column("policy_changes", "known_senders")
    op.drop_column("domains", "hosted_dmarc_checked_at")
    op.drop_column("domains", "hosted_dmarc_status")
    op.drop_table("protection_reviews")
    op.drop_table("protection_analyses")
