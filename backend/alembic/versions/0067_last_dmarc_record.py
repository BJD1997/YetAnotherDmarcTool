"""Protection: the last DMARC record seen per domain, the record at the hosted target, policy change kind 'restore'

Revision ID: 0067_last_dmarc_record
Revises: 0066_protection_live
"""
import sqlalchemy as sa
from alembic import op

revision = "0067_last_dmarc_record"
down_revision = "0066_protection_live"
branch_labels = None
depends_on = None


def _kinds(kinds: str) -> None:
    op.drop_constraint("ck_policy_changes_kind", "policy_changes")
    op.create_check_constraint("ck_policy_changes_kind", "policy_changes", f"kind IN ({kinds})")


def upgrade() -> None:
    op.execute("SELECT set_config('app.is_platform_admin', 'true', true)")
    op.add_column("domains", sa.Column("last_dmarc_record", sa.Text()))
    op.add_column("domains", sa.Column("last_dmarc_record_at", sa.DateTime(timezone=True)))
    op.add_column("domains", sa.Column("hosted_dmarc_record", sa.Text()))
    # The record the last protection analysis saw in DNS, where there is one.
    op.execute(
        """
        UPDATE domains d
        SET last_dmarc_record = a.result->'published_record'->>'raw', last_dmarc_record_at = a.computed_at
        FROM protection_analyses a
        WHERE a.domain_id = d.id AND a.result->'published_record'->>'raw' ILIKE 'v=DMARC1%'
        """
    )
    # The next look works each analysis out again: one that shows no record
    # may be about an empty hosted record.
    op.execute("UPDATE protection_analyses SET computed_at = '1970-01-01+00'")
    _kinds("'step_up', 'step_back', 'restore'")


def downgrade() -> None:
    op.execute("SELECT set_config('app.is_platform_admin', 'true', true)")
    op.execute("DELETE FROM policy_changes WHERE kind = 'restore'")
    _kinds("'step_up', 'step_back'")
    op.execute("UPDATE domains SET hosted_dmarc_status = 'ok' WHERE hosted_dmarc_status = 'empty'")
    op.drop_column("domains", "hosted_dmarc_record")
    op.drop_column("domains", "last_dmarc_record_at")
    op.drop_column("domains", "last_dmarc_record")
