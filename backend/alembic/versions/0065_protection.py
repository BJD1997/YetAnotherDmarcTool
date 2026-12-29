"""Protection: the organization switch, the mode per domain, DNS connections and policy changes

Revision ID: 0065_protection
Revises: 0064_skip_verification
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0065_protection"
down_revision = "0064_skip_verification"
branch_labels = None
depends_on = None

_UUID = postgresql.UUID(as_uuid=True)
_TENANT = "organization_id = (SELECT rls_org_id()) OR (SELECT rls_is_admin())"
_MODE = postgresql.ENUM("off", "shadow", "live", name="protection_mode", create_type=False)


def _org_column() -> sa.Column:
    return sa.Column("organization_id", _UUID, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)


def upgrade() -> None:
    op.add_column(
        "organizations", sa.Column("dns_changes_enabled", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    _MODE.create(op.get_bind())
    op.add_column("domains", sa.Column("protection_mode", _MODE, nullable=False, server_default="off"))
    op.create_table(
        "dns_connections",
        sa.Column("id", _UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _org_column(),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("zone_name", sa.String(253), nullable=False),
        sa.Column("zone_ref", sa.String(255)),
        sa.Column("credential", sa.String(4096), nullable=False),
        sa.Column("created_by", _UUID, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("organization_id", "zone_name", name="uq_dns_connections_org_zone"),
    )
    op.create_table(
        "policy_changes",
        sa.Column("id", _UUID, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _org_column(),
        sa.Column("domain_id", _UUID, sa.ForeignKey("domains.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("old_record", sa.Text()),
        sa.Column("new_record", sa.Text(), nullable=False),
        sa.Column("old_policy", sa.Text()),
        sa.Column("new_policy", sa.Text(), nullable=False),
        sa.Column("reasons", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("error", sa.Text()),
        sa.Column("applied_at", sa.DateTime(timezone=True)),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("kind IN ('step_up', 'step_back')", name="ck_policy_changes_kind"),
        sa.CheckConstraint("mode IN ('shadow', 'live')", name="ck_policy_changes_mode"),
        sa.CheckConstraint(
            "status IN ('proposed', 'applied', 'verified', 'failed', 'rolled_back')", name="ck_policy_changes_status"
        ),
    )
    op.create_index(
        "ix_policy_changes_domain_created", "policy_changes", ["domain_id", sa.text("created_at DESC")]
    )
    for table in ("dns_connections", "policy_changes"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({_TENANT}) WITH CHECK ({_TENANT})")


def downgrade() -> None:
    op.drop_table("policy_changes")
    op.drop_table("dns_connections")
    op.drop_column("domains", "protection_mode")
    _MODE.drop(op.get_bind())
    op.drop_column("organizations", "dns_changes_enabled")
