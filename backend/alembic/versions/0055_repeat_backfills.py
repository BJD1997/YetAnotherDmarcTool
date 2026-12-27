"""Repeat backfills that RLS may have hidden

Where the migration role can't bypass row-level security (Azure), some
earlier backfills changed nothing. alembic/env.py now turns the bypass on
for every migration; this repeats the ones that still matter. Each only
touches rows that weren't done yet.

- 0044: the break-glass account, for organizations without one, and the
  Microsoft mailbox's own tenant.
- 0046: Graph error text with URLs in it.

0040's report backfill is covered by 0053. 0044's disabling of local
accounts is enforced at sign-in.

Revision ID: 0055_repeat_backfills
Revises: 0054_identity_resolved_at_index
"""

from alembic import op

revision = "0055_repeat_backfills"
down_revision = "0054_identity_resolved_at_index"
branch_labels = None
depends_on = None

# Copies of 0046's.
_PATTERN = r"(Server|Client) error '([^']*)' for url '([^']*)'[\s\S]*"
_COLUMNS = (
    ("job_runs", "error_message"),
    ("mailbox_connections", "last_sync_error"),
    ("hosted_reports_poll_state", "last_sync_error"),
)


def upgrade() -> None:
    op.execute("SELECT set_config('app.is_platform_admin', 'true', true)")
    op.execute(
        """
        UPDATE users SET is_break_glass = true
        WHERE id IN (
            SELECT DISTINCT ON (organization_id) id FROM users u
            WHERE auth_method = 'local' AND role = 'org_admin' AND status = 'active'
              AND NOT EXISTS (SELECT 1 FROM users b WHERE b.organization_id = u.organization_id AND b.is_break_glass)
            ORDER BY organization_id, created_at, id
        )
        """
    )
    op.execute(
        """
        UPDATE mailbox_connections m SET ms_tenant_id = o.entra_tenant_id
        FROM organizations o
        WHERE m.organization_id = o.id AND m.kind = 'microsoft' AND m.ms_tenant_id IS NULL
        """
    )
    for table, column in _COLUMNS:
        op.execute(
            f"""
            UPDATE {table} SET {column} = regexp_replace(
                {column}, $p${_PATTERN}$p$,
                CASE WHEN {column} LIKE '%graph.microsoft.com%' THEN 'Microsoft 365 answered HTTP \\2' ELSE 'Request failed: HTTP \\2' END
            )
            WHERE {column} ~ $p${_PATTERN}$p$
            """
        )


def downgrade() -> None:
    pass
