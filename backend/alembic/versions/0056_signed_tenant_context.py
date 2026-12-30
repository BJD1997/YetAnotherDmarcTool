"""Policies check a signed tenant context

Any role may set app.current_org_id and app.is_platform_admin, so a query with
injected SQL could switch organization or turn RLS off. The app now signs both
(app/db/rls.py) and the policies check the signature. The keys come from
FERNET_KEY: app/db/rls_keys.py stores them after every migration run, in a
table the app's role can't read.

Unsigned values still count until the new worker calls rls_enforce_signed(),
so the previous version keeps working while an update is under way.

Revision ID: 0056_signed_tenant_context
Revises: 0055_repeat_backfills
"""
from alembic import op

revision = "0056_signed_tenant_context"
down_revision = "0055_repeat_backfills"
branch_labels = None
depends_on = None

TABLES = [
    "mailbox_connections",
    "domains",
    "dkim_selectors",
    "dns_check_results",
    "dmarc_aggregate_reports",
    "dmarc_aggregate_records",
    "dmarc_forensic_reports",
    "tls_rpt_reports",
    "users",
    "job_runs",
    "sender_reviews",
    "dismissed_detected_domains",
    "sign_in_events",
    "domain_trends",
    "notifications",
    "trusted_reporters",
]


def _replace_policies(condition: str) -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY tenant_isolation ON {table}")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({condition}) WITH CHECK ({condition})")


def upgrade() -> None:
    # HMAC-SHA256 key blocks (the key XORed with ipad and opad).
    op.execute("CREATE TABLE rls_context_keys (inner_block bytea NOT NULL, outer_block bytea NOT NULL)")
    op.execute("CREATE TABLE rls_context_state (enforced boolean NOT NULL)")
    op.execute("INSERT INTO rls_context_state VALUES (false)")
    # 0001's default privileges granted these to the app's role.
    op.execute("REVOKE ALL ON rls_context_keys, rls_context_state FROM dmarc_app, PUBLIC")

    # "<expiry epoch>:<hex signature>" over "<subject>:<expiry epoch>".
    op.execute(
        """
        CREATE FUNCTION rls_signature_valid(subject text, token text) RETURNS boolean
        LANGUAGE plpgsql STABLE SECURITY DEFINER PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
        DECLARE
            expiry text := split_part(token, ':', 1);
            signature text := split_part(token, ':', 2);
        BEGIN
            IF token IS NULL OR token !~ '^[0-9]{1,12}:[0-9a-f]{64}$' THEN
                RETURN false;
            END IF;
            IF expiry::bigint < extract(epoch FROM now()) THEN
                RETURN false;
            END IF;
            RETURN EXISTS (
                SELECT 1 FROM public.rls_context_keys k
                WHERE encode(sha256(k.outer_block || sha256(
                    k.inner_block || convert_to(subject || ':' || expiry, 'UTF8'))), 'hex') = signature
            );
        END $$
        """
    )
    # Unsigned values count for the tables' owner (migrations), and for
    # everyone until enforcement is on.
    op.execute(
        """
        CREATE FUNCTION rls_unsigned_allowed() RETURNS boolean
        LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT pg_has_role(session_user, current_user, 'MEMBER')
                OR NOT EXISTS (SELECT 1 FROM public.rls_context_state WHERE enforced)
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION rls_is_admin() RETURNS boolean
        LANGUAGE sql STABLE PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT coalesce(current_setting('app.is_platform_admin', true), '') = 'true'
                AND (public.rls_signature_valid('admin', current_setting('app.admin_signature', true))
                     OR public.rls_unsigned_allowed())
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION rls_org_id() RETURNS uuid
        LANGUAGE sql STABLE PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT CASE WHEN public.rls_signature_valid(
                            'org:' || current_setting('app.current_org_id', true),
                            current_setting('app.org_signature', true))
                        OR public.rls_unsigned_allowed()
                   THEN NULLIF(current_setting('app.current_org_id', true), '')::uuid END
        $$
        """
    )
    # One way: only the owner can turn enforcement off again.
    op.execute(
        """
        CREATE FUNCTION rls_enforce_signed() RETURNS boolean
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
        BEGIN
            IF NOT public.rls_signature_valid('admin', current_setting('app.admin_signature', true)) THEN
                RETURN false;
            END IF;
            UPDATE public.rls_context_state SET enforced = true WHERE NOT enforced;
            RETURN true;
        END $$
        """
    )
    # Subselects, so each is worked out once per query and not per row.
    _replace_policies("organization_id = (SELECT rls_org_id()) OR (SELECT rls_is_admin())")


def downgrade() -> None:
    _replace_policies(
        "organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid "
        "OR current_setting('app.is_platform_admin', true) = 'true'"
    )
    op.execute("DROP FUNCTION rls_enforce_signed()")
    op.execute("DROP FUNCTION rls_org_id()")
    op.execute("DROP FUNCTION rls_is_admin()")
    op.execute("DROP FUNCTION rls_unsigned_allowed()")
    op.execute("DROP FUNCTION rls_signature_valid(text, text)")
    op.execute("DROP TABLE rls_context_state")
    op.execute("DROP TABLE rls_context_keys")
