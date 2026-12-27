"""Stricter trusted reporters and sender labels

A reporter the organization trusted now needs a DMARC pass, and free
mailbox domains (also regional ones like hotmail.de) can't be trusted.
Removes such trust and leaves out stored reports that no longer count.

Servers rented from a cloud provider get their full host name as sender
label: cached labels like amazonaws.com are dropped so they're looked up
again.

Revision ID: 0053_trusted_reporter_rules
Revises: 0052_account_lifecycle
"""

from alembic import op

revision = "0053_trusted_reporter_rules"
down_revision = "0052_account_lifecycle"
branch_labels = None
depends_on = None

_REPORT_TABLES = ("dmarc_aggregate_reports", "dmarc_forensic_reports", "tls_rpt_reports")
_KNOWN = "('corp.mail.ru', 'dmarc.yahoo.com', 'google.com', 'microsoft.com')"
# Frozen copies of sender_auth.FREE_MAILBOX_DOMAINS and FREE_MAILBOX_BRANDS.
_FREE_DOMAINS = """(
    '126.com', '163.com', 'aol.com', 'att.net', 'bk.ru', 'bluewin.ch', 'btinternet.com', 'comcast.net',
    'daum.net', 'fastmail.com', 'free.fr', 'freenet.de', 'gmail.com', 'gmx.com', 'gmx.de', 'gmx.net',
    'googlemail.com', 'hetnet.nl', 'hey.com', 'home.nl', 'hotmail.com', 'icloud.com', 'inbox.lv', 'inbox.ru',
    'interia.pl', 'kpnmail.nl', 'laposte.net', 'libero.it', 'list.ru', 'live.com', 'mac.com', 'mail.com',
    'mail.ru', 'mailbox.org', 'me.com', 'msn.com', 'naver.com', 'o2.pl', 'onet.pl', 'orange.fr',
    'outlook.com', 'planet.nl', 'pm.me', 'posteo.de', 'proton.me', 'protonmail.com', 'qq.com', 'rambler.ru',
    'rediffmail.com', 'sbcglobal.net', 'seznam.cz', 'sfr.fr', 'skynet.be', 't-online.de', 'telenet.be',
    'tuta.io', 'tutanota.com', 'ukr.net', 'verizon.net', 'virgilio.it', 'web.de', 'wp.pl', 'xs4all.nl',
    'yahoo.com', 'yandex.com', 'yandex.ru', 'ymail.com', 'ziggo.nl', 'zoho.com'
)"""
# Brands: the first label of a free mailbox domain.
_FREE_BRANDS = "^(hotmail|outlook|live|msn|yahoo|ymail|aol|gmx|yandex)\\."


def upgrade() -> None:
    # Report tables have FORCE RLS; the migration role may not bypass it.
    op.execute("SELECT set_config('app.is_platform_admin', 'true', true)")
    op.execute(f"DELETE FROM trusted_reporters WHERE domain IN {_FREE_DOMAINS} OR domain ~ '{_FREE_BRANDS}'")
    for table in _REPORT_TABLES:
        op.execute(
            f"""
            UPDATE {table} r SET sender_verified = FALSE
            FROM organizations o
            WHERE o.id = r.organization_id AND o.report_sender_check <> 'off'
              AND r.sender_verified IS TRUE
              AND r.sender_domain NOT IN {_KNOWN}
              AND (
                r.sender_dmarc IS NULL OR r.sender_dmarc NOT IN ('pass', 'bestguesspass')
                OR NOT EXISTS (
                  SELECT 1 FROM trusted_reporters t
                  WHERE t.organization_id = r.organization_id AND t.domain = r.sender_domain
                )
              )
            """
        )
    op.execute(
        """
        UPDATE dmarc_aggregate_records rec SET sender_verified = FALSE
        FROM dmarc_aggregate_reports rep
        WHERE rep.id = rec.report_id AND rep.sender_verified IS FALSE AND rec.sender_verified IS TRUE
        """
    )


    # Labels earlier versions gave servers matching registrable_domain.HOSTING_SUFFIXES.
    op.execute(
        """
        DELETE FROM source_ip_identities WHERE service_label IN (
            'amazonaws.com', 'googleusercontent.com', 'azure.com', 'cloudapp.net', 'linodeusercontent.com',
            'linode.com', 'vultrusercontent.com', 'your-server.de', 'contaboserver.net', 'ovh.net', 'ovh.ca',
            'hostwindsdns.com', 'scalewaycloud.com', 'upcloud.host', 'oraclecloud.com'
        )
        """
    )


def downgrade() -> None:
    # Reports left out here stay left out until the organization's setting
    # is next changed (which re-evaluates them).
    pass
