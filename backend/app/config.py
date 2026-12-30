from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    environment: str = "development"

    # Public HTTPS URL this app is reachable at through NPM, e.g. https://dmarc.example.com
    public_base_url: str = "http://localhost:8000"

    @field_validator("public_base_url")
    @classmethod
    def _lowercase_scheme_and_host(cls, value: str) -> str:
        parts = urlsplit(value.strip())
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            raise ValueError("PUBLIC_BASE_URL must start with https:// (or http:// for local use)")
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, parts.fragment))

    @field_validator("rate_limit_backend", mode="before")
    @classmethod
    def _lowercase_backend(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    database_url: str = "postgresql+asyncpg://dmarc:dmarc@db:5432/dmarc"

    # SQLAlchemy's own defaults (pool_size=5, max_overflow=10 -> 15
    # concurrent connections max) are too small for a real deployment: a
    # single SPA page navigation routinely fires several parallel API
    # calls, each needing its own connection for the duration of the
    # request. Hit in production (2026-09-16) as a burst of
    # "QueuePool limit of size 5 overflow 10 reached, connection timed
    # out, timeout 30.00" errors during ordinary admin-console browsing —
    # every request queuing behind an exhausted pool is what "the portal
    # is very slow" looks like from the outside. Applies to both the
    # primary engine and the optional read-replica engine (app/db/session.py).
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # FastAPI's interactive API docs (/docs, /redoc, /openapi.json). Off by
    # default: on a public instance they're a free map of every endpoint and
    # its parameters. Turn on for local development.
    api_docs_enabled: bool = False

    # "Run test update" on Azure (admin console → Updates): rehearses a full
    # in-app update on the running version. Off by default; turn on to check
    # the updater after a redeploy or a permission change.
    update_rehearsal_enabled: bool = False

    # The STARTTLS check connects to each MX on port 25. Turn it off where
    # outbound port 25 is blocked (Azure blocks it for most subscription
    # types): every probe would fail and lower each domain's grade.
    starttls_check_enabled: bool = True
    # Where the STARTTLS result comes from: "probe" connects to each MX on
    # port 25; "tls_rpt" reads the TLS-RPT reports senders send (for hosts
    # that block port 25, like Azure); "off" skips it.
    starttls_check_mode: Literal["probe", "tls_rpt", "off"] = "probe"

    # Sessions (Phase 1)
    session_cookie_name: str = "dmarc_session"
    # Lets staff of operator organizations work in customer organizations.
    msp_mode: bool = False
    platform_admin_session_cookie_name: str = "dmarc_admin_session"
    session_idle_timeout_hours: int = 12
    session_absolute_timeout_days: int = 7
    # The break-glass platform-admin login gets its own, tighter limits: it
    # can manage every organization, and it's meant for short, occasional
    # use. (An operator org's admins reach the admin console through their
    # normal session, which keeps the limits above.) Deliberately env-only,
    # not editable in the admin console: whoever holds that console
    # shouldn't be able to lengthen their own session.
    platform_admin_session_idle_timeout_hours: int = 4
    platform_admin_session_absolute_timeout_hours: int = 24
    # Remembers which admin identity to use when the browser holds both a
    # break-glass session and an operator org's session (see
    # get_current_platform_admin).
    platform_admin_choice_cookie_name: str = "dmarc_admin_choice"

    # Local email+password+TOTP login (for orgs with no entra_tenant_id set)
    mfa_pending_cookie_name: str = "dmarc_mfa_pending"
    mfa_pending_timeout_minutes: int = 10
    password_setup_token_timeout_hours: int = 72

    # Platform admin TOTP — separate cookie from mfa_pending_cookie_name
    # above even though the mechanics mirror it exactly, so a regular
    # local-auth login and a platform-admin login pending in the same
    # browser at once can never be confused with each other.
    platform_admin_mfa_pending_cookie_name: str = "dmarc_admin_mfa_pending"

    # The operator's own shared reporting mailbox — <mailbox-local-part>+<tag>@<domain>
    # addresses issued via POST /domains/{id}/hosted-report-address all land
    # here via plus-addressing, polled by app/workers/jobs/hosted_reports_poll_job.py.
    # Unset until the domain/mailbox actually exist; the job simply no-ops
    # until both are configured (see app/workers/scheduler.py).
    hosted_reports_tenant_id: str | None = None
    hosted_reports_mailbox_address: str | None = None
    # How the hosted mailbox is read: Microsoft 365 (HOSTED_REPORTS_TENANT_ID
    # and the mail app), IMAP (the HOSTED_REPORTS_IMAP_* settings below) or
    # Google Workspace (the Google service account, see GOOGLE_MAIL_*).
    hosted_reports_source: Literal["microsoft", "imap", "google"] = "microsoft"
    # IMAP: set by the platform admin, so a private address is allowed here.
    hosted_reports_imap_host: str | None = None
    hosted_reports_imap_port: int = 993
    hosted_reports_imap_security: Literal["ssl", "starttls"] = "ssl"
    hosted_reports_imap_username: str | None = None
    hosted_reports_imap_password: str | None = None
    hosted_reports_imap_folder: str = "INBOX"
    hosted_reports_imap_processed_folder: str = "DMARC processed"
    # The mail server's Authentication-Results ID (RFC 8601): only its checks
    # count for the report sender check. Nothing is read until it's set; the
    # poll's error names the ID it found.
    hosted_reports_imap_authserv_id: str | None = None
    # Optional, and normally left unset: the domain new addresses are
    # generated under defaults to the mailbox address's own domain — which it
    # has to be anyway, since plus-addressing only delivers <local>+<tag>@domain
    # to <local>@domain on that same domain. Use hosted_reports_domain, not
    # this field directly.
    hosted_reports_address_domain: str | None = None

    # Cloudflare API credentials for the zone hosting hosted_reports_domain
    # — used to auto-create the RFC 7489 §7.1 authorization record
    # (<client-domain>._report._dmarc.<hosted_reports_domain>) each
    # client domain needs before receivers will honor rua= pointing at a
    # hosted address. See app/services/cloudflare/dns_provisioner.py.
    cloudflare_api_token: str | None = None
    cloudflare_zone_id: str | None = None
    # Hosted DMARC records (protection): a customer's _dmarc name is a CNAME
    # to <customer-domain>._dmarc.<this domain>, in the same Cloudflare zone.
    # Unset: hosted_reports_domain. See app/services/protection/hosted_record.py.
    hosted_dmarc_domain: str | None = None

    # Forensic (ruf=) reports hold a copy of the message they're about, and
    # the app shows nothing from inside them. Skipped unless this is on.
    forensic_reports_enabled: bool = False

    # Encrypts TOTP secrets at rest (app/services/auth/totp_secret.py). To
    # rotate, list the new key first and keep the old one after it,
    # comma-separated — new writes use the first, reads accept any.
    fernet_key: str | None = None

    # Entra App A — Mail Access (application permission, Graph client-credentials) (Phase 2)
    entra_mail_client_id: str | None = None
    entra_mail_client_secret: str | None = None

    # Entra App B — Dashboard SSO (delegated, OIDC) (Phase 1)
    entra_sso_client_id: str | None = None
    entra_sso_client_secret: str | None = None

    # OpenID Connect providers on a private address (10.x, 192.168.x, ...)
    # are refused unless this is on: an org admin could otherwise make the
    # server contact internal addresses. Turn on only when every
    # organization on this server is trusted. Also allows http:// issuers.
    oidc_allow_private_issuers: bool = False

    # "Sign in with Google": one Google OAuth client for the whole server
    # (Google Cloud console → APIs & Services → Credentials → OAuth client
    # ID, type "Web application", redirect URI
    # <PUBLIC_BASE_URL>/api/auth/google/callback).
    google_sso_client_id: str | None = None
    google_sso_client_secret: str | None = None

    # Reading report mailboxes in Google Workspace (organizations' and the
    # hosted one): a service account with domain-wide delegation, granted by
    # each customer's Workspace admin for scope gmail.modify. Its JSON key,
    # as a file path (mounted read-only) or the JSON itself (e.g. from Key
    # Vault); the file wins when both are set.
    google_mail_service_account_file: str | None = None
    google_mail_service_account_json: str | None = None

    # Bootstraps the first platform_admins row if the table is empty
    # (see app/scripts/bootstrap_platform_admin.py, run by the `migrate` container).
    platform_admin_bootstrap_email: str | None = None
    platform_admin_bootstrap_password: str | None = None

    # The published public demo login — see app/scripts/seed_demo.py, which
    # creates exactly one org+domain+user from these and flags the org
    # is_demo_read_only. Only meaningful on the separate demo deployment
    # (docker-compose.demo.yml); unset on the real instance.
    demo_login_email: str | None = None
    demo_login_password: str | None = None

    # When true, sign-in-event IP addresses are stored masked (host bits
    # dropped, e.g. 203.0.x.x) instead of in full. Intended for the public
    # demo, whose sign-in log is visible to every visitor and shouldn't expose
    # other visitors' real IPs. Off by default — the real instance keeps full
    # IPs, which it needs for security auditing (see the sign-in-events page).
    mask_sign_in_ips: bool = False

    # The platform's own admin accounts need a passkey.
    require_admin_passkey: bool = False

    # Makes the Server settings page read-only, for installs that keep
    # everything in the environment.
    server_settings_locked: bool = False

    # DNS resolver to send checker queries through (the `resolver` container) (Phase 3)
    dns_resolver_host: str = "resolver"
    # Not set: 5335, where our resolver image listens, else 53.
    dns_resolver_port: int | None = Field(None, ge=1, le=65535)

    # RFC 9116 security.txt contact — deliberately per-deployment, not
    # hardcoded, since anyone self-hosting this project needs their own
    # security contact shown, not the original operator's. Unset disables
    # the /.well-known/security.txt route entirely (RFC 9116 requires at
    # least one Contact field, so there's nothing correct to serve without
    # this configured — same "unconfigured optional feature is off, not
    # broken" pattern as hosted_reports_*/cloudflare_* above).
    security_contact_email: str | None = None

    # This instance's own MTA-STS policy — NOT a customer-facing feature
    # (customers publish and host their own; this app stays read-only/
    # advisory toward their DNS, see the Policy Builder). This is purely
    # for the operator's own domain, "eat your own dog food" style, hence
    # both being unset by default and gated on matching the Host header
    # exactly (see /.well-known/mta-sts.txt in main.py) — this app's own
    # dashboard hostname has no MTA-STS policy of its own to serve here.
    mta_sts_policy_hostname: str | None = None
    mta_sts_policy_body: str | None = None

    # Baked in by backend/Dockerfile's ARG APP_VERSION at build time —
    # "dev" for any locally-built image. Shown to signed-in people and
    # compared against update_check_state.latest_version (see
    # app/services/update_check.py) to compute "an update is available".
    app_version: str = "dev"
    # Where the update check looks for the latest release — override for a
    # fork. Set update_check_enabled=false to disable the periodic check
    # entirely (e.g. an air-gapped instance with no outbound internet).
    update_check_repo: str = "BJD1997/YetAnotherDmarcTool"
    update_check_enabled: bool = True

    # The updater companion container's internal-only URL (see
    # updater/server.py and docker-compose.yml's updater service) and the
    # shared secret it authenticates POST /trigger with — unset means the
    # "Update now" button 503s cleanly rather than erroring obscurely,
    # same "unconfigured optional feature is off" pattern as elsewhere.
    updater_url: str | None = None
    updater_shared_secret: str | None = None
    # Where this instance runs, for the admin console's update instructions
    # when there's no updater sidecar (Azure Container Apps has no Docker
    # socket to give one). Set by the Azure template; unset = Docker Compose.
    deployment_platform: str | None = None  # "azure-container-apps"
    # Set by the Azure template when it deploys a NAT gateway.
    fixed_outbound_ip: str | None = None
    azure_resource_group: str | None = None
    # In-app updates on Azure: the updater job (full resource id), which
    # picks up requests on a schedule. azure_update_client_id is only set by
    # templates from before v0.3.0-beta29, where the api started the job.
    azure_updater_job_id: str | None = None
    azure_update_client_id: str | None = None
    # The managed identity the api, worker and migrate job run as.
    azure_client_id: str | None = None
    # A Key Vault key that wraps the key for stored secrets, e.g.
    # https://my-vault.vault.azure.net/keys/yadt-secrets (see
    # app/services/crypto/wrapped_key.py). Can't be turned off again.
    azure_key_vault_key_url: str | None = None
    # The Microsoft apps trust that identity (a federated credential on the
    # app registration), so they need no client secret.
    entra_federated_credential: bool = False
    # How often that job looks for a request (the Azure wizard's choice).
    update_check_minutes: int = 15

    # Worker (app/workers/scheduler.py): the Postgres advisory-lock key the
    # leader is elected on. leader_database_url is the connection the leader's
    # advisory lock is held on — defaults to database_url, but if PgBouncer (or
    # any transaction-mode pooler) sits in front of database_url, set this to a
    # DIRECT (unpooled) Postgres connection string instead: pg_advisory_lock is
    # session-scoped, and transaction pooling would silently return the
    # connection to the pool between statements, breaking leadership.
    leader_lock_key: int = 0x59414454
    leader_database_url: str | None = None

    # Worker (app/workers/scheduler.py): every replica runs this many concurrent
    # queue-consumer loops; the queue is polled this often when idle. The leader
    # reclaims jobs stuck "running" longer than worker_job_stale_seconds (a crashed
    # worker) — must exceed the longest expected job runtime. worker_health_port
    # serves the liveness endpoint (app/workers/health.py).
    worker_concurrency: int = 4
    worker_queue_poll_interval_seconds: float = 5.0
    worker_job_stale_seconds: int = 1800
    worker_health_port: int = 8080

    # Auth rate-limiter backend: "memory" (per-process, correct for a single api
    # container — the default) or "postgres" (shared across replicas). See
    # app/services/auth/rate_limit.py. Switch to "postgres" when running >1 api replica.
    rate_limit_backend: Literal["memory", "postgres"] = "memory"

    # Optional read-replica connection for report/analytics queries (see
    # app/db/session.py's get_read_db). Unset by default — every read goes to
    # the primary, exactly as today. Set to a read-only Postgres connection
    # string (e.g. a managed streaming replica) to offload latency-tolerant
    # dashboard/report reads there. Never used for anything a user might
    # expect to see their own just-made write reflected in.
    database_read_url: str | None = None

    @property
    def entra_sso_redirect_uri(self) -> str:
        return f"{self.public_base_url}/api/auth/callback"

    @property
    def google_sso_redirect_uri(self) -> str:
        return f"{self.public_base_url}/api/auth/google/callback"

    def oidc_redirect_uri(self, organization_id) -> str:
        """Each organization's own provider returns to its own address, so a
        code can't be redeemed for a different organization (OIDC mix-up)."""
        return f"{self.public_base_url}/api/auth/oidc/callback/{organization_id}"

    @property
    def self_update_available(self) -> bool:
        return bool(self.updater_url and self.updater_shared_secret) or self.azure_self_update_available

    @property
    def effective_starttls_mode(self) -> str:
        """STARTTLS_CHECK_ENABLED=false (v0.1.7) still means off."""
        return self.starttls_check_mode if self.starttls_check_enabled else "off"

    @property
    def azure_self_update_available(self) -> bool:
        return bool(self.azure_updater_job_id)

    @property
    def hosted_mailbox_ready(self) -> bool:
        """Everything the hosted reporting mailbox needs to be read: without
        it, organizations that sign in without Microsoft can't receive
        reports at all. Only that it's filled in, not that it works: a
        failing poll shows under Job runs."""
        if not self.hosted_reports_mailbox_address:
            return False
        if self.hosted_reports_source == "imap":
            return bool(self.hosted_reports_imap_host and self.hosted_reports_imap_username and self.hosted_reports_imap_password)
        if self.hosted_reports_source == "google":
            return bool(self.google_mail_service_account_file or self.google_mail_service_account_json)
        # On Azure the api never gets the mail app's secret: only the worker
        # does, and it reads the mailbox (see deploy/azure/modules/apps.bicep).
        has_secret = bool(self.entra_mail_client_secret) or self.entra_federated_credential or self.deployment_platform == "azure-container-apps"
        return bool(self.hosted_reports_tenant_id and self.entra_mail_client_id and has_secret)

    @property
    def hosted_reports_domain(self) -> str | None:
        """Domain of the hosted reporting addresses: HOSTED_REPORTS_ADDRESS_DOMAIN
        if set, otherwise the hosted mailbox's own domain."""
        if self.hosted_reports_address_domain:
            return self.hosted_reports_address_domain.strip().lower()
        if self.hosted_reports_mailbox_address and "@" in self.hosted_reports_mailbox_address:
            return self.hosted_reports_mailbox_address.rpartition("@")[2].strip().lower() or None
        return None

    def is_hosted_mailbox(self, address: str | None, imap_host: str | None = None, imap_username: str | None = None) -> bool:
        """Whether this is the server's shared hosted mailbox, by its address
        (with or without a +tag) or by its IMAP sign-in. It holds every
        organization's reports, so no organization may read it as its own:
        only the hosted poll sorts them by recipient."""

        def mailbox(value: str | None) -> tuple[str, str]:
            local, _, domain = (value or "").strip().lower().rpartition("@")
            return local.split("+", 1)[0], domain.rstrip(".")

        if not self.hosted_reports_mailbox_address:
            return False
        if address and mailbox(address) == mailbox(self.hosted_reports_mailbox_address):
            return True
        return bool(
            self.hosted_reports_source == "imap"
            and imap_host
            and imap_username
            and imap_host.strip().lower() == (self.hosted_reports_imap_host or "").strip().lower()
            and imap_username.strip().lower() == (self.hosted_reports_imap_username or "").strip().lower()
        )


settings = Settings()
