import uuid
from datetime import datetime
from typing import Literal

from sqlalchemy import Boolean, DateTime, Integer, String, false
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.enums import OrganizationStatus, ReportSenderCheck, SpfAllQualifierMode
from app.models.mixins import TimestampMixin, UUIDPkMixin
from app.models.pg_enum import pg_enum
from app.services.auth.totp_secret import EncryptedSecret
from app.services.organizations.slug import random_slug


class Organization(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(255), nullable=False)

    # Entra (Azure AD) tenant ID this organization's users sign in with (dashboard
    # SSO) and whose mailbox we poll via Graph. Nullable until provisioning is
    # complete; once set, an Entra SSO login's `tid` claim is matched against it.
    entra_tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), unique=True, nullable=True
    )

    # Google Workspace sign-in: the Workspace's primary domain, matched
    # against the `hd` claim Google puts in the ID token.
    google_workspace_domain: Mapped[str | None] = mapped_column(String(253), unique=True, nullable=True)
    # The organization's own OpenID Connect provider (Authentik, Keycloak,
    # ...). The rest comes from the issuer's discovery document. At most one
    # of Microsoft, Google and OIDC is set (a check constraint, see 0043).
    oidc_issuer: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    oidc_client_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    oidc_client_secret: Mapped[str | None] = mapped_column(EncryptedSecret(1024), nullable=True)
    # The name in its direct sign-in link, /login/<slug>: random by default
    # so links can't be guessed from organization names; the platform admin
    # may choose a readable one.
    slug: Mapped[str] = mapped_column(String(63), unique=True, nullable=False, default=random_slug)

    @property
    def sign_in_provider(self) -> Literal["none", "microsoft", "google", "oidc"]:
        if self.entra_tenant_id is not None:
            return "microsoft"
        if self.google_workspace_domain:
            return "google"
        if self.oidc_issuer:
            return "oidc"
        return "none"

    status: Mapped[OrganizationStatus] = mapped_column(
        pg_enum(OrganizationStatus, "organization_status"),
        nullable=False,
        default=OrganizationStatus.active,
    )

    # Operator orgs' org_admins can access the platform-admin API surface
    # (/admin/*) through their normal session, no separate local-auth login
    # needed. Any number of orgs may be flagged (0026 dropped the original
    # one-org limit); set from the admin console. The local platform_admin
    # login (see PlatformAdmin) stays available as a break-glass fallback.
    is_operator: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # The organization lets MSP staff in (MSP mode, app/services/msp.py).
    # always | ask (approve each visit) | off
    msp_access: Mapped[str] = mapped_column(String(8), nullable=False, default="off", server_default="off")

    # Until then domains need no DNS record (MSP mode, see msp.verification_off).
    verification_off_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Protection may change this organization's DNS records. Only the
    # platform admin sets it.
    dns_changes_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())

    # Set in the admin console; None means the default in domain_setup.py.
    max_domains: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_pending_domains: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Minutes per sweep run for this organization's domains; None: default.
    sweep_budget_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The last sweep run that included this organization: see sweep_stats.py.
    dns_sweep_stats: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    verify_sweep_stats: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    # Client-configurable via Settings — see app/services/dns_checks/spf.py.
    spf_all_qualifier_mode: Mapped[SpfAllQualifierMode] = mapped_column(
        pg_enum(SpfAllQualifierMode, "spf_all_qualifier_mode"),
        nullable=False,
        default=SpfAllQualifierMode.strict,
    )

    # How strictly incoming reports are checked for forgery; changing it
    # re-evaluates reports already received (Settings, org admins).
    report_sender_check: Mapped[ReportSenderCheck] = mapped_column(
        pg_enum(ReportSenderCheck, "report_sender_check"),
        nullable=False,
        default=ReportSenderCheck.standard,
    )

    # Local accounts need a passkey (app/services/auth/passkeys.py).
    require_passkey: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # How far back each domain's grade, failing-message count, readiness and
    # the Senders list's default look (Settings, org admins): 30/60/90/180.
    # Ask AI buttons (Settings → General, the onboarding wizard, or a one-time
    # question for org admins): None = not answered yet (the question shows),
    # False = declined, True = on. See app/services/ask_ai.
    ask_ai_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)

    rating_window_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90, server_default="90")
    # Messages a domain needs in the rating window before a stricter policy
    # is recommended (Settings → General). A domain can override it.
    min_messages_to_enforce: Mapped[int] = mapped_column(Integer, nullable=False, default=50, server_default="50")

    # The person who becomes org admin on their first sign-in with Microsoft
    # (and later Google or another provider); everyone else becomes a
    # member. Set by the platform admin. See 0041.
    expected_admin_email: Mapped[str | None] = mapped_column(String(320), nullable=True)

    # When an org admin reached the setup wizard's last step. Until then the
    # Overview sends org admins back to the wizard (see 0039).
    onboarding_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Blocks every state-changing request for this org's users — see
    # enforce_demo_read_only in app/main.py. Defaults False so this can
    # never affect a real org by accident; the one intended use is a
    # published public demo login where visitors can look around but can't
    # actually change anything.
    is_demo_read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
