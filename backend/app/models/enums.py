import enum


class OrganizationStatus(str, enum.Enum):
    active = "active"
    suspended = "suspended"


class DomainVerificationStatus(str, enum.Enum):
    pending = "pending"
    verified = "verified"


# receive_only and parked get identical DMARC-lockdown treatment today (no
# legitimate outbound mail to protect, so recommend p=reject/np=reject
# immediately instead of waiting on report volume that will never arrive)
# but are stored as distinct values in case their treatment ever needs to
# diverge later (e.g. inbound-check emphasis for receive_only), rather than
# collapsing them into one boolean now and needing another migration then.
class DomainMailProfile(str, enum.Enum):
    sends_mail = "sends_mail"
    receive_only = "receive_only"
    parked = "parked"


class ProtectionMode(str, enum.Enum):
    """off: advice only. shadow: records what it would change. live: changes DNS."""

    off = "off"
    shadow = "shadow"
    live = "live"


class ConsentStatus(str, enum.Enum):
    pending = "pending"
    granted = "granted"
    revoked = "revoked"


# strict: -all (hardfail) always scored pass, ~all (softfail) always warn —
# the traditional advice. conditional: for a sends_mail domain whose own
# DMARC policy is already quarantine/reject, ~all scores pass instead —
# DMARC is already the enforcement mechanism at that point, so -all only
# adds a deliverability risk (SMTP-level bounce on relayed mail before
# DKIM/DMARC evaluation) with no security benefit. See spf.py's check().
class ReportSenderCheck(str, enum.Enum):
    """How strictly an organization's incoming reports are checked for
    forgery — see app/services/ingestion/sender_auth.py's decide()."""

    standard = "standard"
    strict = "strict"
    off = "off"


class SpfAllQualifierMode(str, enum.Enum):
    strict = "strict"
    conditional = "conditional"


class MailboxKind(str, enum.Enum):
    microsoft = "microsoft"
    imap = "imap"
    google = "google"


class ImapSecurity(str, enum.Enum):
    ssl = "ssl"  # TLS from the first byte, usually port 993
    starttls = "starttls"  # plain connection upgraded to TLS, usually port 143


class SyncStatus(str, enum.Enum):
    success = "success"
    error = "error"


class CheckType(str, enum.Enum):
    spf = "spf"
    dkim = "dkim"
    dmarc = "dmarc"
    dmarcbis = "dmarcbis"
    mta_sts = "mta_sts"
    tls_rpt = "tls_rpt"
    dane = "dane"
    mx = "mx"
    starttls = "starttls"


class CheckStatus(str, enum.Enum):
    pass_ = "pass"
    warn = "warn"
    fail = "fail"
    error = "error"
    # Neither passed nor failed yet (e.g. STARTTLS waiting for TLS-RPT
    # reports): shown, but left out of the grade.
    pending = "pending"


class Disposition(str, enum.Enum):
    none = "none"
    quarantine = "quarantine"
    reject = "reject"


class AuthResult(str, enum.Enum):
    pass_ = "pass"
    fail = "fail"


class TlsRptPolicyType(str, enum.Enum):
    tlsa = "tlsa"
    sts = "sts"
    no_policy_found = "no-policy-found"


class UserRole(str, enum.Enum):
    org_admin = "org_admin"
    member = "member"


class AuthMethod(str, enum.Enum):
    entra = "entra"
    local = "local"
    google = "google"
    oidc = "oidc"
    # Only on sign_in_events: the break-glass platform admin login (never a
    # users.auth_method value).
    platform_admin = "platform_admin"


class SignInResult(str, enum.Enum):
    success = "success"
    failure = "failure"
    # Not a sign-in: a password/MFA change or an admin reset, logged in the
    # same activity feed (failure_reason holds the action, actor_email who).
    account_change = "account_change"


class UserStatus(str, enum.Enum):
    active = "active"
    disabled = "disabled"


class JobType(str, enum.Enum):
    mailbox_poll = "mailbox_poll"
    dns_check = "dns_check"


class JobStatus(str, enum.Enum):
    running = "running"
    success = "success"
    failure = "failure"


class SourceMatchMethod(str, enum.Enum):
    pattern = "pattern"
    ptr_domain = "ptr_domain"
    ip_fallback = "ip_fallback"


class SenderReviewStatus(str, enum.Enum):
    pending = "pending"
    approved = "approved"
    ignored = "ignored"
    blocked = "blocked"
    # A sender that was legitimate but is no longer in use (e.g. a
    # decommissioned host or an ESP you've stopped using) — kept for history
    # but hidden from the active inventory view. See the sender-inventory UI.
    archived = "archived"


class BackgroundJobStatus(str, enum.Enum):
    """Lifecycle of a row in the worker work-queue (background_jobs). See
    app/services/jobs/queue.py."""

    pending = "pending"
    running = "running"
    done = "done"
    failed = "failed"
