"""Importing this package registers every model on Base.metadata, which
alembic/env.py needs for autogenerate and which the initial migration's
hand-written DDL is kept in sync with."""

from app.models.background_job import BackgroundJob
from app.models.dkim_selector import DkimSelector
from app.models.protection import DnsConnection, PolicyChange, ProtectionAnalysis, ProtectionReview
from app.models.rate_limit_hit import RateLimitHit
from app.models.dismissed_detected_domain import DismissedDetectedDomain
from app.models.domain_trend import DomainTrend
from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.dmarc_forensic import DmarcForensicReport
from app.models.dns_check import DnsCheckResult
from app.models.domain import Domain
from app.models.hosted_reports_poll_state import HostedReportsPollState
from app.models.job_run import JobRun
from app.models.mailbox_connection import MailboxConnection
from app.models.mfa_pending_challenge import MfaPendingChallenge
from app.models.msp_log import MspEvent, MspRequest
from app.models.msp_visit import MspVisit
from app.models.notification import Notification
from app.models.organization import Organization
from app.models.passkey import Passkey, PasskeyChallenge
from app.models.password_setup_token import PasswordSetupToken
from app.models.platform_admin import PlatformAdmin
from app.models.platform_admin_mfa_pending_challenge import PlatformAdminMfaPendingChallenge
from app.models.platform_admin_recovery_code import PlatformAdminRecoveryCode
from app.models.platform_admin_session import PlatformAdminSession
from app.models.platform_admin_setup_token import PlatformAdminSetupToken
from app.models.server_setting import ServerSetting, ServerSettingChange
from app.models.session import UserSession
from app.models.sign_in_event import SignInEvent
from app.models.source_ip_identity import SourceIpIdentity
from app.models.tls_rpt import TlsRptReport
from app.models.trusted_reporter import TrustedReporter
from app.models.update_check_state import UpdateCheckState
from app.models.user import User
from app.models.user_recovery_code import UserRecoveryCode

__all__ = [
    "MspEvent",
    "MspRequest",
    "MspVisit",
    "BackgroundJob",
    "DnsConnection",
    "PolicyChange",
    "DkimSelector",
    "DismissedDetectedDomain",
    "DomainTrend",
    "DmarcAggregateRecord",
    "DmarcAggregateReport",
    "DmarcForensicReport",
    "DnsCheckResult",
    "Domain",
    "HostedReportsPollState",
    "JobRun",
    "MailboxConnection",
    "MfaPendingChallenge",
    "Notification",
    "Organization",
    "Passkey",
    "PasskeyChallenge",
    "PasswordSetupToken",
    "PlatformAdmin",
    "PlatformAdminMfaPendingChallenge",
    "PlatformAdminRecoveryCode",
    "PlatformAdminSession",
    "PlatformAdminSetupToken",
    "RateLimitHit",
    "ServerSetting",
    "ServerSettingChange",
    "UserSession",
    "SignInEvent",
    "SourceIpIdentity",
    "TlsRptReport",
    "TrustedReporter",
    "UpdateCheckState",
    "User",
    "UserRecoveryCode",
]
