import secrets
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, false
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.enums import DomainMailProfile, DomainVerificationStatus, ProtectionMode
from app.models.mixins import TimestampMixin, UUIDPkMixin
from app.models.pg_enum import pg_enum


def _generate_verification_token() -> str:
    return secrets.token_hex(24)


class Domain(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "domains"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_domains_org_name"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )

    # Self-referential: null = apex/root domain, set = an explicitly-added
    # subdomain of another domain row in this same organization.
    parent_domain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=True
    )

    name: Mapped[str] = mapped_column(String(253), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # False = archived: no more checks, reports kept. Only an archived domain
    # can be deleted together with its reports.
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Ownership proof via DNS TXT challenge (see app/services/dns_checks/domain_verification.py)
    # — required before Phase 3's DNS checks will run against a domain, so a
    # customer can't add (and see check results for) a domain they don't
    # control. A subdomain inherits its parent apex's verification at
    # creation time rather than needing its own separate token (see
    # create_domain in app/routers/domains.py).
    verification_status: Mapped[DomainVerificationStatus] = mapped_column(
        pg_enum(DomainVerificationStatus, "domain_verification_status"),
        nullable=False,
        default=DomainVerificationStatus.pending,
    )
    verification_token: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, default=_generate_verification_token
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Verified, but nobody proved who controls it (MSP mode): never counts for
    # signing in or a Google mailbox, see repositories.domains.verified_domain_names.
    added_without_verification: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    # Ownership is checked again when the MX records change (see
    # domain_verification.recheck_ownership): the MX hosts seen while
    # verified, and since when the verification record has been missing.
    verified_mx: Mapped[str | None] = mapped_column(Text, nullable=True)
    ownership_recheck_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Set when the daily DNS check failed or timed out: the sweep waits as
    # long as after a check that worked.
    dns_check_failed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Drives the DMARC policy recommendation: sends_mail (default) waits for
    # report volume/pass-rate like today; receive_only/parked skip straight
    # to recommending p=reject/np=reject since there's no legitimate
    # outbound mail to protect (see _build_base_recommendation).
    mail_profile: Mapped[DomainMailProfile] = mapped_column(
        pg_enum(DomainMailProfile, "domain_mail_profile"),
        nullable=False,
        default=DomainMailProfile.sends_mail,
    )
    # Overrides the organization's min_messages_to_enforce; None = use it.
    min_messages_to_enforce: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # live needs the organization's dns_changes_enabled and hosted_dmarc_status "ok".
    protection_mode: Mapped[ProtectionMode] = mapped_column(
        pg_enum(ProtectionMode, "protection_mode"), nullable=False, default=ProtectionMode.off, server_default="off"
    )
    # Whether _dmarc.<domain> is a CNAME to the hosted record, as last
    # checked (hosted_record.Delegation.status). None: never checked.
    hosted_dmarc_status: Mapped[str | None] = mapped_column(Text, nullable=True)
    hosted_dmarc_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The record last read back at the hosted target. None: empty or never read.
    hosted_dmarc_record: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The DMARC record last seen for the domain, at _dmarc.<domain> or at
    # the hosted target, by a DNS check or by Protection. Kept when the
    # record disappears: it is what an empty hosted record gets back.
    last_dmarc_record: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_dmarc_record_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # <random>+reports@<hosted domain> — an operator-hosted rua= address for
    # customers with no mailbox of their own to dedicate. Generated on
    # first request (see POST /domains/{id}/hosted-report-address), null
    # until then. Polled by app/workers/jobs/hosted_reports_poll_job.py,
    # which demuxes one shared mailbox by matching each message's
    # recipient against this column.
    hosted_report_address: Mapped[str | None] = mapped_column(String(320), unique=True, nullable=True)
