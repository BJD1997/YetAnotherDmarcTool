import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.mixins import TimestampMixin, UUIDPkMixin
from app.services.auth.totp_secret import EncryptedSecret


class DnsConnection(UUIDPkMixin, TimestampMixin, Base):
    """Access to one DNS zone at a provider, for changing a domain's records."""

    __tablename__ = "dns_connections"
    __table_args__ = (UniqueConstraint("organization_id", "zone_name", name="uq_dns_connections_org_zone"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # cloudflare
    zone_name: Mapped[str] = mapped_column(String(253), nullable=False)
    # The provider's own id for the zone.
    zone_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Encrypted with FERNET_KEY; never sent back to the browser.
    credential: Mapped[str] = mapped_column(EncryptedSecret(4096), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class PolicyChange(UUIDPkMixin, Base):
    """One step in a domain's DMARC policy: proposed (shadow) or made (live).
    Kind `restore` is no step: a record put back at an empty hosted record."""

    __tablename__ = "policy_changes"
    __table_args__ = (
        CheckConstraint("kind IN ('step_up', 'step_back', 'restore')", name="ck_policy_changes_kind"),
        CheckConstraint("mode IN ('shadow', 'live')", name="ck_policy_changes_mode"),
        CheckConstraint(
            "status IN ('proposed', 'applied', 'verified', 'failed', 'rolled_back')", name="ck_policy_changes_status"
        ),
        Index("ix_policy_changes_domain_created", "domain_id", text("created_at DESC")),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # step_up | step_back | restore
    mode: Mapped[str] = mapped_column(String(8), nullable=False)  # shadow | live
    # proposed | applied | verified | failed | rolled_back
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    # None: the domain had no DMARC record.
    old_record: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_record: Mapped[str] = mapped_column(Text, nullable=False)
    old_policy: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_policy: Mapped[str] = mapped_column(Text, nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    # "engine", or a user's id.
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Step up only: key and name of the senders that were known when it was
    # made. A step back follows when one of them starts to fail.
    known_senders: Mapped[dict[str, str] | None] = mapped_column(JSONB, nullable=True)


class ProtectionAnalysis(UUIDPkMixin, Base):
    """The last analysis of a domain, so a page load doesn't run the engine."""

    __tablename__ = "protection_analyses"
    __table_args__ = (UniqueConstraint("domain_id", name="uq_protection_analyses_domain"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    result: Mapped[dict] = mapped_column(JSONB, nullable=False)


class ProtectionReview(UUIDPkMixin, Base):
    """A person's word on one sender, by the engine's sender key."""

    __tablename__ = "protection_reviews"
    __table_args__ = (
        UniqueConstraint("domain_id", "sender_key", name="uq_protection_reviews_domain_sender"),
        CheckConstraint("status IN ('approved', 'blocked')", name="ck_protection_reviews_status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    sender_key: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # approved | blocked
    # None for MSP staff: they are no user of this organization.
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
