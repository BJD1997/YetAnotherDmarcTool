import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.enums import AuthMethod, UserRole, UserStatus
from app.models.mixins import TimestampMixin, UUIDPkMixin
from app.models.pg_enum import pg_enum
from app.services.auth.totp_secret import EncryptedSecret


DISABLED_BY_ADMIN = "admin"
DISABLED_BY_SWITCH = "provider_switch"


class User(UUIDPkMixin, TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "entra_object_id", name="uq_users_org_entra_object_id"),
        UniqueConstraint(
            "organization_id", "auth_method", "external_subject", name="uq_users_org_method_external_subject"
        ),
        Index("uq_users_one_break_glass_per_org", "organization_id", unique=True, postgresql_where=text("is_break_glass")),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )

    auth_method: Mapped[AuthMethod] = mapped_column(
        pg_enum(AuthMethod, "auth_method"), nullable=False, default=AuthMethod.entra
    )

    # `oid` claim from the Entra ID token — stable per user per tenant/app.
    # Null for auth_method=local users (see the partial unique index on
    # lower(email) in the migration, which disambiguates local-auth login
    # lookups instead — Entra users are disambiguated by org+object_id).
    entra_object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The organization's one break-glass account: local, org admin, and the
    # only session that can choose or switch the sign-in provider. At most
    # one per organization (a partial unique index, see 0044).
    is_break_glass: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    # Google/OIDC users: the provider's stable user ID (the `sub` claim).
    external_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Only set for auth_method=local users. password_hash uses the same
    # argon2 hash_password/verify_password helpers PlatformAdmin already
    # does (app/services/auth/password.py). otp_enrolled_at gates whether
    # login can complete — TOTP is mandatory for local-auth users, so a
    # session is never issued until it's set (see app/routers/auth.py).
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Encrypted at rest via EncryptedSecret (Fernet) — the DB column holds a
    # Fernet token (~140 chars), never the raw base32 secret; widened to
    # varchar(255) in migration 0020.
    otp_secret: Mapped[str | None] = mapped_column(EncryptedSecret(255), nullable=True)
    otp_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # 30-second TOTP time step of the last code accepted at sign-in; codes
    # from that step or earlier are refused (totp.accept_code), so each code
    # works once.
    otp_last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    role: Mapped[UserRole] = mapped_column(
        pg_enum(UserRole, "user_role"), nullable=False, default=UserRole.member
    )
    status: Mapped[UserStatus] = mapped_column(
        pg_enum(UserStatus, "user_status"), nullable=False, default=UserStatus.active
    )

    # In an operator organization, with MSP mode on: engineer or viewer. Its
    # org admins are MSP admins without it.
    msp_role: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # Why the account is disabled: DISABLED_BY_ADMIN or DISABLED_BY_SWITCH;
    # None for active accounts and ones disabled before 0052.
    disabled_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
