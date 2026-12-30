"""Credential resets for local-auth users, shared by the self-service
endpoints (app/routers/auth.py) and org-admin resets (app/routers/users.py).
None of the tables touched here besides `users` are RLS-scoped (they're read
before any org context exists — see each model), so these work under either
an org or a platform-admin context."""

from datetime import datetime, timedelta, timezone

from fastapi import Request
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.enums import AuthMethod, SignInResult, UserStatus
from app.models.mfa_pending_challenge import MfaPendingChallenge
from app.models.organization import Organization
from app.models.password_setup_token import PasswordSetupToken
from app.models.user import DISABLED_BY_SWITCH, User
from app.models.user_recovery_code import UserRecoveryCode
from app.repositories.users import list_users_for_org
from app.services.auth import passkeys, session_manager, totp
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event
from app.services.auth.tokens import new_opaque_token


async def issue_password_setup_link(db: AsyncSession, user: User) -> str:
    """Creates a one-time "set your password" link, voiding any earlier
    unused one so only the newest link works."""
    now = datetime.now(timezone.utc)
    await db.execute(
        update(PasswordSetupToken)
        .where(PasswordSetupToken.user_id == user.id, PasswordSetupToken.used_at.is_(None))
        .values(used_at=now)
    )
    raw_token, token_hash = new_opaque_token()
    db.add(
        PasswordSetupToken(
            user_id=user.id,
            token_hash=token_hash,
            created_at=now,
            expires_at=now + timedelta(hours=settings.password_setup_token_timeout_hours),
        )
    )
    return f"{settings.public_base_url}/set-password?token={raw_token}"


async def cancel_pending_logins(db: AsyncSession, user: User) -> None:
    """Drops half-finished logins (password checked, MFA step pending) so a
    reset can't be raced by someone already past the password step."""
    await db.execute(delete(MfaPendingChallenge).where(MfaPendingChallenge.user_id == user.id))


async def void_setup_links(db: AsyncSession, user: User) -> None:
    await db.execute(
        update(PasswordSetupToken)
        .where(PasswordSetupToken.user_id == user.id, PasswordSetupToken.used_at.is_(None))
        .values(used_at=datetime.now(timezone.utc))
    )


async def end_access(db: AsyncSession, user: User) -> None:
    """Signs the account out everywhere: sessions, half-finished logins and
    unused setup links."""
    await session_manager.revoke_user_sessions(db, user.id)
    await cancel_pending_logins(db, user)
    await void_setup_links(db, user)


async def end_provider_sessions(db: AsyncSession, org: Organization) -> None:
    """After a provider change: everyone signed in through a provider signs
    in again, and other local accounts stop working (only the break-glass
    account stays local once there's a provider)."""
    for member in await list_users_for_org(db, org.id):
        if member.auth_method != AuthMethod.local:
            await session_manager.revoke_user_sessions(db, member.id)
        elif not member.is_break_glass and org.sign_in_provider != "none":
            member.status = UserStatus.disabled
            member.disabled_reason = DISABLED_BY_SWITCH
            await end_access(db, member)


def password_sign_in_allowed(user: User, org: Organization | None) -> bool:
    """Once an organization has a provider, only its break-glass account
    signs in with a password."""
    return user.is_break_glass or org is None or org.sign_in_provider == "none"


async def replace_recovery_codes(db: AsyncSession, user: User) -> list[str]:
    now = datetime.now(timezone.utc)
    await db.execute(delete(UserRecoveryCode).where(UserRecoveryCode.user_id == user.id))
    codes = totp.generate_recovery_codes()
    for _plaintext, code_hash in codes:
        db.add(UserRecoveryCode(user_id=user.id, code_hash=code_hash, created_at=now))
    return [plaintext for plaintext, _hash in codes]


async def clear_mfa(db: AsyncSession, user: User) -> None:
    """Removes the user's authenticator, passkeys and recovery codes — their next
    sign-in goes through first-time enrollment again."""
    user.otp_secret = None
    user.otp_enrolled_at = None
    await db.execute(delete(UserRecoveryCode).where(UserRecoveryCode.user_id == user.id))
    await passkeys.remove_all(db, user)
    await cancel_pending_logins(db, user)


async def log_account_change(
    db: AsyncSession, request: Request, user: User, action: str, *, actor_email: str | None = None
) -> None:
    """Records a password/MFA change in the org's Sign-in activity log.
    actor_email is whoever made it when that wasn't the user themselves.
    Call it last before commit: it switches the transaction to the
    platform-admin RLS context (see record_sign_in_event)."""
    ip_address, user_agent = client_network_info(request)
    await record_sign_in_event(
        db, result=SignInResult.account_change, auth_method=user.auth_method,
        organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
        failure_reason=action, actor_email=actor_email, ip_address=ip_address, user_agent=user_agent,
    )
