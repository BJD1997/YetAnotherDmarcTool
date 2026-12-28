"""Asking for the password and 2FA code again before a sensitive change. It
opens a short window on the admin's own session."""

from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.middleware.tenant_context import AdminPrincipal
from app.models.enums import AuthMethod, SignInResult
from app.models.platform_admin import PlatformAdmin
from app.models.user import User
from app.services.auth import session_manager, single_use, totp
from app.services.auth.password import verify_password_async
from app.services.auth.rate_limit import check_account_otp, enforce_password_account
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event

WINDOW = timedelta(minutes=15)


async def admin_account(db: AsyncSession, admin: AdminPrincipal) -> PlatformAdmin | User | None:
    return await db.get(PlatformAdmin if admin.auth_type == "local" else User, admin.id)


def can_step_up(account: PlatformAdmin | User | None) -> bool:
    """Not for SSO accounts: their password isn't here."""
    if account is None or account.password_hash is None or account.otp_enrolled_at is None:
        return False
    return isinstance(account, PlatformAdmin) or account.auth_method == AuthMethod.local


async def _session(request: Request, db: AsyncSession, admin: AdminPrincipal):
    if admin.auth_type == "local":
        token = request.cookies.get(settings.platform_admin_session_cookie_name)
        return await session_manager.get_active_platform_admin_session(db, token) if token else None
    token = request.cookies.get(settings.session_cookie_name)
    return await session_manager.get_active_user_session(db, token) if token else None


async def elevated_until(request: Request, db: AsyncSession, admin: AdminPrincipal) -> datetime | None:
    session = await _session(request, db, admin)
    until = session.elevated_until if session else None
    return until if until and until > datetime.now(timezone.utc) else None


async def require_elevated(request: Request, db: AsyncSession, admin: AdminPrincipal) -> None:
    if await elevated_until(request, db, admin) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "confirm your password and code first")


async def step_up(request: Request, db: AsyncSession, admin: AdminPrincipal, password: str, code: str) -> datetime:
    """Commits. The caller sets its tenant context again afterwards."""
    account = await admin_account(db, admin)
    if not can_step_up(account):
        raise HTTPException(status.HTTP_409_CONFLICT, "this account has no password and 2FA code here")
    await enforce_password_account(f"step-up:{admin.id}")
    allowed, retry_after = await check_account_otp(f"step-up:{admin.id}")
    if not allowed:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many attempts — please wait and try again",
            headers={"Retry-After": str(retry_after)},
        )
    accepted = await verify_password_async(password, account.password_hash)
    if accepted:
        step = totp.accept_code(account.otp_secret, code.strip(), account.otp_last_used_step)
        accepted = step is not None and await single_use.claim_totp_step(db, type(account), account.id, step)
    if not accepted:
        ip_address, user_agent = client_network_info(request)
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=account.organization_id if isinstance(account, User) else None,
            user_id=account.id if isinstance(account, User) else None,
            attempted_email=account.email, failure_reason="settings_confirmation_failed",
            ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        # One message for both, so it doesn't confirm a guessed password.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "wrong password or code")
    session = await _session(request, db, admin)
    if session is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired or invalid")
    until = datetime.now(timezone.utc) + WINDOW
    session.elevated_until = until
    await db.commit()
    return until
