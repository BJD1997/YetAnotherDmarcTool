"""Confirming it's you again before a sensitive change, with a passkey or the
password and 2FA code. It opens a short window on the admin's own session."""

from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.middleware.tenant_context import AdminPrincipal
from app.models.enums import AuthMethod, SignInResult
from app.models.organization import Organization
from app.models.platform_admin import PlatformAdmin
from app.models.user import User
from app.services.auth import passkeys, session_manager, single_use, totp
from app.services.auth.password import verify_password_async
from app.services.auth.rate_limit import check_account_otp, enforce_password_account
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event

# Counts from the last change, up to MAX_WINDOW after confirming.
WINDOW = timedelta(minutes=15)
MAX_WINDOW = timedelta(hours=1)


async def admin_account(db: AsyncSession, admin: AdminPrincipal) -> PlatformAdmin | User | None:
    return await db.get(PlatformAdmin if admin.auth_type == "local" else User, admin.id)


async def methods(db: AsyncSession, account: PlatformAdmin | User | None) -> dict[str, bool]:
    """Neither for SSO accounts: their password isn't here."""
    if account is None or (isinstance(account, User) and account.auth_method != AuthMethod.local):
        return {"password": False, "passkey": False}
    passkey = passkeys.available() and await passkeys.has_passkey(db, account)
    if isinstance(account, PlatformAdmin):
        required = settings.require_admin_passkey
    else:
        required = (await db.get(Organization, account.organization_id)).require_passkey
    # As when signing in: a code doesn't stand in for a required passkey.
    password = account.password_hash is not None and account.otp_enrolled_at is not None and not (passkey and required)
    return {"password": password, "passkey": passkey}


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


async def state(request: Request, db: AsyncSession, admin: AdminPrincipal) -> dict:
    until = await elevated_until(request, db, admin)
    return {
        "unlock_with": await methods(db, await admin_account(db, admin)),
        "unlocked_until": until.isoformat() if until else None,
    }


async def require_elevated(request: Request, db: AsyncSession, admin: AdminPrincipal) -> None:
    """Moves the window along; the caller's commit saves that."""
    if await elevated_until(request, db, admin) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "confirm it's you first")
    session = await _session(request, db, admin)
    now = datetime.now(timezone.utc)
    session.elevated_since = session.elevated_since or now
    session.elevated_until = min(now + WINDOW, session.elevated_since + MAX_WINDOW)


async def _open(request: Request, db: AsyncSession, admin: AdminPrincipal) -> None:
    session = await _session(request, db, admin)
    if session is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired or invalid")
    session.elevated_since = datetime.now(timezone.utc)
    session.elevated_until = session.elevated_since + WINDOW
    await db.commit()


async def lock(request: Request, db: AsyncSession, admin: AdminPrincipal) -> None:
    session = await _session(request, db, admin)
    if session is not None:
        session.elevated_since = session.elevated_until = None
    await db.commit()


async def _refuse(db: AsyncSession, request: Request, account: PlatformAdmin | User, message: str) -> HTTPException:
    ip_address, user_agent = client_network_info(request)
    await record_sign_in_event(
        db, result=SignInResult.failure, auth_method=AuthMethod.local,
        organization_id=account.organization_id if isinstance(account, User) else None,
        user_id=account.id if isinstance(account, User) else None,
        attempted_email=account.email, failure_reason="settings_confirmation_failed",
        ip_address=ip_address, user_agent=user_agent,
    )
    await db.commit()
    return HTTPException(status.HTTP_400_BAD_REQUEST, message)


async def _account_with(db: AsyncSession, admin: AdminPrincipal, method: str) -> PlatformAdmin | User:
    account = await admin_account(db, admin)
    if not (await methods(db, account))[method]:
        raise HTTPException(status.HTTP_409_CONFLICT, "this account can't confirm that way")
    return account


async def passkey_options(db: AsyncSession, response: Response, admin: AdminPrincipal) -> dict:
    options = await passkeys.confirm_options(db, response, await _account_with(db, admin, "passkey"))
    await db.commit()
    return options


async def with_passkey(request: Request, db: AsyncSession, admin: AdminPrincipal, credential: dict) -> None:
    account = await _account_with(db, admin, "passkey")
    if not await passkeys.check_confirm(db, request, account, credential):
        raise await _refuse(db, request, account, "this passkey isn't one of yours")
    await _open(request, db, admin)


async def with_password(request: Request, db: AsyncSession, admin: AdminPrincipal, password: str, code: str) -> None:
    account = await _account_with(db, admin, "password")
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
        # One message for both, so it doesn't confirm a guessed password.
        raise await _refuse(db, request, account, "wrong password or code")
    await _open(request, db, admin)
