"""Passkeys, once for organizations' local accounts (/auth) and once for the
platform's own admin accounts (/admin)."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.session import get_db
from app.middleware.tenant_context import get_current_platform_admin_local, get_current_user
from app.models.enums import AuthMethod, OrganizationStatus, SignInResult, UserStatus
from app.models.passkey import Passkey
from app.models.platform_admin import PlatformAdmin
from app.models.user import User
from app.repositories.organizations import get_organization
from app.routers.auth import _lookup_across_orgs, _require_current_password
from app.routers.platform_admin import _log_admin_sign_in, _set_admin_session_cookies
from app.schemas.passkeys import PasskeyRegistration, PasskeySignIn, PasswordConfirmation
from app.services.auth import account_reset, known_browser, passkeys, session_manager
from app.services.auth.password import verify_password_async
from app.services.auth.rate_limit import enforce_password_account, login_limiter, otp_limiter, rate_limiter
from app.services.auth.session_manager import cookie_kwargs
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event

user_router = APIRouter(prefix="/auth", tags=["auth"])
admin_router = APIRouter(prefix="/admin", tags=["platform-admin"])

_REFUSED = "this passkey isn't known here: sign in another way"


def _out(passkey: Passkey) -> dict:
    return {
        "id": str(passkey.id),
        "name": passkey.name,
        "created_at": passkey.created_at.isoformat(),
        "last_used_at": passkey.last_used_at.isoformat() if passkey.last_used_at else None,
    }


def _refused(response_status: int = status.HTTP_401_UNAUTHORIZED, detail: str = _REFUSED) -> HTTPException:
    return HTTPException(response_status, detail)


async def _own(db: AsyncSession, account: User | PlatformAdmin, passkey_id: uuid.UUID) -> Passkey:
    for passkey in await passkeys.list_for(db, account):
        if passkey.id == passkey_id:
            return passkey
    raise HTTPException(status.HTTP_404_NOT_FOUND)


# --- organizations' local accounts ---


@user_router.post("/passkey/options", dependencies=[Depends(rate_limiter(otp_limiter))])
async def sign_in_options(response: Response, db: AsyncSession = Depends(get_db)) -> dict:
    options = await passkeys.sign_in_options(db, response, "user")
    await db.commit()
    return options


@user_router.post("/passkey/verify", dependencies=[Depends(rate_limiter(otp_limiter))])
async def sign_in(body: PasskeySignIn, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    ip_address, user_agent = client_network_info(request)
    passkey = await passkeys.check_sign_in(db, request, "user", body.credential)
    user = await _lookup_across_orgs(db, lambda: db.get(User, passkey.user_id)) if passkey else None
    org = await get_organization(db, user.organization_id) if user else None

    async def refuse(reason: str, error: HTTPException) -> HTTPException:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id if user else None, user_id=user.id if user else None,
            attempted_email=user.email if user else None, failure_reason=reason,
            ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        return error

    if (
        user is None
        or user.status != UserStatus.active
        or user.auth_method != AuthMethod.local
        or not account_reset.password_sign_in_allowed(user, org)
    ):
        raise await refuse("invalid_passkey", _refused())
    if org is None or org.status == OrganizationStatus.suspended:
        raise await refuse(
            "organization_suspended", _refused(status.HTTP_403_FORBIDDEN, "organization access suspended")
        )

    _, raw_token = await session_manager.create_user_session(
        db, user_id=user.id, organization_id=user.organization_id, ip_address=ip_address, user_agent=user_agent
    )
    user.last_login_at = datetime.now(timezone.utc)
    await record_sign_in_event(
        db, result=SignInResult.success, auth_method=AuthMethod.local,
        organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
        ip_address=ip_address, user_agent=user_agent,
    )
    await db.commit()
    response = Response(status_code=204)
    response.delete_cookie(passkeys.COOKIE, path="/")
    known_browser.remember(response, known_browser.account_key(user.email))
    response.set_cookie(
        settings.session_cookie_name, raw_token, max_age=settings.session_idle_timeout_hours * 3600, **cookie_kwargs()
    )
    return response


@user_router.get("/passkeys")
async def list_passkeys(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    return {"available": passkeys.available(), "passkeys": [_out(p) for p in await passkeys.list_for(db, user)]}


@user_router.post("/passkeys/register-options", dependencies=[Depends(rate_limiter(login_limiter))])
async def register_options(
    body: PasswordConfirmation, request: Request, response: Response,
    db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user),
) -> dict:
    await _require_current_password(db, request, user, body.current_password)
    options = await passkeys.registration_options(db, response, user)
    await db.commit()
    return options


@user_router.post("/passkeys/register", status_code=status.HTTP_201_CREATED)
async def register(
    body: PasskeyRegistration, request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)
) -> dict:
    passkey = await passkeys.register(db, request, user, body.credential, body.name)
    await db.flush()
    out = _out(passkey)
    await account_reset.log_account_change(db, request, user, "passkey_added")
    await db.commit()
    return out


@user_router.post(
    "/passkeys/{passkey_id}/remove", status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limiter(login_limiter))],
)
async def remove(
    passkey_id: uuid.UUID, body: PasswordConfirmation, request: Request,
    db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user),
) -> None:
    await _require_current_password(db, request, user, body.current_password)
    await db.delete(await _own(db, user, passkey_id))
    await account_reset.log_account_change(db, request, user, "passkey_removed")
    await db.commit()


# --- the platform's own admin accounts ---


async def _require_admin_password(db: AsyncSession, request: Request, admin: PlatformAdmin, password: str) -> None:
    await enforce_password_account(f"admin-change-password:{admin.id}")
    if not await verify_password_async(password, admin.password_hash):
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email, "invalid_current_password")
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "current password is incorrect")


@admin_router.post("/passkey/options", dependencies=[Depends(rate_limiter(otp_limiter))])
async def admin_sign_in_options(response: Response, db: AsyncSession = Depends(get_db)) -> dict:
    options = await passkeys.sign_in_options(db, response, "admin")
    await db.commit()
    return options


@admin_router.post("/passkey/verify", dependencies=[Depends(rate_limiter(otp_limiter))])
async def admin_sign_in(body: PasskeySignIn, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    passkey = await passkeys.check_sign_in(db, request, "admin", body.credential)
    admin = await db.get(PlatformAdmin, passkey.platform_admin_id) if passkey else None
    if admin is None or not admin.is_active:
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email if admin else None, "invalid_passkey")
        await db.commit()
        raise _refused()
    ip_address, user_agent = client_network_info(request)
    _, raw_token = await session_manager.create_platform_admin_session(
        db, platform_admin_id=admin.id, ip_address=ip_address, user_agent=user_agent
    )
    await _log_admin_sign_in(db, request, SignInResult.success, admin.email)
    await db.commit()
    response = Response(status_code=204)
    response.delete_cookie(passkeys.COOKIE, path="/")
    _set_admin_session_cookies(response, raw_token, admin.email)
    return response


@admin_router.get("/passkeys")
async def admin_list(
    db: AsyncSession = Depends(get_db), admin: PlatformAdmin = Depends(get_current_platform_admin_local)
) -> dict:
    return {"available": passkeys.available(), "passkeys": [_out(p) for p in await passkeys.list_for(db, admin)]}


@admin_router.post("/passkeys/register-options", dependencies=[Depends(rate_limiter(login_limiter))])
async def admin_register_options(
    body: PasswordConfirmation, request: Request, response: Response,
    db: AsyncSession = Depends(get_db), admin: PlatformAdmin = Depends(get_current_platform_admin_local),
) -> dict:
    await _require_admin_password(db, request, admin, body.current_password)
    options = await passkeys.registration_options(db, response, admin)
    await db.commit()
    return options


@admin_router.post("/passkeys/register", status_code=status.HTTP_201_CREATED)
async def admin_register(
    body: PasskeyRegistration, request: Request,
    db: AsyncSession = Depends(get_db), admin: PlatformAdmin = Depends(get_current_platform_admin_local),
) -> dict:
    passkey = await passkeys.register(db, request, admin, body.credential, body.name)
    await db.flush()
    out = _out(passkey)
    await _log_admin_sign_in(db, request, SignInResult.account_change, admin.email, "passkey_added")
    await db.commit()
    return out


@admin_router.post(
    "/passkeys/{passkey_id}/remove", status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limiter(login_limiter))],
)
async def admin_remove(
    passkey_id: uuid.UUID, body: PasswordConfirmation, request: Request,
    db: AsyncSession = Depends(get_db), admin: PlatformAdmin = Depends(get_current_platform_admin_local),
) -> None:
    await _require_admin_password(db, request, admin, body.current_password)
    await db.delete(await _own(db, admin, passkey_id))
    await _log_admin_sign_in(db, request, SignInResult.account_change, admin.email, "passkey_removed")
    await db.commit()
