"""Platform admin accounts (add, reset, remove), and confirming it's you
before changing those or the server settings."""

import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_platform_admin_context
from app.db.session import get_db
from app.middleware.tenant_context import AdminPrincipal, get_current_platform_admin
from app.models.enums import SignInResult
from app.models.passkey import Passkey
from app.models.platform_admin import PlatformAdmin
from app.models.platform_admin_mfa_pending_challenge import PlatformAdminMfaPendingChallenge
from app.models.platform_admin_recovery_code import PlatformAdminRecoveryCode
from app.models.platform_admin_setup_token import PlatformAdminSetupToken
from app.repositories.platform_admin import get_platform_admin_by_email
from app.routers.platform_admin import _log_admin_sign_in, _set_admin_mfa_pending
from app.schemas.passkeys import PasskeySignIn
from app.schemas.platform_admin import AdminAccountCreateRequest, AdminSetPasswordRequest, StepUpRequest
from app.services.auth import passkeys, session_manager, single_use, step_up
from app.services.auth.password import hash_password_async
from app.services.auth.rate_limit import login_limiter, otp_limiter, rate_limiter
from app.services.auth.tokens import hash_token, new_opaque_token

router = APIRouter(prefix="/admin", tags=["platform-admin"])


# --- confirming it's you ---


@router.post("/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def confirm_with_password(
    body: StepUpRequest, request: Request,
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    await step_up.with_password(request, db, admin, body.password, body.code)


@router.post("/confirm/passkey/options", dependencies=[Depends(rate_limiter(otp_limiter))])
async def confirm_passkey_options(
    response: Response, db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    return await step_up.passkey_options(db, response, admin)


@router.post(
    "/confirm/passkey", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(rate_limiter(otp_limiter))]
)
async def confirm_with_passkey(
    body: PasskeySignIn, request: Request,
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    await step_up.with_passkey(request, db, admin, body.credential)


@router.post("/confirm/end", status_code=status.HTTP_204_NO_CONTENT)
async def end_confirmation(
    request: Request, db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> None:
    await step_up.lock(request, db, admin)


# --- accounts ---


async def _setup_link(db: AsyncSession, account: PlatformAdmin) -> str:
    """Only the newest link works."""
    await db.execute(delete(PlatformAdminSetupToken).where(PlatformAdminSetupToken.platform_admin_id == account.id))
    raw_token, token_hash = new_opaque_token()
    now = datetime.now(timezone.utc)
    db.add(
        PlatformAdminSetupToken(
            platform_admin_id=account.id, token_hash=token_hash, created_at=now,
            expires_at=now + timedelta(hours=settings.password_setup_token_timeout_hours),
        )
    )
    return f"{settings.public_base_url}/admin/set-password?token={raw_token}"


async def _other_account(db: AsyncSession, admin: AdminPrincipal, account_id: uuid.UUID) -> tuple[PlatformAdmin, list[PlatformAdmin]]:
    """The account and all of them, locked: two admins can't remove each
    other at the same moment."""
    rows = await db.execute(
        select(PlatformAdmin).order_by(PlatformAdmin.id).with_for_update().execution_options(populate_existing=True)
    )
    accounts = list(rows.scalars())
    account = next((a for a in accounts if a.id == account_id), None)
    if account is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if admin.auth_type == "local":
        if account.id == admin.id:
            raise HTTPException(status.HTTP_409_CONFLICT, "another admin has to do this for your own account")
        if all(a.id != admin.id for a in accounts):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "admin not active")
    return account, accounts


def _works(account: PlatformAdmin) -> bool:
    return account.is_active and account.otp_enrolled_at is not None


@router.get("/accounts")
async def list_accounts(
    request: Request, db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    accounts = (await db.execute(select(PlatformAdmin).order_by(PlatformAdmin.created_at))).scalars().all()
    with_passkey = set(
        (await db.execute(select(Passkey.platform_admin_id).where(Passkey.platform_admin_id.is_not(None)))).scalars()
    )
    return {
        **await step_up.state(request, db, admin),
        "accounts": [
            {
                "id": str(account.id),
                "email": account.email,
                "created_at": account.created_at.isoformat(),
                "is_you": admin.auth_type == "local" and account.id == admin.id,
                "ready": _works(account),
                "has_passkey": account.id in with_passkey,
            }
            for account in accounts
        ],
    }


@router.post("/accounts", status_code=status.HTTP_201_CREATED)
async def add_account(
    body: AdminAccountCreateRequest, request: Request,
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    await step_up.require_elevated(request, db, admin)
    taken = HTTPException(status.HTTP_409_CONFLICT, "there's already a platform admin with this email address")
    if await get_platform_admin_by_email(db, body.email) is not None:
        raise taken
    # Nobody knows this password: the link sets the real one.
    account = PlatformAdmin(email=body.email.lower(), password_hash=await hash_password_async(secrets.token_urlsafe(32)))
    db.add(account)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise taken from exc
    link = await _setup_link(db, account)
    await _log_admin_sign_in(db, request, SignInResult.account_change, account.email, "admin_added", admin.email)
    await db.commit()
    return {"email": account.email, "setup_link": link}


@router.post("/accounts/{account_id}/reset")
async def reset_account(
    account_id: uuid.UUID, request: Request,
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Clears password, 2FA and passkeys; the link starts over."""
    await step_up.require_elevated(request, db, admin)
    account, _ = await _other_account(db, admin, account_id)
    account.password_hash = await hash_password_async(secrets.token_urlsafe(32))
    account.otp_secret = None
    account.otp_enrolled_at = None
    for model in (PlatformAdminRecoveryCode, PlatformAdminMfaPendingChallenge):
        await db.execute(delete(model).where(model.platform_admin_id == account.id))
    await passkeys.remove_all(db, account)
    await session_manager.revoke_platform_admin_sessions(db, account.id)
    link = await _setup_link(db, account)
    await _log_admin_sign_in(db, request, SignInResult.account_change, account.email, "admin_reset", admin.email)
    await db.commit()
    return {"email": account.email, "setup_link": link}


@router.delete("/accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_account(
    account_id: uuid.UUID, request: Request,
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    await step_up.require_elevated(request, db, admin)
    account, accounts = await _other_account(db, admin, account_id)
    if not any(_works(other) for other in accounts if other.id != account.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "this is the last platform admin who can sign in: add another one first")
    email = account.email
    await db.delete(account)
    await _log_admin_sign_in(db, request, SignInResult.account_change, email, "admin_removed", admin.email)
    await db.commit()


@router.post("/set-password", dependencies=[Depends(rate_limiter(login_limiter))])
async def set_password(body: AdminSetPasswordRequest, request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    """The setup link. Continues with setting up 2FA."""
    invalid = HTTPException(status.HTTP_400_BAD_REQUEST, "this link is invalid or has expired")
    token = (
        await db.execute(
            select(PlatformAdminSetupToken).where(
                PlatformAdminSetupToken.token_hash == hash_token(body.token),
                PlatformAdminSetupToken.used_at.is_(None),
                PlatformAdminSetupToken.expires_at > datetime.now(timezone.utc),
            )
        )
    ).scalar_one_or_none()
    account = await db.get(PlatformAdmin, token.platform_admin_id) if token else None
    if account is None or not account.is_active:
        raise invalid
    if len(body.new_password) < 12:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "password must be at least 12 characters")
    password_hash = await hash_password_async(body.new_password)
    if not await single_use.claim_unused(db, PlatformAdminSetupToken, token.id):
        raise invalid
    account.password_hash = password_hash
    response = JSONResponse({"needs_enrollment": account.otp_enrolled_at is None})
    await _set_admin_mfa_pending(db, response, account.id)
    await set_platform_admin_context(db, is_admin=True)
    await _log_admin_sign_in(db, request, SignInResult.account_change, account.email, "password_changed")
    await db.commit()
    return response
