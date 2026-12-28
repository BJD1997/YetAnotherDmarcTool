import secrets
from urllib.parse import urlencode
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_org_context, set_platform_admin_context
from app.db.session import get_db
from app.middleware.tenant_context import get_current_user, user_needs_passkey
from app.models.enums import AuthMethod, OrganizationStatus, SignInResult, UserStatus
from app.models.mfa_pending_challenge import MfaPendingChallenge
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.password_setup_token import PasswordSetupToken
from app.models.user import User
from app.models.user_recovery_code import UserRecoveryCode
from app.repositories.auth import (
    get_local_user_by_email,
    get_mfa_pending_challenge,
    get_organization_by_entra_tenant_id,
    get_password_setup_token,
    get_unused_recovery_code,
)
from app.repositories.organizations import get_organization
from app.schemas.auth import (
    ChangePasswordRequest,
    EnrollOtpConfirmRequest,
    LocalLoginRequest,
    MfaResetConfirmRequest,
    MfaResetStartRequest,
    SetPasswordRequest,
    VerifyOtpRequest,
)
from app.services import msp
from app.services.auth import account_reset, entra_oidc, known_browser, oauth_cookies, passkeys, pkce, session_manager, single_use, totp
from app.services.auth.password import dummy_verify_async, hash_password_async, verify_password_async
from app.services.auth.rate_limit import (
    check_account_otp,
    enforce_password_account,
    login_limiter,
    otp_limiter,
    rate_limiter,
    sign_in_lookup_limiter,
)
from app.services.auth.session_manager import cookie_kwargs
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event
from app.services.auth.sign_in_flow import complete_sign_in, session_redirect
from app.services.auth.tokens import hash_token, new_opaque_token

router = APIRouter(prefix="/auth", tags=["auth"])

_OAUTH_STATE_COOKIE = "oauth_state"
_OAUTH_VERIFIER_COOKIE = "oauth_verifier"
_OAUTH_NONCE_COOKIE = "oauth_nonce"
_MFA_PENDING_COOKIE = settings.mfa_pending_cookie_name


@router.get("/config")
async def auth_config(db: AsyncSession = Depends(get_db)) -> dict:
    """Unauthenticated — the login page calls this before a user exists to
    decide which sign-in options to show. company_sign_in_enabled: some
    organization has a provider that works here, so asking for a work
    email address makes sense."""
    has_provider = [Organization.oidc_issuer.is_not(None)]
    if settings.google_sso_client_id:
        has_provider.append(Organization.google_workspace_domain.is_not(None))
    if settings.entra_sso_client_id:
        has_provider.append(Organization.entra_tenant_id.is_not(None))
    company = (
        await db.execute(
            select(Organization.id)
            .where(Organization.status == OrganizationStatus.active, or_(*has_provider))
            .limit(1)
        )
    ).first()
    return {
        "entra_sso_enabled": bool(settings.entra_sso_client_id),
        "google_sso_enabled": bool(settings.google_sso_client_id),
        "company_sign_in_enabled": company is not None,
        "passkeys_enabled": passkeys.available(),
    }


@router.get("/login", dependencies=[Depends(rate_limiter(sign_in_lookup_limiter))])
async def login(login_hint: str | None = Query(default=None, max_length=320)) -> RedirectResponse:
    if not settings.entra_sso_client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND)

    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier = pkce.generate_verifier()
    challenge = pkce.derive_challenge(verifier)

    auth_url = entra_oidc.build_authorization_url(
        state=state, nonce=nonce, code_challenge=challenge, redirect_uri=settings.entra_sso_redirect_uri,
        login_hint=login_hint,
    )
    response = RedirectResponse(auth_url, status_code=302)
    short_lived = {**cookie_kwargs(), "max_age": 600}
    response.set_cookie(_OAUTH_STATE_COOKIE, state, **short_lived)
    response.set_cookie(_OAUTH_VERIFIER_COOKIE, verifier, **short_lived)
    response.set_cookie(_OAUTH_NONCE_COOKIE, nonce, **short_lived)
    # A real sign-in, not a leftover Settings test.
    response.set_cookie(oauth_cookies.MODE, "sign_in", **short_lived)
    response.delete_cookie(oauth_cookies.ORG, path="/")
    return response


@router.get("/callback", dependencies=[Depends(rate_limiter(sign_in_lookup_limiter))])
async def callback(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    # Same as /login: nothing below runs on a server without Microsoft sign-in.
    if not settings.entra_sso_client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if request.cookies.get(oauth_cookies.MODE) == "test":
        # Settings → Sign-in testing Microsoft before saving it.
        from app.routers.sign_in_settings import finish_test

        cookies = oauth_cookies.read(request)
        if cookies is not None and cookies.org_id:
            return await finish_test(request, db, cookies)
    ip_address, user_agent = client_network_info(request)

    code = request.query_params.get("code")
    state = request.query_params.get("state")
    cookie_state = request.cookies.get(_OAUTH_STATE_COOKIE)
    verifier = request.cookies.get(_OAUTH_VERIFIER_COOKIE)
    nonce = request.cookies.get(_OAUTH_NONCE_COOKIE)
    state_matches = bool(state and cookie_state and secrets.compare_digest(state, cookie_state))

    # Microsoft's error answer only counts for a sign-in this browser started.
    if state_matches and request.query_params.get("error"):
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.entra,
            failure_reason="entra_error", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        return RedirectResponse(f"/login?{urlencode({'error': request.query_params['error'][:100]})}", status_code=302)

    if not code or not state_matches or not verifier or not nonce:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.entra,
            failure_reason="invalid_state", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        return RedirectResponse("/login?error=invalid_state", status_code=302)

    try:
        tokens = await entra_oidc.exchange_code_for_tokens(
            code=code, code_verifier=verifier, redirect_uri=settings.entra_sso_redirect_uri
        )
        claims = await entra_oidc.validate_id_token(tokens["id_token"])
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise entra_oidc.TokenValidationError("id_token nonce doesn't match this sign-in")
    except (entra_oidc.TokenValidationError, KeyError, httpx.HTTPError):
        # HTTPError: Microsoft rejected the code exchange (expired/already
        # used, e.g. the user pressed Back mid-login) or was unreachable.
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.entra,
            failure_reason="token_invalid", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        return RedirectResponse("/login?error=token_invalid", status_code=302)

    tenant_id = claims["tid"]
    object_id = claims["oid"]
    email = claims.get("preferred_username") or claims.get("email") or ""
    display_name = claims.get("name")

    org = await get_organization_by_entra_tenant_id(db, tenant_id)
    if org is None:
        # Deliberate: orgs are provisioned by a platform admin ahead of time,
        # never auto-created just because some Entra tenant signed in.
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.entra,
            attempted_email=email, failure_reason="organization_not_provisioned",
            ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        return RedirectResponse("/login?error=organization_not_provisioned", status_code=302)

    outcome = await complete_sign_in(
        db, org=org, method=AuthMethod.entra, subject=object_id, email=email, display_name=display_name,
        ip_address=ip_address, user_agent=user_agent,
    )
    return session_redirect(outcome, clear_cookies=(_OAUTH_STATE_COOKIE, _OAUTH_VERIFIER_COOKIE, _OAUTH_NONCE_COOKIE))


@router.post("/logout")
async def logout(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if raw_token:
        session = await session_manager.get_active_user_session(db, raw_token)
        if session is not None:
            if session.visit_id is not None:
                await set_org_context(db, session.visit_organization_id)
                await db.execute(
                    update(MspVisit)
                    .where(MspVisit.id == session.visit_id, MspVisit.ended_at.is_(None))
                    .values(ended_at=datetime.now(timezone.utc))
                )
            session_manager.revoke_session(session)
            await db.commit()
    response = Response(status_code=204)
    response.delete_cookie(settings.session_cookie_name, path="/")
    return response


@router.get("/me")
async def me(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    org = await get_organization(db, user.organization_id)
    visiting = isinstance(user, msp.Visitor)
    return {
        # Set during a visit to a customer's organization.
        "visiting": {"name": org.name, "role": user.msp_role} if visiting else None,
        "msp_role": user.msp_role if visiting else msp.role_of(user, org),
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role.value,
        "auth_method": user.auth_method.value,
        "is_break_glass": user.is_break_glass,
        "organization_id": str(user.organization_id),
        "needs_passkey": not visiting and await user_needs_passkey(db, user, org),
    }


# ---------- Local email+password+TOTP login ----------
# For organizations with no entra_tenant_id set — otherwise their users
# would simply be locked out, since the Entra callback above only ever
# matches an org by tid claim. Two-step: password proves identity and
# opens a short-lived "pending" window (the same one both a returning
# user's OTP check and a brand-new user's OTP enrollment read from —
# mandatory TOTP either way, so a leaked password alone never reaches a
# real session), then either verify-otp or enroll-otp/confirm issues one.


async def _set_mfa_pending(db: AsyncSession, response: Response, user_id) -> None:
    raw_token, token_hash = new_opaque_token()
    now = datetime.now(timezone.utc)
    db.add(
        MfaPendingChallenge(
            user_id=user_id,
            token_hash=token_hash,
            created_at=now,
            expires_at=now + timedelta(minutes=settings.mfa_pending_timeout_minutes),
        )
    )
    short_lived = {**cookie_kwargs(), "max_age": settings.mfa_pending_timeout_minutes * 60}
    response.set_cookie(_MFA_PENDING_COOKIE, raw_token, **short_lived)


async def _lookup_across_orgs(db: AsyncSession, lookup):
    """Finds the user behind a sign-in step before their organization is
    known: the one place sign-in needs to read across organizations. The
    bypass is switched off again straight after, and the rest of the
    request runs in that user's own organization, so a bug further on
    can't reach other organizations' data."""
    await set_platform_admin_context(db, is_admin=True)
    try:
        user = await lookup()
    finally:
        await set_platform_admin_context(db, is_admin=False)
    if user is not None:
        await set_org_context(db, user.organization_id)
    return user


async def _get_pending_user(request: Request, db: AsyncSession) -> tuple[User, MfaPendingChallenge]:
    raw_token = request.cookies.get(_MFA_PENDING_COOKIE)
    if not raw_token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no pending login")
    token_hash = hash_token(raw_token)
    challenge = await get_mfa_pending_challenge(db, token_hash)
    if challenge is None or challenge.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "pending login expired — sign in again")
    # users is RLS-protected and there's no org context yet at this point in
    # the flow (that's precisely what this lookup is working out) — same
    # bypass the Entra callback effectively sidesteps by resolving org
    # first; here there's no org to resolve to ahead of time, so this reads
    # across all orgs the same way the worker's cross-org sweeps do.
    user = await _lookup_across_orgs(db, lambda: db.get(User, challenge.user_id))
    if user is None or user.status != UserStatus.active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no pending login")
    if not account_reset.password_sign_in_allowed(user, await get_organization(db, user.organization_id)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no pending login")
    return user, challenge


@router.post("/local-login", dependencies=[Depends(rate_limiter(login_limiter))])
async def local_login(body: LocalLoginRequest, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    await enforce_password_account(known_browser.limiter_key(request, known_browser.account_key(body.email)))
    ip_address, user_agent = client_network_info(request)
    user = await _lookup_across_orgs(db, lambda: get_local_user_by_email(db, body.email))
    if user is None:
        # Spend the same Argon2 cost as a real verify so response timing
        # doesn't reveal whether this email exists (user enumeration).
        await dummy_verify_async()
        # No user matched at all — nothing to attribute this to beyond the
        # attempted email itself, so organization_id stays unset.
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            attempted_email=body.email, failure_reason="invalid_credentials",
            ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong email or password.")

    password_ok = user.password_hash is not None and await verify_password_async(body.password, user.password_hash)
    if user.password_hash is None:
        # No local password set yet — still burn a verify so this branch is
        # indistinguishable, timing-wise, from a wrong password for an
        # enrolled user (the status check below short-circuits otherwise).
        await dummy_verify_async()
    if user.status == UserStatus.active and not account_reset.password_sign_in_allowed(
        user, await get_organization(db, user.organization_id)
    ):
        password_ok = False
    if not password_ok or user.status != UserStatus.active:
        # Same generic 401 as the "no user" case above — deliberately not
        # distinguishing the response, only the logged detail, to avoid
        # user enumeration.
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=body.email,
            failure_reason="invalid_credentials", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong email or password.")

    org = await get_organization(db, user.organization_id)
    if org is None or org.status == OrganizationStatus.suspended:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=body.email,
            failure_reason="organization_suspended", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "organization access suspended")

    # A published public demo login has no meaningful TOTP secret to keep
    # private in the first place — go straight to a real session instead of
    # the normal MFA-pending/enroll-otp dance, which would otherwise mean
    # publishing a rotating 6-digit code alongside the password (or forcing
    # every visitor through their own enrollment just to look around).
    if org.is_demo_read_only:
        _, raw_session_token = await session_manager.create_user_session(
            db,
            user_id=user.id,
            organization_id=user.organization_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        user.last_login_at = datetime.now(timezone.utc)
        await record_sign_in_event(
            db, result=SignInResult.success, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=body.email,
            ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        response = Response(status_code=204)
        response.set_cookie(
            settings.session_cookie_name,
            raw_session_token,
            max_age=settings.session_idle_timeout_hours * 3600,
            **cookie_kwargs(),
        )
        return response

    response = JSONResponse({"needs_enrollment": user.otp_enrolled_at is None})
    await _set_mfa_pending(db, response, user.id)
    await db.commit()
    return response


@router.post("/verify-otp", dependencies=[Depends(rate_limiter(otp_limiter))])
async def verify_otp(body: VerifyOtpRequest, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    ip_address, user_agent = client_network_info(request)
    try:
        user, challenge = await _get_pending_user(request, db)
    except HTTPException:
        # Covers all 3 of _get_pending_user's internal raise points (missing
        # cookie, expired challenge, gone/inactive user) as one bucket —
        # equally unattributable to a specific org/user.
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            failure_reason="no_pending_challenge", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise

    if user.otp_enrolled_at is None:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="totp_not_enrolled", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "TOTP not enrolled yet")

    allowed, retry_after = await check_account_otp(f"user:{user.id}")
    if not allowed:
        # Too many code guesses on this account, from however many IPs:
        # end the pending login so the password has to be proven again.
        await account_reset.cancel_pending_logins(db, user)
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="too_many_code_attempts", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many attempts — please wait and sign in again",
            headers={"Retry-After": str(retry_after)},
        )

    code = body.code.strip()
    # A code can be phished, so it doesn't stand in for a required passkey.
    org = await get_organization(db, user.organization_id)
    passkey_only = org is not None and org.require_passkey and passkeys.available() and await passkeys.has_passkey(db, user)
    step = None if passkey_only else totp.accept_code(user.otp_secret, code, user.otp_last_used_step)
    if step is not None:
        accepted = await single_use.claim_totp_step(db, User, user.id, step)
    else:
        code_hash = totp.hash_recovery_code_for_lookup(code)
        recovery = await get_unused_recovery_code(db, user.id, code_hash)
        accepted = recovery is not None and await single_use.claim_unused(db, UserRecoveryCode, recovery.id)
    if not accepted:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="invalid_totp_or_recovery_code", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "sign in with your passkey, or use a recovery code" if passkey_only else "invalid code"
        )

    _, raw_session_token = await session_manager.create_user_session(
        db,
        user_id=user.id,
        organization_id=user.organization_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    user.last_login_at = datetime.now(timezone.utc)
    await record_sign_in_event(
        db, result=SignInResult.success, auth_method=AuthMethod.local,
        organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
        ip_address=ip_address, user_agent=user_agent,
    )
    await db.delete(challenge)
    await db.commit()

    response = Response(status_code=204)
    response.delete_cookie(_MFA_PENDING_COOKIE, path="/")
    known_browser.remember(response, known_browser.account_key(user.email))
    response.set_cookie(
        settings.session_cookie_name,
        raw_session_token,
        max_age=settings.session_idle_timeout_hours * 3600,
        **cookie_kwargs(),
    )
    return response


@router.post("/set-password", dependencies=[Depends(rate_limiter(login_limiter))])
async def set_password(body: SetPasswordRequest, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    token_hash = hash_token(body.token)
    setup_token = await get_password_setup_token(db, token_hash)
    now = datetime.now(timezone.utc)
    if setup_token is None or setup_token.used_at is not None or setup_token.expires_at <= now:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this link is invalid or has expired")

    # See _get_pending_user's comment — same pre-org-context bypass, needed
    # here because users is RLS-protected and this endpoint doesn't know
    # the org until after this lookup.
    user = await _lookup_across_orgs(db, lambda: db.get(User, setup_token.user_id))
    if user is None or user.status != UserStatus.active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this link is invalid or has expired")
    if not account_reset.password_sign_in_allowed(user, await get_organization(db, user.organization_id)):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "your organization signs in through its provider: sign in there instead"
        )
    if len(body.new_password) < 12:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "password must be at least 12 characters")
    if not await single_use.claim_unused(db, PasswordSetupToken, setup_token.id):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this link is invalid or has expired")

    user.password_hash = await hash_password_async(body.new_password)

    # An admin password reset leaves MFA in place, so that user signs in
    # with their existing authenticator rather than enrolling a new one.
    response = JSONResponse({"needs_enrollment": user.otp_enrolled_at is None})
    await _set_mfa_pending(db, response, user.id)
    await db.commit()
    return response


_ALREADY_ENROLLED = "two-factor authentication is already set up — sign in with your authenticator code"


@router.post("/enroll-otp", dependencies=[Depends(rate_limiter(otp_limiter))])
async def enroll_otp(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    user, _challenge = await _get_pending_user(request, db)
    if user.otp_enrolled_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, _ALREADY_ENROLLED)
    secret = totp.generate_secret()
    uri = totp.provisioning_uri(secret, user.email)
    return {"secret": secret, "qr_code_data_uri": totp.qr_code_data_uri(uri)}


@router.post("/enroll-otp/confirm", dependencies=[Depends(rate_limiter(otp_limiter))])
async def enroll_otp_confirm(
    body: EnrollOtpConfirmRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> JSONResponse:
    ip_address, user_agent = client_network_info(request)
    try:
        user, challenge = await _get_pending_user(request, db)
    except HTTPException:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            failure_reason="no_pending_challenge", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise

    # A pending challenge only proves the password. Enrollment is trust-on-
    # first-use, so once a second factor exists, letting this endpoint
    # replace it would let a password alone mint a session.
    if user.otp_enrolled_at is not None:
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="totp_already_enrolled", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, _ALREADY_ENROLLED)

    if not totp.verify_code(body.secret, body.code):
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="invalid_totp_enrollment_code", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "code didn't match — check your authenticator app and try again")

    now = datetime.now(timezone.utc)
    user.otp_secret = body.secret
    user.otp_enrolled_at = now
    user.otp_last_used_step = totp.current_step(body.secret)

    codes = totp.generate_recovery_codes()
    for plaintext, code_hash in codes:
        db.add(UserRecoveryCode(user_id=user.id, code_hash=code_hash, created_at=now))

    _, raw_session_token = await session_manager.create_user_session(
        db,
        user_id=user.id,
        organization_id=user.organization_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    user.last_login_at = now
    await record_sign_in_event(
        db, result=SignInResult.success, auth_method=AuthMethod.local,
        organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
        ip_address=ip_address, user_agent=user_agent,
    )
    await db.delete(challenge)
    await db.commit()

    response = JSONResponse({"recovery_codes": [plaintext for plaintext, _hash in codes]})
    response.delete_cookie(_MFA_PENDING_COOKIE, path="/")
    known_browser.remember(response, known_browser.account_key(user.email))
    response.set_cookie(
        settings.session_cookie_name,
        raw_session_token,
        max_age=settings.session_idle_timeout_hours * 3600,
        **cookie_kwargs(),
    )
    return response


# ---------- Self-service account management (local-auth users) ----------
# Entra users' password and MFA live in Microsoft Entra, not here. Every
# change re-checks the current password so a hijacked session alone can't
# lock the real owner out, and signs out every other session.

_SSO_MANAGED = "your password and two-factor authentication are managed by your organization's sign-in provider"


async def _require_current_password(
    db: AsyncSession, request: Request, user: User, password: str
) -> None:
    if user.auth_method != AuthMethod.local:
        raise HTTPException(status.HTTP_409_CONFLICT, _SSO_MANAGED)
    if user.password_hash is None or not await verify_password_async(password, user.password_hash):
        ip_address, user_agent = client_network_info(request)
        await record_sign_in_event(
            db, result=SignInResult.failure, auth_method=AuthMethod.local,
            organization_id=user.organization_id, user_id=user.id, attempted_email=user.email,
            failure_reason="invalid_current_password", ip_address=ip_address, user_agent=user_agent,
        )
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "current password is incorrect")


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limiter(login_limiter))],
)
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> None:
    await _require_current_password(db, request, user, body.current_password)
    user.password_hash = await hash_password_async(body.new_password)
    await session_manager.revoke_user_sessions(
        db, user.id, keep_raw_token=request.cookies.get(settings.session_cookie_name)
    )
    await account_reset.cancel_pending_logins(db, user)
    await account_reset.log_account_change(db, request, user, "password_changed")
    await db.commit()


@router.post("/mfa/reset/start", dependencies=[Depends(rate_limiter(login_limiter))])
async def mfa_reset_start(
    body: MfaResetStartRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Hands out a fresh secret to scan; nothing changes until /confirm
    proves the new authenticator works."""
    await _require_current_password(db, request, user, body.current_password)
    secret = totp.generate_secret()
    uri = totp.provisioning_uri(secret, user.email)
    return {"secret": secret, "qr_code_data_uri": totp.qr_code_data_uri(uri)}


@router.post("/mfa/reset/confirm", dependencies=[Depends(rate_limiter(otp_limiter))])
async def mfa_reset_confirm(
    body: MfaResetConfirmRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    await _require_current_password(db, request, user, body.current_password)
    if not totp.verify_code(body.secret, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "code didn't match — check your authenticator app and try again")

    user.otp_secret = body.secret
    user.otp_enrolled_at = datetime.now(timezone.utc)
    user.otp_last_used_step = totp.current_step(body.secret)
    recovery_codes = await account_reset.replace_recovery_codes(db, user)
    await session_manager.revoke_user_sessions(
        db, user.id, keep_raw_token=request.cookies.get(settings.session_cookie_name)
    )
    await account_reset.cancel_pending_logins(db, user)
    await account_reset.log_account_change(db, request, user, "authenticator_replaced")
    await db.commit()
    return {"recovery_codes": recovery_codes}
