import html
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_platform_admin_context
from app.db.session import get_db
from app.middleware.tenant_context import (
    AdminPrincipal,
    admin_needs_passkey,
    admin_sign_in_candidates,
    get_current_platform_admin,
    get_current_platform_admin_local,
)
from app.models.enums import AuthMethod, ConsentStatus, JobStatus, JobType, OrganizationStatus, SignInResult, UserRole, UserStatus
from app.models.mailbox_connection import MailboxConnection
from app.models.organization import Organization
from app.models.platform_admin import PlatformAdmin
from app.models.platform_admin_mfa_pending_challenge import PlatformAdminMfaPendingChallenge
from app.models.platform_admin_recovery_code import PlatformAdminRecoveryCode
from app.models.user import DISABLED_BY_SWITCH, User
from app.repositories.auth import get_organization_by_google_domain, get_organization_by_slug
from app.repositories.domains import list_hosted_domain_names_for_org
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.organizations import get_organization
from app.repositories.protection import live_to_shadow
from app.repositories.platform_admin import (
    dns_sweep_seconds_since,
    get_admin_mfa_pending_challenge,
    get_platform_admin_by_email,
    get_unused_admin_recovery_code,
    job_runs_summary_stats,
    list_all_organization_names,
    list_all_organizations,
    list_job_runs,
    org_aggregates,
    org_summary_stats,
)
from app.repositories.sign_in_events import list_platform_admin_sign_in_events
from app.repositories.users import count_org_admins, get_break_glass_user, get_user_in_org, list_users_for_org
from app.schemas.platform_admin import (
    AdminEnrollOtpConfirmRequest,
    AdminLoginRequest,
    AdminSessionChoiceRequest,
    AdminVerifyOtpRequest,
    ChangePasswordRequest,
    LocalUserCreateRequest,
    MailboxConsentRequest,
    OrganizationCreateRequest,
    OrganizationUpdateRequest,
)
from app.services import msp
from app.services.auth import account_reset, known_browser, oidc, passkeys, session_manager, single_use, totp
from app.services.auth.sign_in_flow import unlink_oidc_accounts
from app.services.auth.account_removal import removal_blocker
from app.services.auth.rate_limit import (
    check_account_otp,
    enforce_password_account,
    login_limiter,
    otp_limiter,
    rate_limiter,
)
from app.services.auth.entra_links import entra_consent_urls
from app.services.auth.password import dummy_verify_async, hash_password_async, verify_password_async
from app.services.auth.session_manager import cookie_kwargs
from app.services.auth.sign_in_log import client_network_info, record_sign_in_event
from app.routers.sign_in_events import sign_in_event_out
from app.services.auth.tokens import hash_token, new_opaque_token
from app.services.dns_checks.sweep_stats import DEFAULT_SWEEP_BUDGET_MINUTES
from app.services.domain_setup import domain_limits
from app.services.cloudflare.dns_provisioner import release_authorization_records

router = APIRouter(prefix="/admin", tags=["platform-admin"])

_ADMIN_MFA_PENDING_COOKIE = settings.platform_admin_mfa_pending_cookie_name


async def _mailbox_out(db: AsyncSession, org_id: uuid.UUID) -> dict | None:
    connection = await get_org_mailbox_connection(db, org_id)
    if connection is None:
        return None
    return {
        "id": str(connection.id),
        "kind": connection.kind.value,
        "mailbox_address": connection.mailbox_address,
        "consent_status": connection.consent_status.value,
        "consent_granted_at": connection.consent_granted_at.isoformat() if connection.consent_granted_at else None,
        "last_sync_at": connection.last_sync_at.isoformat() if connection.last_sync_at else None,
        "last_sync_status": connection.last_sync_status.value if connection.last_sync_status else None,
        "last_sync_error": connection.last_sync_error,
    }


async def _org_out(db: AsyncSession, org: Organization, aggregates: dict | None = None) -> dict:
    agg = aggregates if aggregates is not None else (await org_aggregates(db, [org.id])).get(
        org.id, {"domain_count": 0, "job_error_count_7d": 0, "last_report_at": None}
    )
    return {
        "id": str(org.id),
        "name": org.name,
        "entra_tenant_id": str(org.entra_tenant_id) if org.entra_tenant_id else None,
        "sign_in_provider": org.sign_in_provider,
        "slug": org.slug,
        "google_workspace_domain": org.google_workspace_domain,
        "oidc_issuer": org.oidc_issuer,
        "oidc_client_id": org.oidc_client_id,
        "oidc_secret_set": bool(org.oidc_client_secret),
        "status": org.status.value,
        "is_operator": org.is_operator,
        "dns_changes_enabled": org.dns_changes_enabled,
        "verification_off_until": msp.verification_off_until(org),
        "expected_admin_email": org.expected_admin_email,
        "has_org_admin": await count_org_admins(db, org.id) > 0,
        "has_break_glass": await get_break_glass_user(db, org.id) is not None,
        "created_at": org.created_at.isoformat(),
        "mailbox_connection": await _mailbox_out(db, org.id),
        "entra_consent_urls": entra_consent_urls(org),
        "domain_count": agg["domain_count"],
        "job_error_count_7d": agg["job_error_count_7d"],
        "last_report_at": agg["last_report_at"],
        "limits": _limits_out(org),
        "dns_sweep_stats": org.dns_sweep_stats,
        "verify_sweep_stats": org.verify_sweep_stats,
    }


def _limits_out(org: Organization) -> dict:
    """Set values (None: the default) and what applies."""
    max_domains, max_pending = domain_limits(org)
    return {
        "max_domains": org.max_domains,
        "max_pending_domains": org.max_pending_domains,
        "sweep_budget_minutes": org.sweep_budget_minutes,
        "effective": {
            "max_domains": max_domains,
            "max_pending_domains": max_pending,
            "sweep_budget_minutes": org.sweep_budget_minutes or DEFAULT_SWEEP_BUDGET_MINUTES,
        },
    }


_CONSENT_PAGE_STYLE = """
  <style>
    :root { color-scheme: light dark; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; display: flex;
           align-items: center; justify-content: center; min-height: 100vh; margin: 0;
           background: #f7f7f5; color: #1a1a1a; }
    @media (prefers-color-scheme: dark) { body { background: #17181c; color: #e8e8e6; } }
    .card { max-width: 26rem; padding: 2rem; border-radius: 0.75rem; border: 1px solid rgba(127,127,127,0.25);
            text-align: center; }
    h1 { font-size: 1.15rem; margin: 0 0 0.6rem; }
    p { font-size: 0.92rem; line-height: 1.5; color: rgba(127,127,127,1); margin: 0; }
    .mark { display: inline-flex; align-items: center; justify-content: center; width: 2.2rem; height: 2.2rem;
            border-radius: 0.5rem; background: #2563eb; color: white; font-weight: 700; margin-bottom: 0.75rem; }
  </style>
"""


@router.get("/entra/consent-callback")
async def entra_consent_callback(request: Request) -> HTMLResponse:
    """Landing page for the admin-consent redirect Microsoft sends the
    tenant's Global Admin back to after granting (or denying) the
    mail-access app's permissions — see entra_links.mail_access_consent_url,
    which MailboxConnectionSection.tsx opens in a new tab. Was previously
    just a dead URL with no route at all: the SPA's catch-all served
    index.html, but no client-side route matched it either, so it rendered
    a blank page. This intentionally does no DB writes — consent_status is
    self-attested when the org admin sets the mailbox address (see
    set_mailbox_connection's docstring), not derived from this redirect,
    and whoever lands here (often a Global Admin, not necessarily someone
    with a dashboard login at all) has nothing to authenticate as anyway."""
    # Without the mail app there's no consent link that leads here.
    if not settings.entra_mail_client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    error = request.query_params.get("error")
    if error:
        # error/error_description are attacker-controllable query params
        # (anyone can craft this URL) — must be escaped before landing in
        # raw HTML, not trusted just because they usually come from Entra.
        error = html.escape(error)
        description = html.escape(request.query_params.get("error_description") or "No further details were provided.")
        body = f"""<!doctype html><html><head><meta charset="utf-8">
        <title>Mail access — YetAnotherDmarcTool</title>{_CONSENT_PAGE_STYLE}</head>
        <body><div class="card"><div class="mark">Y</div>
        <h1>Consent wasn't granted</h1>
        <p>{error}: {description}</p>
        <p style="margin-top:0.75rem">You can close this tab and try again from the dashboard.</p>
        </div></body></html>"""
    else:
        body = """<!doctype html><html><head><meta charset="utf-8">
        <title>Mail access granted — YetAnotherDmarcTool</title>""" + _CONSENT_PAGE_STYLE + """</head>
        <body><div class="card"><div class="mark">Y</div>
        <h1>Mail access granted</h1>
        <p>You can close this tab and return to the dashboard.</p>
        </div></body></html>"""
    return HTMLResponse(body)


async def _set_admin_mfa_pending(db: AsyncSession, response: Response, platform_admin_id: uuid.UUID) -> None:
    raw_token, token_hash = new_opaque_token()
    now = datetime.now(timezone.utc)
    db.add(
        PlatformAdminMfaPendingChallenge(
            platform_admin_id=platform_admin_id,
            token_hash=token_hash,
            created_at=now,
            expires_at=now + timedelta(minutes=settings.mfa_pending_timeout_minutes),
        )
    )
    short_lived = {**cookie_kwargs(), "max_age": settings.mfa_pending_timeout_minutes * 60}
    response.set_cookie(_ADMIN_MFA_PENDING_COOKIE, raw_token, **short_lived)


async def _log_admin_sign_in(
    db: AsyncSession, request: Request, result: SignInResult, email: str | None, reason: str | None = None,
    actor_email: str | None = None,
) -> None:
    """Break-glass sign-ins and account changes go in the sign-in log with no
    organization attached — visible in the admin console, never to an org."""
    ip_address, user_agent = client_network_info(request)
    await record_sign_in_event(
        db, result=result, auth_method=AuthMethod.platform_admin, attempted_email=email,
        failure_reason=reason, actor_email=actor_email, ip_address=ip_address, user_agent=user_agent,
    )


def _forget_admin_choice(response: Response) -> None:
    # Same attributes it was set with (cookie_kwargs), so every browser
    # treats this as the same cookie and drops it.
    kwargs = cookie_kwargs()
    response.delete_cookie(
        settings.platform_admin_choice_cookie_name,
        path=kwargs["path"], secure=kwargs["secure"], httponly=kwargs["httponly"], samesite=kwargs["samesite"],
    )


def _set_admin_session_cookies(response: Response, raw_token: str, email: str) -> None:
    """Signing in to the break-glass account is an explicit choice to use it,
    so record that too — no "which sign-in?" prompt straight after logging in
    when the browser also holds an operator org session."""
    max_age = session_manager.admin_cookie_max_age()
    response.set_cookie(settings.platform_admin_session_cookie_name, raw_token, max_age=max_age, **cookie_kwargs())
    response.set_cookie(settings.platform_admin_choice_cookie_name, "local", max_age=max_age, **cookie_kwargs())
    known_browser.remember(response, known_browser.account_key(email, admin=True))


async def _get_pending_admin(request: Request, db: AsyncSession) -> tuple[PlatformAdmin, PlatformAdminMfaPendingChallenge]:
    raw_token = request.cookies.get(_ADMIN_MFA_PENDING_COOKIE)
    if not raw_token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no pending login")
    token_hash = hash_token(raw_token)
    challenge = await get_admin_mfa_pending_challenge(db, token_hash)
    if challenge is None or challenge.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "pending login expired — sign in again")
    # platform_admins carries no RLS (see the model's own docstring), so no
    # context-setting is needed before this lookup, unlike auth.py's
    # equivalent for the RLS-protected users table.
    admin = await db.get(PlatformAdmin, challenge.platform_admin_id)
    if admin is None or not admin.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no pending login")
    return admin, challenge


@router.post("/login", dependencies=[Depends(rate_limiter(login_limiter))])
async def admin_login(body: AdminLoginRequest, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    await enforce_password_account(
        known_browser.limiter_key(request, known_browser.account_key(body.email, admin=True))
    )
    admin = await get_platform_admin_by_email(db, body.email)
    password_ok = admin is not None and await verify_password_async(body.password, admin.password_hash)
    if admin is None:
        # Constant-work verify so a missing admin email isn't faster to
        # reject than an existing one (user enumeration).
        await dummy_verify_async()
    if not password_ok or not admin.is_active:
        await _log_admin_sign_in(db, request, SignInResult.failure, body.email, "invalid_credentials")
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong email or password.")

    response = JSONResponse({"needs_enrollment": admin.otp_enrolled_at is None})
    await _set_admin_mfa_pending(db, response, admin.id)
    await db.commit()
    return response


@router.post("/verify-otp", dependencies=[Depends(rate_limiter(otp_limiter))])
async def admin_verify_otp(body: AdminVerifyOtpRequest, request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    admin, challenge = await _get_pending_admin(request, db)

    if admin.otp_enrolled_at is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "TOTP not enrolled yet")

    allowed, retry_after = await check_account_otp(f"admin:{admin.id}")
    if not allowed:
        # Too many code guesses on this account, from however many IPs:
        # end the pending login so the password has to be proven again.
        await db.delete(challenge)
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email, "too_many_code_attempts")
        await db.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many attempts — please wait and sign in again",
            headers={"Retry-After": str(retry_after)},
        )

    code = body.code.strip()
    # A code can be phished, so it doesn't stand in for a required passkey.
    passkey_only = settings.require_admin_passkey and passkeys.available() and await passkeys.has_passkey(db, admin)
    step = None if passkey_only else totp.accept_code(admin.otp_secret, code, admin.otp_last_used_step)
    if step is not None:
        accepted = await single_use.claim_totp_step(db, PlatformAdmin, admin.id, step)
    else:
        code_hash = totp.hash_recovery_code_for_lookup(code)
        recovery = await get_unused_admin_recovery_code(db, admin.id, code_hash)
        accepted = recovery is not None and await single_use.claim_unused(db, PlatformAdminRecoveryCode, recovery.id)
    if not accepted:
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email, "invalid_totp_or_recovery_code")
        await db.commit()
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "sign in with your passkey, or use a recovery code" if passkey_only else "invalid code"
        )

    _, raw_token = await session_manager.create_platform_admin_session(
        db,
        platform_admin_id=admin.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.delete(challenge)
    await _log_admin_sign_in(db, request, SignInResult.success, admin.email)
    await db.commit()

    response = Response(status_code=204)
    response.delete_cookie(_ADMIN_MFA_PENDING_COOKIE, path="/")
    _set_admin_session_cookies(response, raw_token, admin.email)
    return response


_ALREADY_ENROLLED = "two-factor authentication is already set up — sign in with your authenticator code"


@router.post("/enroll-otp", dependencies=[Depends(rate_limiter(otp_limiter))])
async def admin_enroll_otp(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    admin, _challenge = await _get_pending_admin(request, db)
    if admin.otp_enrolled_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, _ALREADY_ENROLLED)
    secret = totp.generate_secret()
    uri = totp.provisioning_uri(secret, admin.email)
    return {"secret": secret, "qr_code_data_uri": totp.qr_code_data_uri(uri)}


@router.post("/enroll-otp/confirm", dependencies=[Depends(rate_limiter(otp_limiter))])
async def admin_enroll_otp_confirm(
    body: AdminEnrollOtpConfirmRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> JSONResponse:
    admin, challenge = await _get_pending_admin(request, db)

    # Same trust-on-first-use guard as the user flow in auth.py — without it
    # a password alone could replace this cross-tenant account's second factor.
    if admin.otp_enrolled_at is not None:
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email, "totp_already_enrolled")
        await db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, _ALREADY_ENROLLED)

    if not totp.verify_code(body.secret, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "code didn't match — check your authenticator app and try again")

    now = datetime.now(timezone.utc)
    admin.otp_secret = body.secret
    admin.otp_enrolled_at = now
    admin.otp_last_used_step = totp.current_step(body.secret)

    codes = totp.generate_recovery_codes()
    for plaintext, code_hash in codes:
        db.add(PlatformAdminRecoveryCode(platform_admin_id=admin.id, code_hash=code_hash, created_at=now))

    _, raw_token = await session_manager.create_platform_admin_session(
        db,
        platform_admin_id=admin.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.delete(challenge)
    await _log_admin_sign_in(db, request, SignInResult.success, admin.email)
    await db.commit()

    response = JSONResponse({"recovery_codes": [plaintext for plaintext, _hash in codes]})
    response.delete_cookie(_ADMIN_MFA_PENDING_COOKIE, path="/")
    _set_admin_session_cookies(response, raw_token, admin.email)
    return response


@router.post("/logout")
async def admin_logout(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    raw_token = request.cookies.get(settings.platform_admin_session_cookie_name)
    if raw_token:
        session = await session_manager.get_active_platform_admin_session(db, raw_token)
        if session is not None:
            session_manager.revoke_session(session)
            await db.commit()
    response = Response(status_code=204)
    response.delete_cookie(settings.platform_admin_session_cookie_name, path="/")
    _forget_admin_choice(response)
    return response


@router.get("/me")
async def admin_me(
    db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    account = await db.get(PlatformAdmin, admin.id) if admin.auth_type == "local" else None
    return {
        "id": str(admin.id),
        "email": admin.email,
        "auth_type": admin.auth_type,
        "organization_name": admin.organization_name,
        "can_switch": admin.can_switch,
        "needs_passkey": account is not None and await admin_needs_passkey(db, account),
    }


@router.get("/session-options")
async def admin_session_options(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    """Which admin sign-ins this browser holds — for the "which sign-in?"
    screen /admin/me's 409 leads to. Only describes the caller's own
    sessions, so it needs no admin authorization of its own."""
    candidates = await admin_sign_in_candidates(request, db)
    await db.commit()  # keep the sessions' last-seen refresh
    return {
        auth_type: (
            {"email": principal.email, "organization_name": principal.organization_name}
            if (principal := candidates.get(auth_type))
            else None
        )
        for auth_type in ("local", "operator_org")
    }


@router.post("/session-choice", status_code=status.HTTP_204_NO_CONTENT)
async def admin_session_choice(
    body: AdminSessionChoiceRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    """Picks which of the browser's admin sign-ins the console uses, or
    (choice null) forgets the pick so the console asks again."""
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    if body.choice is None:
        _forget_admin_choice(response)
        return response
    if body.choice not in await admin_sign_in_candidates(request, db):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "that sign-in isn't available in this browser")
    await db.commit()
    # A fixed string, not the request's own text: the schema already allows
    # only these two, but this keeps request input out of the cookie
    # entirely (CodeQL: cookie constructed from user input).
    choice_value = "local" if body.choice == "local" else "operator_org"
    response.set_cookie(
        settings.platform_admin_choice_cookie_name,
        choice_value,
        max_age=settings.session_absolute_timeout_days * 86400,
        **cookie_kwargs(),
    )
    return response


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(rate_limiter(login_limiter))])
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: PlatformAdmin = Depends(get_current_platform_admin_local),
) -> None:
    await enforce_password_account(f"admin-change-password:{admin.id}")
    if not await verify_password_async(body.current_password, admin.password_hash):
        await _log_admin_sign_in(db, request, SignInResult.failure, admin.email, "invalid_current_password")
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "current password is incorrect")
    admin.password_hash = await hash_password_async(body.new_password)
    # Sign out every other break-glass session — the point of changing a
    # password is usually that someone else might have it.
    await session_manager.revoke_platform_admin_sessions(
        db, admin.id, keep_raw_token=request.cookies.get(settings.platform_admin_session_cookie_name)
    )
    await db.execute(delete(PlatformAdminMfaPendingChallenge).where(PlatformAdminMfaPendingChallenge.platform_admin_id == admin.id))
    await _log_admin_sign_in(db, request, SignInResult.account_change, admin.email, "password_changed")
    await db.commit()


@router.get("/organizations")
async def list_organizations(
    limit: int = Query(50, ge=1, le=200),
    before_id: uuid.UUID | None = Query(None),
    search: str | None = Query(None),
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    """`summary` is only populated on the first page (`before_id is None`)
    — it's `None` on every subsequent page, since the frontend only ever
    reads the first page's copy (see AdminOrganizations.tsx) and computing
    it again per "Load more" click would be wasted work."""
    orgs, has_more = await list_all_organizations(db, limit=limit, before_id=before_id, search=search)
    aggregates = await org_aggregates(db, [org.id for org in orgs])
    # The summary bar is computed once over the whole filtered set, which is
    # only actually shown for the first page (AdminOrganizations.tsx reads
    # only pages[0]?.summary) — skip the aggregate queries on every
    # subsequent "Load more" click, since their result would just be
    # discarded by the caller.
    summary = await org_summary_stats(db, search=search) if before_id is None else None
    return {
        "organizations": [await _org_out(db, org, aggregates=aggregates.get(org.id)) for org in orgs],
        "has_more": has_more,
        "summary": summary,
    }


async def _commit_org(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError:
        # entra_tenant_id is unique — one org per Microsoft tenant.
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "that Microsoft tenant ID is already used by another organization")


async def _apply_sign_in_fields(db: AsyncSession, org: Organization, body, *, creating: bool) -> None:
    """Applies the sign-in provider and link fields that were sent (null
    clears one) and refuses combinations that can't work: at most one
    provider, complete OIDC settings, unique Workspace domains and links."""
    sent = body.model_fields_set
    if "entra_tenant_id" in sent:
        org.entra_tenant_id = body.entra_tenant_id
    if "google_workspace_domain" in sent:
        domain = body.google_workspace_domain
        if domain is not None:
            other = await get_organization_by_google_domain(db, domain)
            if other is not None and other.id != org.id:
                raise HTTPException(status.HTTP_409_CONFLICT, "another organization already uses this Google Workspace")
        org.google_workspace_domain = domain
    if "oidc_issuer" in sent:
        old_issuer = org.oidc_issuer
        if body.oidc_issuer is None:
            org.oidc_issuer = org.oidc_client_id = org.oidc_client_secret = None
        else:
            try:
                issuer = oidc.normalize_issuer(body.oidc_issuer, allow_private=settings.oidc_allow_private_issuers)
            except oidc.OidcError as exc:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
            client_id = (body.oidc_client_id or org.oidc_client_id or "").strip()
            # Without a new secret, the stored one stays only for the same provider and app.
            same_app = issuer == org.oidc_issuer and client_id == org.oidc_client_id
            secret = body.oidc_client_secret or (org.oidc_client_secret if same_app else None)
            if not client_id or not secret:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "enter the issuer, client ID and client secret")
            org.oidc_issuer, org.oidc_client_id, org.oidc_client_secret = issuer, client_id, secret
        if old_issuer and old_issuer != org.oidc_issuer:
            await unlink_oidc_accounts(db, org.id)
    if sum(1 for v in (org.entra_tenant_id, org.google_workspace_domain, org.oidc_issuer) if v) > 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "an organization signs in with one provider: clear the other first")

    if body.slug is not None and body.slug != org.slug:
        other = await get_organization_by_slug(db, body.slug)
        if other is not None and other.id != org.id:
            raise HTTPException(status.HTTP_409_CONFLICT, "that sign-in link name is taken")
        org.slug = body.slug
    # Left out on create: the model's random default.


@router.post("/organizations", status_code=status.HTTP_201_CREATED)
async def create_organization(
    body: OrganizationCreateRequest,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    org = Organization(
        name=body.name,
        expected_admin_email=str(body.expected_admin_email).lower() if body.expected_admin_email else None,
        status=OrganizationStatus.active,
        msp_access="always" if settings.msp_mode else "off",
    )
    await _apply_sign_in_fields(db, org, body, creating=True)
    db.add(org)
    await _commit_org(db)
    await db.refresh(org)
    out = await _org_out(db, org)
    if body.break_glass_email is not None:
        # The commit above ended the transaction, and with it the
        # platform-admin context users' row-level security needs.
        await set_platform_admin_context(db, is_admin=True)
        user, setup_link = await _add_local_user(db, org, LocalUserCreateRequest(email=body.break_glass_email))
        await db.commit()
        out = {**out, "has_break_glass": True, "break_glass_setup_link": setup_link}
    return out


@router.get("/organizations/names")
async def list_organization_names(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> list[dict]:
    """Unpaginated id+name pairs for picker/lookup UI — see
    list_all_organization_names."""
    rows = await list_all_organization_names(db)
    return [{"id": str(row.id), "name": row.name} for row in rows]


async def _is_callers_org(db: AsyncSession, admin: AdminPrincipal, org: Organization) -> bool:
    caller = await db.get(User, admin.id)
    return caller is not None and caller.organization_id == org.id


@router.patch("/organizations/{org_id}")
async def update_organization(
    org_id: uuid.UUID,
    body: OrganizationUpdateRequest,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    org = await get_organization(db, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "organization not found")
    if body.is_operator is not None:
        # An operator-org admin revoking their own org's access would lock
        # themselves out mid-session; the break-glass login can still do it.
        if not body.is_operator and admin.auth_type == "operator_org" and await _is_callers_org(db, admin, org):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "you can't remove admin console access from your own organization — ask another operator or use the break-glass login",
            )
        # The demo login's password is public and has no second factor.
        if body.is_operator and org.is_demo_read_only:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "this is the public demo organization: anyone can sign in to it, so it can't get admin console access",
            )
        org.is_operator = body.is_operator
    if body.name is not None:
        org.name = body.name
    # Sent as null means "clear it" (the org goes back to local sign-in
    # only); left out means "leave it alone".
    provider_before = (org.entra_tenant_id, org.google_workspace_domain, org.oidc_issuer)
    await _apply_sign_in_fields(db, org, body, creating=False)
    if (org.entra_tenant_id, org.google_workspace_domain, org.oidc_issuer) != provider_before:
        try:
            await db.flush()
        except IntegrityError:
            await db.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "that Microsoft tenant ID is already used by another organization")
        await account_reset.end_provider_sessions(db, org)
    if body.status is not None:
        org.status = body.status
    if "expected_admin_email" in body.model_fields_set:
        org.expected_admin_email = str(body.expected_admin_email).lower() if body.expected_admin_email else None
    for field in ("max_domains", "max_pending_domains", "sweep_budget_minutes"):
        if field in body.model_fields_set:
            setattr(org, field, getattr(body, field))
    if body.dns_changes_enabled is not None and body.dns_changes_enabled != org.dns_changes_enabled:
        org.dns_changes_enabled = body.dns_changes_enabled
        if not body.dns_changes_enabled:
            await live_to_shadow(db, org.id)
    await _commit_org(db)
    await db.refresh(org)
    return await _org_out(db, org)


@router.delete("/organizations/{org_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_organization(
    org_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    org = await get_organization(db, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "organization not found")
    if org.is_operator:
        # The operator org is what lets its own org_admins reach /admin/*
        # without the local break-glass login — deleting it out from under
        # them isn't something to allow by accident. Remove its operator
        # access first if it really needs deleting.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "cannot delete the operator organization")

    # No ORM-level cascade is configured (Organization has no relationship()s
    # — see the model), but every child table's FK to organizations.id is
    # ondelete=CASCADE at the DB level, so this one delete removes the org's
    # entire history: mailbox connection, domains, DKIM selectors, DNS check
    # results, DMARC/TLS-RPT/forensic reports, users, sessions, job runs.
    # Postgres enforces each child table's RLS policy during the cascade,
    # not just on the top-level DELETE — get_current_platform_admin already
    # set app.is_platform_admin=true on this transaction (same as every
    # other route in this file), which is what lets the cascade clear every
    # child table's policy regardless of organization_id, not an org-scoped
    # bypass that would need repeating here.
    # Irreversible by design — the frontend requires typing the org's name
    # to confirm before this endpoint is ever called.
    hosted_domain_names = await list_hosted_domain_names_for_org(db, org.id)
    await db.delete(org)
    await db.commit()
    await release_authorization_records(hosted_domain_names)


def _local_user_out(user: User) -> dict:
    return {
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role.value,
        "auth_method": user.auth_method.value,
        "is_break_glass": user.is_break_glass,
    }


@router.get("/organizations/{org_id}/users")
async def list_org_users(
    org_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> list[dict]:
    org = await get_organization(db, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "organization not found")
    return [
        {
            **_local_user_out(user),
            "status": user.status.value,
            "mfa_enrolled": user.otp_enrolled_at is not None,
            "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
            "removable": removal_blocker(org, user) is None,
        }
        for user in await list_users_for_org(db, org_id)
    ]


@router.delete("/organizations/{org_id}/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def admin_remove_user(
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    """Same rule as an org admin's removal (account_removal): only accounts
    nobody can sign in with any more."""
    org = await get_organization(db, org_id)
    target = await get_user_in_org(db, user_id, org_id) if org is not None else None
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    if admin.auth_type == "operator_org" and target.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "you can't remove yourself")
    blocker = removal_blocker(org, target)
    if blocker is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, blocker)
    await account_reset.log_account_change(db, request, target, "account_removed_by_platform_admin", actor_email=admin.email)
    await db.delete(target)
    await db.commit()


async def _resettable_user(db: AsyncSession, admin: AdminPrincipal, org_id: uuid.UUID, user_id: uuid.UUID) -> User:
    """A local-auth user of `org_id` — the platform admin's way to help a
    local org whose only admin is locked out. Not yourself: an operator-org
    admin changes their own sign-in via Settings → Account, which re-checks
    the current password."""
    target = await get_user_in_org(db, user_id, org_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    if target.auth_method != AuthMethod.local:
        raise HTTPException(status.HTTP_409_CONFLICT, "this user signs in through the organization's provider — reset it there instead")
    if admin.auth_type == "operator_org" and target.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "use Settings → Account to change your own sign-in")
    return target


@router.post("/organizations/{org_id}/users/{user_id}/reset-password")
async def admin_reset_user_password(
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    target = await _resettable_user(db, admin, org_id, user_id)
    target.password_hash = None
    setup_link = await account_reset.issue_password_setup_link(db, target)
    await account_reset.cancel_pending_logins(db, target)
    await session_manager.revoke_user_sessions(db, target.id)
    await account_reset.log_account_change(db, request, target, "password_reset_by_platform_admin", actor_email=admin.email)
    await db.commit()
    return {"setup_link": setup_link}


@router.post("/organizations/{org_id}/users/{user_id}/reset-mfa", status_code=status.HTTP_204_NO_CONTENT)
async def admin_reset_user_mfa(
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> None:
    target = await _resettable_user(db, admin, org_id, user_id)
    await account_reset.clear_mfa(db, target)
    await session_manager.revoke_user_sessions(db, target.id)
    await account_reset.log_account_change(db, request, target, "mfa_reset_by_platform_admin", actor_email=admin.email)
    await db.commit()


@router.post("/organizations/{org_id}/users/{user_id}/make-org-admin")
async def admin_make_org_admin(
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """For an organization without an admin, or when the wrong person signed
    in first: makes a member org admin. Logged in the organization's
    Sign-in activity. Demoting stays with the organization's own admins."""
    target = await get_user_in_org(db, user_id, org_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    if target.role != UserRole.org_admin:
        target.role = UserRole.org_admin
        await account_reset.log_account_change(
            db, request, target, "made_org_admin_by_platform_admin", actor_email=admin.email
        )
    await db.commit()
    return {**_local_user_out(target), "status": target.status.value}


@router.post("/organizations/{org_id}/users", status_code=status.HTTP_201_CREATED)
async def create_local_user(
    org_id: uuid.UUID,
    body: LocalUserCreateRequest,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Bootstraps a local-auth org's first user — mirrors provisioning the
    organization itself today. Works next to any sign-in provider, whose
    users are still created on their first sign-in. Returns a one-time "set your password" link for the
    admin to share out-of-band (same manual-share philosophy as Team.tsx's
    ShareSignInLink — no outbound email sending in this app)."""
    org = await get_organization(db, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "organization not found")
    user, setup_link = await _add_local_user(db, org, body)
    await db.commit()
    return {**_local_user_out(user), "setup_link": setup_link}


async def _add_local_user(db: AsyncSession, org: Organization, body: LocalUserCreateRequest) -> tuple[User, str]:
    """The organization's first local account becomes its break-glass
    account (org admin). More local accounts only while the organization
    has no sign-in provider."""
    is_break_glass = await get_break_glass_user(db, org.id) is None
    if not is_break_glass and org.sign_in_provider != "none":
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this organization signs in through its provider and already has its break-glass account",
        )
    user = User(
        organization_id=org.id,
        auth_method=AuthMethod.local,
        email=body.email,
        display_name=body.display_name,
        role=UserRole.org_admin if is_break_glass else body.role,
        is_break_glass=is_break_glass,
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a user with this email already exists")

    setup_link = await account_reset.issue_password_setup_link(db, user)
    # refresh() must run before commit() — users is RLS-protected, and
    # commit ends the SET LOCAL app.is_platform_admin context this
    # transaction needs for the refresh's SELECT to see the row at all
    # (see app/db/rls.py's own docstring on this exact gotcha).
    await db.flush()
    await db.refresh(user)
    return user, setup_link


@router.post("/organizations/{org_id}/users/{user_id}/make-break-glass")
async def make_break_glass(
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Lockout help: another local account of the organization becomes its
    break-glass account (an active org admin). The previous one is signed
    out; with a provider it's also disabled, like other local accounts."""
    target = await _resettable_user(db, admin, org_id, user_id)
    current = await get_break_glass_user(db, org_id)
    if current is not None and current.id != target.id:
        current.is_break_glass = False
        org = await get_organization(db, org_id)
        if org is not None and org.sign_in_provider != "none":
            current.status = UserStatus.disabled
            current.disabled_reason = DISABLED_BY_SWITCH
        await account_reset.end_access(db, current)
        await db.flush()
    target.is_break_glass = True
    target.role = UserRole.org_admin
    target.status = UserStatus.active
    target.disabled_reason = None
    if current is not None and current.id != target.id:
        await account_reset.log_account_change(db, request, current, "break_glass_moved_by_platform_admin", actor_email=admin.email)
    await account_reset.log_account_change(db, request, target, "made_break_glass_by_platform_admin", actor_email=admin.email)
    await db.flush()
    await db.refresh(target)
    out = _local_user_out(target)
    await db.commit()
    return out


@router.patch("/organizations/{org_id}/mailbox-connection")
async def set_mailbox_consent(
    org_id: uuid.UUID,
    body: MailboxConsentRequest,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Marks an organization's mailbox as granted or revoked (revoked stops
    polling it). The mailbox itself is the org admin's to set up, in
    Settings, whichever kind it is."""
    org = await get_organization(db, org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "organization not found")
    connection = await get_org_mailbox_connection(db, org_id)
    if connection is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "this organization hasn't connected a mailbox")

    if body.consent_status != connection.consent_status:
        connection.consent_status = body.consent_status
        if body.consent_status == ConsentStatus.granted:
            connection.consent_granted_at = datetime.now(timezone.utc)
    await db.flush()
    # Read back before committing: the platform-admin context is per transaction.
    out = await _mailbox_out(db, org_id)
    await db.commit()
    return out


@router.get("/sign-in-events")
async def list_admin_sign_in_events(
    limit: int = Query(50, ge=1, le=200),
    before_id: uuid.UUID | None = Query(None),
    result: SignInResult | None = Query(None),
    created_from: datetime | None = Query(None, alias="from"),
    created_to: datetime | None = Query(None, alias="to"),
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Break-glass admin sign-ins, same shape as an org's /sign-in-events."""
    events = await list_platform_admin_sign_in_events(
        db, limit=limit, before_id=before_id, result=result, created_from=created_from, created_to=created_to
    )
    return {"events": [sign_in_event_out(e) for e in events], "has_more": len(events) == limit}


@router.get("/job-runs")
async def list_job_runs_route(
    limit: int = Query(50, ge=1, le=200),
    before_id: uuid.UUID | None = Query(None),
    organization_id: uuid.UUID | None = Query(None),
    job_type: JobType | None = Query(None),
    status_filter: JobStatus | None = Query(None, alias="status"),
    since_days: int | None = Query(None, ge=1, le=365),
    created_from: datetime | None = Query(None, alias="from"),
    created_to: datetime | None = Query(None, alias="to"),
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    runs, has_more = await list_job_runs(
        db,
        limit=limit,
        before_id=before_id,
        organization_id=organization_id,
        job_type=job_type,
        status_filter=status_filter,
        since_days=since_days,
        created_from=created_from,
        created_to=created_to,
    )
    return {
        "job_runs": [
            {
                "id": str(run.id),
                "job_type": run.job_type.value,
                "organization_id": str(run.organization_id) if run.organization_id else None,
                "domain_id": str(run.domain_id) if run.domain_id else None,
                "status": run.status.value,
                "started_at": run.started_at.isoformat(),
                "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                "error_message": run.error_message,
                "stats": run.stats,
            }
            for run in runs
        ],
        "has_more": has_more,
    }


# More DNS sweep time than this in a day means the server is short of time
# to check every domain every 6 hours.
SLOW_SWEEP_HOURS_PER_DAY = 6


@router.get("/sweeps")
async def sweeps_overview(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    """Time the shared sweeps spend, in total and per organization, slowest first."""
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    dns_seconds = await dns_sweep_seconds_since(db, since)
    orgs = (await db.execute(select(Organization))).scalars().all()

    def _seconds(org: Organization) -> float:
        return (org.dns_sweep_stats or {}).get("seconds", 0) + (org.verify_sweep_stats or {}).get("seconds", 0)

    return {
        "dns_seconds_24h": round(dns_seconds),
        "slow_threshold_hours": SLOW_SWEEP_HOURS_PER_DAY,
        "slow": dns_seconds > SLOW_SWEEP_HOURS_PER_DAY * 3600,
        "organizations": [
            {
                "id": str(org.id),
                "name": org.name,
                "dns_sweep_stats": org.dns_sweep_stats,
                "verify_sweep_stats": org.verify_sweep_stats,
                "limits": _limits_out(org),
            }
            for org in sorted(orgs, key=_seconds, reverse=True)
        ],
    }


@router.get("/job-runs/summary")
async def job_runs_summary(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    """Small dashboard cards for the job-runs page: is anything on fire, how
    healthy has ingestion been in the last day, is the mailbox poller still
    actually running, and is data still flowing in today — rather than
    making the admin infer all of that from scrolling a long table."""
    stats = await job_runs_summary_stats(db)
    last_failure = stats["last_failure"]
    success_rate_pct_24h = (
        round(stats["success_24h"] / stats["total_24h"] * 100, 1) if stats["total_24h"] else None
    )
    return {
        "last_failure": (
            {
                "job_type": last_failure.job_type.value,
                "organization_id": str(last_failure.organization_id) if last_failure.organization_id else None,
                "started_at": last_failure.started_at.isoformat(),
                "error_message": last_failure.error_message,
                "recovered": stats["last_failure_recovered"],
            }
            if last_failure is not None
            else None
        ),
        "success_rate_pct_24h": success_rate_pct_24h,
        "latest_mailbox_poll_at": stats["latest_mailbox_poll_at"].isoformat() if stats["latest_mailbox_poll_at"] else None,
        "reports_processed_today": int(stats["reports_today"]),
    }
