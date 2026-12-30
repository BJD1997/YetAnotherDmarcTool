import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_org_context, set_platform_admin_context
from app.db.session import get_db
from app.middleware import msp_log
from app.models.enums import AuthMethod, OrganizationStatus, UserRole, UserStatus
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.platform_admin import PlatformAdmin
from app.models.session import UserSession
from app.models.user import User
from app.services import msp
from app.services.auth import passkeys, session_manager


# What an account that still has to add a passkey can use.
_WITHOUT_PASSKEY = ("/api/auth/me", "/api/auth/logout", "/api/auth/passkeys", "/api/admin/me", "/api/admin/logout")


def _works_without_passkey(request: Request) -> bool:
    path = request.url.path
    return any(path == allowed or path.startswith(f"{allowed}/") for allowed in _WITHOUT_PASSKEY)


async def user_needs_passkey(db: AsyncSession, user: User, org: Organization) -> bool:
    return (
        org.require_passkey
        and user.auth_method == AuthMethod.local
        and passkeys.available()
        and not await passkeys.has_passkey(db, user)
    )


async def admin_needs_passkey(db: AsyncSession, admin: PlatformAdmin) -> bool:
    return settings.require_admin_passkey and passkeys.available() and not await passkeys.has_passkey(db, admin)


# The page reacts to these two (frontend/src/api/client.ts).
VISIT_ENDED = "your visit to this organization has ended"
OTHER_ORGANIZATION = "this page shows another organization than the one you have open: reload it"


async def get_own_user(request: Request, db: AsyncSession = Depends(get_db)) -> User:
    """The signed-in account in its own organization, also during a visit to
    a customer. For MSP mode itself; everything else uses get_current_user."""
    user, _, _ = await _signed_in(request, db)
    return user


async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)) -> User | msp.Visitor:
    """Who is asking, in the organization they're working in: their own, or
    during a visit the customer's (then a Visitor). The RLS context is that
    organization's."""
    user, org, session = await _signed_in(request, db)
    if session.visit_id is not None:
        return await _visitor(request, db, user, org, session)
    _check_shown_organization(request, user.organization_id)
    return user


async def _visitor(request: Request, db: AsyncSession, user: User, org: Organization, session: UserSession) -> msp.Visitor:
    role = msp.role_of(user, org)
    await set_org_context(db, session.visit_organization_id)
    customer = await db.get(Organization, session.visit_organization_id)
    visit = await db.get(MspVisit, session.visit_id)
    if (
        role is None
        or customer is None
        or not msp.can_be_visited(customer)
        or customer.msp_access == "off"
        or not msp.is_running(visit)
        or visit.organization_id != customer.id
        or visit.user_id != user.id
    ):
        raise HTTPException(status.HTTP_409_CONFLICT, VISIT_ENDED)
    visitor = msp.Visitor(
        id=user.id, email=user.email, display_name=user.display_name, organization_id=customer.id,
        msp_name=org.name, msp_organization_id=org.id, visit_id=visit.id, msp_role=role, auth_method=user.auth_method,
    )
    # The page of another organization: refused before it gets into the log.
    _check_shown_organization(request, customer.id)
    refused = not msp.may_request(role, request.method, request.scope["path"])
    await msp_log.record(request, db, visitor, refused=refused)
    if refused:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "you can only look around in this organization" if role == msp.VIEWER
            else "only the organization's own admins can change this",
        )
    return visitor


def _check_shown_organization(request: Request, organization_id: uuid.UUID) -> None:
    shown = request.headers.get("X-Organization")
    if shown and shown != str(organization_id):
        raise HTTPException(status.HTTP_409_CONFLICT, OTHER_ORGANIZATION)


async def _signed_in(request: Request, db: AsyncSession) -> tuple[User, Organization, UserSession]:
    """Resolves the session cookie to a User AND, as a side effect, sets the
    RLS `app.current_org_id` session var on the shared per-request `db`
    connection — every RLS-protected query made later in this same request
    (via the same `Depends(get_db)` instance) is scoped to this user's org.

    The organization_id needed to set that context comes from UserSession
    (not RLS-protected — see app/models/session.py), which is what avoids
    the chicken-and-egg problem of querying the RLS-protected `users` table
    before the org context that would let RLS admit its own row is known.
    """
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    session = await session_manager.get_active_user_session(db, raw_token)
    if session is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired or invalid")

    await set_org_context(db, session.organization_id)
    await set_platform_admin_context(db, is_admin=False)

    user = await db.get(User, session.user_id)
    if user is None or user.status != UserStatus.active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not active")

    org = await db.get(Organization, session.organization_id)
    # org is None shouldn't actually be reachable now that orgs can be
    # deleted: user_sessions.organization_id cascades on delete too, so a
    # session pointing at a deleted org would already be gone by the time
    # get_active_user_session ran above. Kept as a defensive fallback.
    if org is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "organization not found")
    if org.status == OrganizationStatus.suspended:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "organization suspended")
    if not _works_without_passkey(request) and await user_needs_passkey(db, user, org):
        raise HTTPException(status.HTTP_403_FORBIDDEN, passkeys.NEEDED)

    return user, org, session


async def require_org_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != UserRole.org_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "org_admin role required")
    return user


async def require_break_glass(user: User = Depends(get_current_user)) -> User:
    """Only the organization's break-glass account (local, org admin) may
    change how the organization signs in."""
    if not user.is_break_glass or user.auth_method != AuthMethod.local or user.role != UserRole.org_admin:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "only your organization's break-glass account can change how it signs in"
        )
    return user


async def get_current_platform_admin_local(request: Request, db: AsyncSession = Depends(get_db)) -> PlatformAdmin:
    """Strict: only the local platform_admin session path (see
    get_current_platform_admin below for the general, dual-path version).
    Used by endpoints inherently tied to the local account itself — e.g.
    changing its password — which wouldn't make sense for an operator-org
    admin authorizing via their Entra SSO session instead, since there's no
    local password to change in that case."""
    raw_token = request.cookies.get(settings.platform_admin_session_cookie_name)
    if not raw_token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    session = await session_manager.get_active_platform_admin_session(db, raw_token)
    if session is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired or invalid")

    await set_platform_admin_context(db, is_admin=True)

    admin = await db.get(PlatformAdmin, session.platform_admin_id)
    if admin is None or not admin.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "admin not active")
    # Its password change stays closed too, until there's a passkey.
    if not request.url.path.startswith("/api/admin/passkeys") and await admin_needs_passkey(db, admin):
        raise HTTPException(status.HTTP_403_FORBIDDEN, passkeys.NEEDED)
    return admin


@dataclass
class AdminPrincipal:
    """Whoever is authorized for the platform-admin API surface, regardless
    of which of the two paths in get_current_platform_admin got them there —
    PlatformAdmin and User are different models with different attribute
    sets, so routes that only need "who is this" (mostly just for the /me
    endpoint) get a small common shape instead of a union type."""

    id: uuid.UUID
    email: str
    auth_type: str  # "local" | "operator_org"
    organization_name: str | None = None  # operator_org only
    # True when the browser also holds the other kind of admin session, so
    # the console can offer to switch.
    can_switch: bool = False


CHOOSE_SIGN_IN = "choose which sign-in to use for the admin console"


async def _local_admin_candidate(request: Request, db: AsyncSession) -> AdminPrincipal | None:
    admin_token = request.cookies.get(settings.platform_admin_session_cookie_name)
    if not admin_token:
        return None
    session = await session_manager.get_active_platform_admin_session(db, admin_token)
    if session is None:
        return None
    admin = await db.get(PlatformAdmin, session.platform_admin_id)
    if admin is None or not admin.is_active:
        return None
    return AdminPrincipal(id=admin.id, email=admin.email, auth_type="local")


async def _operator_org_candidate(request: Request, db: AsyncSession) -> AdminPrincipal | None:
    user_token = request.cookies.get(settings.session_cookie_name)
    if not user_token:
        return None
    user_session = await session_manager.get_active_user_session(db, user_token)
    if user_session is None:
        return None
    await set_org_context(db, user_session.organization_id)
    user = await db.get(User, user_session.user_id)
    org = await db.get(Organization, user_session.organization_id)
    if (
        user is not None
        and user.status == UserStatus.active
        and user.role == UserRole.org_admin
        and org is not None
        and org.is_operator
        # Its login is public, and enforce_demo_read_only skips /api/admin/.
        and not org.is_demo_read_only
        and org.status == OrganizationStatus.active
        # They add it in their dashboard.
        and not await user_needs_passkey(db, user, org)
    ):
        return AdminPrincipal(id=user.id, email=user.email, auth_type="operator_org", organization_name=org.name)
    return None


async def admin_sign_in_candidates(request: Request, db: AsyncSession) -> dict[str, AdminPrincipal]:
    """Every admin identity this browser's cookies can act as, keyed by
    auth_type — zero, one, or both."""
    candidates = {}
    for resolve in (_local_admin_candidate, _operator_org_candidate):
        principal = await resolve(request, db)
        if principal is not None:
            candidates[principal.auth_type] = principal
    return candidates


async def get_current_platform_admin(request: Request, db: AsyncSession = Depends(get_db)) -> AdminPrincipal:
    """Authorizes the platform-admin API surface (org provisioning,
    cross-org job-run visibility, etc.) via EITHER of two paths:

    1. A local platform_admin session — the original bootstrap/break-glass
       mechanism (an org has to exist before its users can SSO in, so
       *something* needs a login that doesn't depend on any org existing).
    2. A normal user session where the user is an org_admin of an
       organization flagged is_operator=True — lets the operator manage
       the platform through their own sign-in instead of a separate local
       password.

    A browser can hold both at once (and the two can even share an email
    address). Then the identity isn't guessed: the one named by the
    platform_admin_choice cookie is used (set via POST /admin/session-choice,
    or by a break-glass login itself), and without a valid choice this
    answers 409 CHOOSE_SIGN_IN so the console can ask.

    Either path sets the is_platform_admin RLS bypass flag on success, so the
    existing admin routes work unmodified regardless of which was used.
    """
    candidates = await admin_sign_in_candidates(request, db)
    if not candidates:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated as platform admin")

    if len(candidates) == 1:
        principal = next(iter(candidates.values()))
    else:
        choice = request.cookies.get(settings.platform_admin_choice_cookie_name)
        if choice not in candidates:
            raise HTTPException(status.HTTP_409_CONFLICT, CHOOSE_SIGN_IN)
        principal = candidates[choice]
        principal.can_switch = True

    if principal.auth_type == "local" and not _works_without_passkey(request):
        if await admin_needs_passkey(db, await db.get(PlatformAdmin, principal.id)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, passkeys.NEEDED)

    await set_platform_admin_context(db, is_admin=True)
    return principal
