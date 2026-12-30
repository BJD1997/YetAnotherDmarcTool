"""MSP mode: staff of an operator organization work in a customer's
organization, if that customer lets them in."""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.models.enums import AuthMethod, OrganizationStatus, UserRole
from app.models.msp_log import MspRequest
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.user import User
from app.services import msp_actions

VISIT_MAX = timedelta(hours=8)
# With "ask": an approval is for one visit, started within a day.
APPROVAL_LASTS = timedelta(hours=24)
REQUEST_WAITS = timedelta(days=7)

ADMIN, ENGINEER, VIEWER = "admin", "engineer", "viewer"

@dataclass
class Visitor:
    """Stands in for the User in every route during a visit, so nothing can
    save it as one of the customer's users."""

    id: uuid.UUID
    email: str
    display_name: str | None
    organization_id: uuid.UUID
    msp_name: str
    msp_organization_id: uuid.UUID
    visit_id: uuid.UUID
    msp_role: str
    auth_method: AuthMethod
    is_break_glass: bool = False

    @property
    def role(self) -> UserRole:
        return UserRole.member if self.msp_role == VIEWER else UserRole.org_admin


def role_of(user: User, org: Organization) -> str | None:
    """What this user is for the MSP; None for everyone else."""
    if not settings.msp_mode or not org.is_operator or org.is_demo_read_only:
        return None
    return ADMIN if user.role == UserRole.org_admin else user.msp_role


def can_be_visited(customer: Organization) -> bool:
    """Whether it's a customer at all; msp_access is the customer's own say."""
    return customer.status == OrganizationStatus.active and not customer.is_operator and not customer.is_demo_read_only


def verification_off(org: Organization) -> bool:
    """Domains of this customer need no DNS record for now."""
    until = org.verification_off_until
    return settings.msp_mode and until is not None and until > datetime.now(timezone.utc)


def verification_off_until(org: Organization) -> str | None:
    return org.verification_off_until.isoformat() if verification_off(org) else None


def is_running(visit: MspVisit | None) -> bool:
    return visit is not None and visit.ended_at is None and visit.started_at > datetime.now(timezone.utc) - VISIT_MAX


def may_request(role: str, method: str, path: str) -> bool:
    return msp_actions.allowed(method, path, may_change=role in (ADMIN, ENGINEER))


def may_use(request: MspRequest) -> bool:
    """Approved, and not used or too old yet."""
    return bool(
        request.approved
        and request.used_at is None
        and request.decided_at > datetime.now(timezone.utc) - APPROVAL_LASTS
    )


def is_waiting(request: MspRequest) -> bool:
    return request.decided_at is None and request.created_at > datetime.now(timezone.utc) - REQUEST_WAITS
