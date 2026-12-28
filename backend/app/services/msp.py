"""MSP mode: staff of an operator organization work in a customer's
organization, if that customer lets them in."""

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.models.enums import AuthMethod, OrganizationStatus, UserRole
from app.models.msp_visit import MspVisit
from app.models.organization import Organization
from app.models.user import User

VISIT_MAX = timedelta(hours=8)

ADMIN, ENGINEER, VIEWER = "admin", "engineer", "viewer"

# What a visitor may change; anything else is refused. Not on it for a
# reason: people, sign-in, and MSP access itself. With those, a visitor could
# stay after the customer closes the door.
_ENGINEER_WRITES = re.compile(
    r"/api/(domains(/.*)?|dmarc/.*|mailbox-connection(/.*)?|notifications/.*|onboarding/.*"
    r"|organizations/current(/trusted-reporters(/.*)?)?)"
)
# Works something out, saves nothing.
_VIEWER_WRITES = re.compile(r"/api/domains/[^/]+/dns/spf-builder/evaluate")
# Their own account: not from inside someone else's organization.
_OWN_ACCOUNT = re.compile(r"/api/auth/(?!me$).*")


@dataclass
class Visitor:
    """Stands in for the User in every route during a visit, so nothing can
    save it as one of the customer's users."""

    id: uuid.UUID
    email: str
    display_name: str | None
    organization_id: uuid.UUID
    msp_name: str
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


def is_running(visit: MspVisit | None) -> bool:
    return visit is not None and visit.ended_at is None and visit.started_at > datetime.now(timezone.utc) - VISIT_MAX


def may_request(role: str, method: str, path: str) -> bool:
    if _OWN_ACCOUNT.fullmatch(path):
        return False
    if method in ("GET", "HEAD", "OPTIONS") or _VIEWER_WRITES.fullmatch(path):
        return True
    return role in (ADMIN, ENGINEER) and _ENGINEER_WRITES.fullmatch(path) is not None
