"""Every route has to be sorted: what a visitor may change, what the log
calls it, or why it isn't logged. A new route fails here until it is."""

import re
import uuid

import pytest

from app.main import app
from app.services import msp, msp_actions

VIEWER = {"POST /api/domains/{domain_id}/dns/spf-builder/evaluate"}
ENGINEER = VIEWER | {
    "PATCH /api/organizations/current",
    "POST /api/organizations/current/trusted-reporters",
    "DELETE /api/organizations/current/trusted-reporters/{domain}",
    "POST /api/domains",
    "POST /api/domains/detected",
    "PATCH /api/domains/{domain_id}",
    "DELETE /api/domains/{domain_id}",
    "POST /api/domains/{domain_id}/verify",
    "POST /api/domains/{domain_id}/hosted-report-address",
    "DELETE /api/domains/{domain_id}/hosted-report-address",
    "POST /api/domains/{domain_id}/selectors",
    "DELETE /api/domains/{domain_id}/selectors/{selector_id}",
    "POST /api/domains/{domain_id}/checks/recheck",
    "PATCH /api/domains/{domain_id}/dmarc/sender-inventory/{service_label}",
    "POST /api/dmarc/detected-domains/{name}/dismiss",
    "PUT /api/mailbox-connection",
    "POST /api/mailbox-connection/resync",
    "POST /api/mailbox-connection/microsoft/test",
    "POST /api/mailbox-connection/google/test",
    "PUT /api/mailbox-connection/google",
    "POST /api/mailbox-connection/imap/test",
    "PUT /api/mailbox-connection/imap",
    "POST /api/notifications/{notification_id}/dismiss",
    "POST /api/onboarding/complete",
    "PUT /api/dns-connections",
    "DELETE /api/dns-connections/{connection_id}",
    "POST /api/domains/{domain_id}/protection/refresh",
    "PUT /api/domains/{domain_id}/protection/reviews",
    "POST /api/domains/{domain_id}/protection/delegation/check",
    "POST /api/domains/{domain_id}/protection/delegation/publish",
    "POST /api/domains/{domain_id}/protection/changes/{change_id}/apply",
    "POST /api/domains/{domain_id}/protection/step-back",
}
# Never reached as a visitor: no sign-in needed, MSP staff in their own
# organization, or closed.
NOT_AS_VISITOR = re.compile(r"/api/(auth/(?!me$).*|health|update-request|organizations/current/sign-in|msp/(customers|log.*))|/\.well-known/.*")


def _routes():
    for path, methods in app.openapi()["paths"].items():
        if not path.startswith("/api/admin/"):
            for method in methods:
                yield method.upper(), path, re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)


@pytest.mark.parametrize("role, allowed", [("viewer", VIEWER), ("engineer", ENGINEER), ("admin", ENGINEER)])
def test_what_a_visitor_may_change(role, allowed):
    found = {f"{m} {path}" for m, path, url in _routes() if m != "GET" and msp.may_request(role, m, url)}
    assert found == allowed


def test_every_view_is_named_or_left_out_on_purpose():
    unsorted = [
        path for m, path, url in _routes()
        if m == "GET" and not NOT_AS_VISITOR.fullmatch(path)
        and msp_actions.find(m, url) is None and path not in msp_actions.NOT_LOGGED
    ]
    assert unsorted == []


def test_every_listed_route_exists():
    real = {(m, path) for m, path, _ in _routes()}
    assert set(msp_actions._CHANGES) <= real
    assert {("GET", path) for path in [*msp_actions._VIEWS, *msp_actions.NOT_LOGGED]} <= real


@pytest.mark.parametrize("path", ["/api/users", "/api/organizations/current/sign-in", "/api/domains/x/new-thing", "/api/domains/"])
def test_an_unlisted_change_is_refused(path):
    assert not msp.may_request("admin", "POST", path)
