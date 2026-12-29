"""Every route MSP staff can use in a customer's organization, and how the
log calls it. A change that isn't listed is refused."""

import re
from dataclasses import dataclass

_D = "/api/domains/{domain_id}"

# Works something out, saves nothing: for viewers too, and not logged.
_CALCULATE = {("POST", f"{_D}/dns/spf-builder/evaluate")}

_CHANGES = {
    ("PATCH", "/api/organizations/current"): "Changed settings",
    ("POST", "/api/organizations/current/trusted-reporters"): "Trusted a reporter",
    ("DELETE", "/api/organizations/current/trusted-reporters/{domain}"): "Stopped trusting a reporter",
    ("POST", "/api/domains"): "Added a domain",
    ("POST", "/api/domains/detected"): "Added a detected domain",
    ("PATCH", _D): "Changed a domain",
    ("DELETE", _D): "Removed a domain",
    ("POST", f"{_D}/verify"): "Checked domain verification",
    ("POST", f"{_D}/hosted-report-address"): "Turned on the hosted report address",
    ("DELETE", f"{_D}/hosted-report-address"): "Turned off the hosted report address",
    ("POST", f"{_D}/selectors"): "Added a DKIM selector",
    ("DELETE", f"{_D}/selectors/{{selector_id}}"): "Removed a DKIM selector",
    ("POST", f"{_D}/checks/recheck"): "Ran the DNS checks",
    ("PATCH", f"{_D}/dmarc/sender-inventory/{{service_label}}"): "Reviewed a sender",
    ("POST", "/api/dmarc/detected-domains/{name}/dismiss"): "Dismissed a detected domain",
    ("PUT", "/api/mailbox-connection"): "Changed the report mailbox",
    ("PUT", "/api/mailbox-connection/google"): "Changed the report mailbox",
    ("PUT", "/api/mailbox-connection/imap"): "Changed the report mailbox",
    ("POST", "/api/mailbox-connection/resync"): "Fetched reports from the mailbox",
    ("POST", "/api/mailbox-connection/microsoft/test"): "Tested a report mailbox",
    ("POST", "/api/mailbox-connection/google/test"): "Tested a report mailbox",
    ("POST", "/api/mailbox-connection/imap/test"): "Tested a report mailbox",
    ("POST", "/api/notifications/{notification_id}/dismiss"): "Dismissed a notification",
    ("POST", "/api/onboarding/complete"): "Finished the setup",
    ("PUT", "/api/dns-connections"): "Connected a DNS provider",
    ("DELETE", "/api/dns-connections/{connection_id}"): "Removed a DNS provider",
    ("POST", f"{_D}/protection/refresh"): "Ran the protection analysis",
    ("PUT", f"{_D}/protection/reviews"): "Reviewed a sender",
    ("POST", f"{_D}/protection/delegation/check"): "Checked the hosted record",
    ("POST", f"{_D}/protection/delegation/publish"): "Published a record at an empty hosted record",
    ("POST", f"{_D}/protection/changes/{{change_id}}/apply"): "Applied a policy change",
    ("POST", f"{_D}/protection/step-back"): "Stepped a policy back",
}

_VIEWS = {
    "/api/dmarc/trend": "Overview",
    "/api/dmarc/sender-inventory": "Senders",
    "/api/dmarc/detected-domains": "Detected domains",
    f"{_D}/rating": "Domain overview",
    f"{_D}/trend": "Domain overview",
    f"{_D}/dmarc/summary": "Domain overview",
    f"{_D}/checks": "DNS checks",
    f"{_D}/selectors": "DNS checks",
    f"{_D}/selectors/detected": "DNS checks",
    f"{_D}/dmarc/rua-check": "DNS checks",
    f"{_D}/dmarc/policy-builder": "Policy builder",
    f"{_D}/dns/mta-sts-builder": "DNS record builder",
    f"{_D}/dns/tls-rpt-builder": "DNS record builder",
    f"{_D}/dns/spf-builder": "DNS record builder",
    f"{_D}/dmarc/inbound": "Inbound mail",
    f"{_D}/dmarc/reports/by-day": "DMARC reports",
    f"{_D}/dmarc/reports/summary": "DMARC reports",
    f"{_D}/dmarc/reports/grouped": "DMARC reports",
    f"{_D}/dmarc/records/{{record_id}}": "DMARC report details",
    f"{_D}/left-out-reports": "Left-out reports",
    f"{_D}/dmarc/tls-rpt/summary": "TLS reports",
    f"{_D}/dmarc/tls-rpt/reports": "TLS reports",
    f"{_D}/dmarc/tls-rpt/by-sender": "TLS reports",
    "/api/ask-ai/prompt": "Ask AI question",
    "/api/users": "Team",
    "/api/sign-in-events": "Sign-in activity",
    "/api/organizations/current/trusted-reporters": "Trusted reporters",
    "/api/mailbox-connection/job-runs": "Report mailbox",
    "/api/dns-connections": "Protection",
    f"{_D}/protection": "Protection",
    f"{_D}/protection/changes": "Protection",
    "/api/msp/access": "Provider access",
    "/api/msp/access/log": "Provider access",
    "/api/msp/access/log/export": "Provider access, as CSV",
}

# Loaded with every page: says nothing about what someone looked at.
NOT_LOGGED = {
    "/api/auth/me",
    "/api/organizations/current",
    "/api/domains",
    "/api/domains/usage",
    "/api/domains/ranked",
    _D,
    "/api/dmarc/posture",
    "/api/action-queue",
    "/api/mailbox-connection",
    "/api/notifications",
    "/api/notifications/count",
    "/api/onboarding/status",
}

# Their own account, and the customer's sign-in settings: closed.
_CLOSED = re.compile(r"/api/auth/(?!me$).*|/api/organizations/current/sign-in(/.*)?")


@dataclass(frozen=True)
class Action:
    kind: str  # view | change
    text: str
    params: dict[str, str]


def _compiled(path: str) -> re.Pattern:
    return re.compile(re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path))


_CALCULATE_PATHS = [(method, _compiled(path)) for method, path in _CALCULATE]
_CHANGE_PATHS = [(method, _compiled(path), text) for (method, path), text in _CHANGES.items()]
_VIEW_PATHS = [(_compiled(path), text) for path, text in _VIEWS.items()]


def is_view(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def find(method: str, path: str) -> Action | None:
    """How the log calls this request; None when it isn't logged."""
    if is_view(method):
        for pattern, text in _VIEW_PATHS:
            if match := pattern.fullmatch(path):
                return Action("view", text, match.groupdict())
        return None
    for wanted, pattern, text in _CHANGE_PATHS:
        if method == wanted and (match := pattern.fullmatch(path)):
            return Action("change", text, match.groupdict())
    return None


def allowed(method: str, path: str, *, may_change: bool) -> bool:
    if _CLOSED.fullmatch(path):
        return False
    if is_view(method) or any(method == m and p.fullmatch(path) for m, p in _CALCULATE_PATHS):
        return True
    return may_change and find(method, path) is not None
