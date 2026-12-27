"""Was a report email really sent by who it says? Anyone can mail a DMARC
reporting address, so a report's own claims (org_name, report_id) prove
nothing. The evidence is the receiving mailbox's own verdict on the email,
from headers Exchange Online stamps on inbound mail. Three facts are recorded
per report:

- origin: "external" when the email came from outside the tenant
  (X-MS-Exchange-Organization-AuthAs: Anonymous — Exchange strips
  X-MS-Exchange-Organization-* headers from external mail, so this can't be
  forged from outside), otherwise "internal". Internal mail never gets EOP's
  verdict, so any Authentication-Results on it could be self-written.
- dmarc: the DMARC result in the FIRST Authentication-Results header (the
  receiving server prepends its own; one a forger wrote sits below it), or
  "missing".
- matches_reporter: whether the authenticated From domain belongs to the
  reporter the report names (reporter_matches); None when the report names
  none (forensic reports).

Those prove who sent a report, not that the sender is a mail receiver that
ever saw the domain's mail: anyone can register a domain, pass DMARC for it
and name it as the reporter. So a report also only counts when its sending
domain is a known reporter — KNOWN_REPORTERS, or one the organization trusts
(TrustedReporter). Both match the exact sending domain, never its
organizational domain: yahoo.com or mail.ru are also free-mailbox domains
anyone can pass DMARC for, their report systems' dmarc.yahoo.com or
corp.mail.ru aren't.

decide() turns those into counted / left out under the organization's
report_sender_check setting; decide_sql() is the same rule for re-evaluating
stored reports when the setting or the trusted reporters change.
"""

import email
import email.utils
import re
from dataclasses import dataclass, replace

from parsedmarc.utils import get_base_domain
from sqlalchemy import and_, case, exists, false, null, or_, select, true

from app.models.enums import ReportSenderCheck
from app.models.trusted_reporter import TrustedReporter

# bestguesspass: Microsoft's verdict when the sender publishes no DMARC
# record but SPF/DKIM would have passed with alignment.
_PASSING = {"pass", "bestguesspass"}
PASSING_DMARC = frozenset(_PASSING)
_RESINFO_RE = re.compile(r"^([a-z0-9-]+)\s*=\s*([a-z0-9-]+)", re.IGNORECASE)
_PROPERTY_RE = re.compile(r"(?:^|\s)([a-z0-9-]+\.[a-z0-9.-]+)\s*=\s*([^\s]+)", re.IGNORECASE)


# Sending domains of the large reporters' report systems, counted without
# the organization having to trust them first. Only domains nobody outside
# the provider can send from (no consumer mailboxes); the migration that
# introduced this (0040_trusted_reporters) froze a copy of this set.
KNOWN_REPORTERS = frozenset({"google.com", "microsoft.com", "dmarc.yahoo.com", "corp.mail.ru"})

# Domains anyone can get a mailbox on and pass DMARC for: trusting one would
# let anybody add reports again, so they can never be trusted. Exact domains
# only: a provider's report system on a subdomain (dmarc.zoho.com) can be.
FREE_MAILBOX_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "ymail.com", "aol.com", "icloud.com", "me.com", "mac.com", "gmx.com", "gmx.net", "gmx.de", "web.de",
    "mail.com", "mail.ru", "yandex.ru", "yandex.com", "proton.me", "protonmail.com", "zoho.com", "hey.com",
    "pm.me", "tutanota.com", "tuta.io", "fastmail.com", "mailbox.org", "posteo.de", "t-online.de",
    "freenet.de", "orange.fr", "free.fr", "laposte.net", "sfr.fr", "libero.it", "virgilio.it", "seznam.cz",
    "wp.pl", "o2.pl", "interia.pl", "onet.pl", "qq.com", "163.com", "126.com", "naver.com", "daum.net",
    "rediffmail.com", "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "btinternet.com",
    "ziggo.nl", "kpnmail.nl", "planet.nl", "home.nl", "xs4all.nl", "hetnet.nl", "telenet.be", "skynet.be",
    "bluewin.ch", "rambler.ru", "bk.ru", "inbox.ru", "list.ru", "ukr.net", "inbox.lv",
})
# Brands with a free mailbox under many country endings (hotmail.de, yahoo.co.uk, ...).
FREE_MAILBOX_BRANDS = frozenset({"hotmail", "outlook", "live", "msn", "yahoo", "ymail", "aol", "gmx", "yandex"})


def can_be_trusted(domain: str) -> bool:
    domain = domain.strip().lower().rstrip(".")
    return domain not in FREE_MAILBOX_DOMAINS and domain.split(".", 1)[0] not in FREE_MAILBOX_BRANDS

# Large reporters that legitimately send from a different organizational
# domain than the one in their report's contact address:
# sender's organizational domain -> organizational domains it may report for.
_REPORTER_ALIASES = {
    "yahoo.com": {"yahooinc.com"},  # From dmarc.yahoo.com, contact dmarchelp@yahooinc.com
}


@dataclass(frozen=True)
class SenderAuth:
    # All None: not checked (no email at hand). Otherwise origin is set.
    origin: str | None
    dmarc: str | None
    domain: str | None
    matches_reporter: bool | None = None

    def for_reporter(self, claimed: list[str]) -> "SenderAuth":
        """Records whether the sender is the reporter the report names."""
        if self.origin is None or not claimed:
            return self
        return replace(self, matches_reporter=reporter_matches(self.domain, claimed))


UNCHECKED = SenderAuth(origin=None, dmarc=None, domain=None)


def _trusted_here(sender: SenderAuth, trusted: frozenset[str]) -> bool:
    return sender.domain in trusted and can_be_trusted(sender.domain)


def is_known_reporter(sender: SenderAuth, trusted: frozenset[str] = frozenset()) -> bool:
    return sender.domain is not None and (sender.domain in KNOWN_REPORTERS or _trusted_here(sender, trusted))


def is_authentic_reporter(sender: SenderAuth) -> bool:
    """Passed DMARC as the reporter the report names, trusted or not."""
    return sender.origin == "external" and sender.dmarc in _PASSING and sender.matches_reporter is True


def decide(mode: ReportSenderCheck, sender: SenderAuth, trusted: frozenset[str] = frozenset()) -> bool | None:
    """Counted (True), left out (False), or not checked (None). trusted: the
    organization's TrustedReporter domains."""
    if sender.origin is None:
        return None
    if mode == ReportSenderCheck.off:
        return True
    if sender.origin != "external" or sender.matches_reporter is False:
        return False
    passed = sender.dmarc in _PASSING
    if mode == ReportSenderCheck.strict:
        return passed and is_known_reporter(sender, trusted)
    # A reporter the organization trusted needs a DMARC pass: without a
    # DMARC record, anyone could send as it.
    return (sender.domain in KNOWN_REPORTERS and sender.dmarc != "fail") or (passed and _trusted_here(sender, trusted))


def left_out_reason(sender: SenderAuth, trusted: frozenset[str] = frozenset()) -> str:
    """Why a report was left out, in the words the review list shows."""
    who = sender.domain or "an unknown sender"
    if sender.origin == "unrecognized":
        return "Not checked by your IMAP mail server (its Authentication-Results ID didn't match the one in Settings)"
    if sender.origin != "external":
        return "Sent from inside your Microsoft 365 organization"
    if sender.matches_reporter is False:
        return f"Sent by {who}, not by the reporter it names"
    if sender.dmarc == "fail":
        return f"Failed DMARC for {who}"
    if not is_known_reporter(sender, trusted):
        return f"Sent by {who}, a reporter you haven't trusted yet"
    return f"Didn't pass DMARC for {who} (result: {sender.dmarc})"


def decide_sql(mode: ReportSenderCheck, model):
    """decide() as a SQL expression over a report table's sender_* columns,
    with the organization's trusted reporters looked up per row."""
    if mode == ReportSenderCheck.off:
        counted = true()
    else:
        external = model.sender_origin == "external"
        matches = model.sender_matches_reporter.is_not(False)
        passed = model.sender_dmarc.in_(sorted(_PASSING))
        built_in = model.sender_domain.in_(sorted(KNOWN_REPORTERS))
        # Only domains can_be_trusted allows get a TrustedReporter row (the
        # routes check it, 0053 removed older ones).
        trusted = exists(
            select(TrustedReporter.id).where(
                TrustedReporter.organization_id == model.organization_id,
                TrustedReporter.domain == model.sender_domain,
            )
        )
        if mode == ReportSenderCheck.strict:
            counted = and_(external, passed, matches, or_(built_in, trusted))
        else:
            counted = and_(
                external, matches,
                or_(and_(built_in, model.sender_dmarc.is_distinct_from("fail")), and_(passed, trusted)),
            )
    return case((model.sender_origin.is_(None), null()), (counted, true()), else_=false())


def _organizational(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    return get_base_domain(domain) or domain


def reporter_matches(sender_domain: str | None, claimed: list[str]) -> bool:
    if not sender_domain:
        return False
    sender = _organizational(sender_domain)
    allowed = {sender} | _REPORTER_ALIASES.get(sender, set())
    return any(_organizational(c) in allowed for c in claimed if c)


def claimed_domain(value: str | None) -> str | None:
    """A domain from a report's contact field: an email address, a mailto:
    or https:// URI, or a bare domain name. None if it's none of those
    (e.g. an organization name like "Google Inc.")."""
    if not value:
        return None
    value = value.strip().lower()
    if value.startswith("mailto:"):
        value = value[7:]
    if "@" in value:
        return value.rpartition("@")[2] or None
    if "://" in value:
        value = value.split("://", 1)[1].split("/", 1)[0]
    return value if "." in value and " " not in value else None


_AUTHSERV_ID_RE = re.compile(r"\s*([^\s;]+)")


def authserv_id(header_value: str) -> str | None:
    """The authserv-id an Authentication-Results header starts with (RFC 8601
    section 2.2): who did the checks, for example mx.google.com."""
    match = _AUTHSERV_ID_RE.match(header_value or "")
    return match.group(1).lower() if match else None


def top_authserv_id(raw_mime: bytes) -> str | None:
    results = email.message_from_bytes(raw_mime).get_all("Authentication-Results") or []
    return authserv_id(str(results[0])) if results else None


def _same_server(header_id: str | None, confirmed: str) -> bool:
    """Whether an Authentication-Results ID belongs to the confirmed mail
    server. Some providers sign each check with its own ID under one domain
    (bimi.provider.example, dmarc.provider.example, ...), so siblings of the
    confirmed ID count too, as long as they share at least two labels."""
    if not header_id:
        return False
    if header_id == confirmed:
        return True
    parent = confirmed.partition(".")[2]
    return "." in parent and header_id.endswith("." + parent)


def _strip_comments_and_quotes(value: str) -> str | None:
    """Removes RFC 5322 comments (nested) and quoted strings, which carry
    sender-chosen text such as the envelope sender. Quotes inside a comment
    are tracked too, so a ')' in a quoted address doesn't end it. None when
    they don't balance."""
    out, depth, quoted, escaped = [], 0, False, False
    for ch in value:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (quoted or depth):
            escaped = True
            continue
        if quoted:
            quoted = ch != '"'
            continue
        if ch == '"':
            quoted = True
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            if not depth:
                return None
            depth -= 1
            continue
        if not depth:
            out.append(ch)
    return None if depth or quoted else "".join(out)


AMBIGUOUS = ("ambiguous", None)


def dmarc_result(header_value: str) -> tuple[str, str | None] | None:
    """The dmarc method's result and its header.from in one
    Authentication-Results header (RFC 8601), or None when it has none.
    AMBIGUOUS when the header can't be read one way only: unbalanced
    comments or quotes, or more than one dmarc result."""
    stripped = _strip_comments_and_quotes(" ".join(str(header_value).split()))
    if stripped is None:
        return AMBIGUOUS
    found = []
    for part in stripped.split(";"):
        part = part.strip()
        match = _RESINFO_RE.match(part)
        if not match or match.group(1).lower() != "dmarc":
            continue
        props = {k.lower(): v for k, v in _PROPERTY_RE.findall(part[match.end():])}
        header_from = props.get("header.from")
        found.append((match.group(2).lower(), header_from.strip().lower().rstrip(".") if header_from else None))
    if len(found) > 1:
        return AMBIGUOUS
    return found[0] if found else None


def _own_checks(results: list[str], confirmed: str) -> list[str]:
    """The headers the mailbox's own server added: the run at the top with
    its ID. A sender's fake ones can only sit below them."""
    own = []
    for header in results:
        if not _same_server(authserv_id(header), confirmed):
            break
        own.append(header)
    return own


def from_domain(raw_headers: bytes) -> str | None:
    return _from_domain(email.message_from_bytes(raw_headers))


def _from_domain(msg) -> str | None:
    try:
        address = email.utils.parseaddr(str(msg.get("From") or ""))[1]
    except (RecursionError, ValueError):
        return None
    return address.rpartition("@")[2].strip().lower().rstrip(".") or None


def authenticate_report_sender(raw_mime: bytes, *, imap_authserv_id: str | None = None) -> SenderAuth:
    """imap_authserv_id: for a message read over IMAP, the ID of the
    mailbox's own mail server. Only the Authentication-Results headers at
    the top with that ID are believed: a sender can put fake ones in their
    message, but the receiving server adds its own on top (RFC 8601
    section 5). Within them, the first DMARC result counts. The sender
    domain is the header.from of that result; it has to match the From
    header."""
    msg = email.message_from_bytes(raw_mime)
    results = [str(h) for h in msg.get_all("Authentication-Results") or []]
    trusted = results[:1]

    if imap_authserv_id is not None:
        trusted = _own_checks(results, imap_authserv_id.lower()) if imap_authserv_id else []
        # IMAP: the mailbox's own server vouched for the result, or nobody did.
        origin = "external" if trusted else "unrecognized"
    else:
        # Required, not just "not internal": its absence means the email
        # didn't arrive through Exchange Online's inbound path at all.
        auth_as = (msg.get("X-MS-Exchange-Organization-AuthAs") or "").strip().lower()
        origin = "external" if auth_as == "anonymous" else "internal"

    verdict = next((r for r in (dmarc_result(h) for h in trusted) if r), None)
    dmarc, domain = verdict if verdict and verdict != AMBIGUOUS else ("missing", None)
    if domain is not None and domain != _from_domain(msg):
        dmarc, domain = "missing", None
    return SenderAuth(origin=origin, dmarc=dmarc, domain=domain)
