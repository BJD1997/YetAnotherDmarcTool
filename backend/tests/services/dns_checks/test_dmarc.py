"""RFC 7489 DMARC checker — in particular the subdomain policy-inheritance
logic (_check_inherited_policy): a subdomain with no _dmarc record of its
own isn't automatically unprotected, it inherits the parent's sp=/p=. This
was a real bug fixed during development (subdomains were flagged as
"missing DMARC" even when a parent's p=reject already covered them)."""

from unittest.mock import patch

import pytest

from app.services.dns_checks import dmarc
from app.services.dns_checks.resolver import DnsLookupError
from app.services.report_destination import ReportDestination


@pytest.fixture(autouse=True)
def cnames(monkeypatch):
    """CNAMEs at _dmarc names; none unless a test adds one."""
    found: dict[str, str] = {}

    async def resolve_cname(name):
        return found.get(name)

    monkeypatch.setattr(dmarc, "resolve_cname", resolve_cname)
    return found


def _txt(records_by_name: dict[str, list[str]]):
    async def fake_resolve_txt_strict(name):
        if name not in records_by_name:
            raise AssertionError(f"unexpected lookup: {name}")
        return records_by_name[name]

    return _patch_both(fake_resolve_txt_strict)


def _patch_both(fake):
    """The own-record lookup lives in dmarc.py, the tree walk in
    dmarc_record.py: both read DNS through the same fake."""
    from contextlib import ExitStack

    stack = ExitStack()
    stack.enter_context(patch("app.services.dns_checks.dmarc.resolve_txt_strict", fake))
    stack.enter_context(patch("app.services.dns_checks.dmarc_record.resolve_txt_strict", fake))
    return stack


def _statuses(findings):
    return [f.status for f in findings]


@pytest.mark.parametrize(
    "policy_line,expected_status",
    [
        ("v=DMARC1; p=reject; rua=mailto:reports@example.com;", "pass"),
        ("v=DMARC1; p=quarantine; rua=mailto:reports@example.com;", "warn"),
        ("v=DMARC1; p=none; rua=mailto:reports@example.com;", "warn"),
        ("v=DMARC1; rua=mailto:reports@example.com;", "fail"),  # missing p=
    ],
)
async def test_own_record_policy_strength(policy_line, expected_status):
    with _txt({"_dmarc.example.com": [policy_line]}):
        findings = await dmarc.check("example.com")
    policy_findings = [f for f in findings if f.summary.startswith("Policy is") or f.summary.startswith("Missing")]
    assert policy_findings[0].status == expected_status


async def test_multiple_records_is_a_fail():
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject;", "v=DMARC1; p=none;"]}):
        findings = await dmarc.check("example.com")
    assert any(f.status == "fail" and "2 DMARC records" in f.summary for f in findings)


async def test_no_rua_is_a_warning():
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject;"]}):
        findings = await dmarc.check("example.com")
    assert any(f.status == "warn" and "No rua=" in f.summary for f in findings)


# --- Inheritance: the DNS tree walk (RFC 9989 §4.10) ---


async def test_subdomain_inherits_reject_from_parent():
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": ["v=DMARC1; p=reject;"]}):
        findings = await dmarc.check("sub.example.com")
    assert len(findings) == 1
    assert findings[0].status == "pass"
    assert "inherits p=reject" in findings[0].summary


async def test_subdomain_inherits_quarantine_as_warn():
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": ["v=DMARC1; p=quarantine;"]}):
        findings = await dmarc.check("sub.example.com")
    assert findings[0].status == "warn"
    assert "inherits p=quarantine" in findings[0].summary


async def test_subdomain_inherits_none_as_warn_monitoring_only():
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": ["v=DMARC1; p=none;"]}):
        findings = await dmarc.check("sub.example.com")
    assert findings[0].status == "warn"
    assert "monitoring only" in findings[0].summary


async def test_subdomain_prefers_explicit_sp_over_parent_p():
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": ["v=DMARC1; p=none; sp=reject;"]}):
        findings = await dmarc.check("sub.example.com")
    assert findings[0].status == "pass"
    assert "inherits sp=reject" in findings[0].summary


async def test_subdomain_with_no_parent_record_either_is_unprotected():
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": [], "_dmarc.com": []}):
        findings = await dmarc.check("sub.example.com")
    assert findings[0].status == "fail"
    assert findings[0].summary == "No DMARC record found"
    assert "nothing protects this domain" in findings[0].details["recommendation"]


async def test_apex_without_a_record_is_plain_missing():
    with _txt({"_dmarc.example.com": [], "_dmarc.com": []}):
        findings = await dmarc.check("example.com")
    assert findings[0].status == "fail"
    assert findings[0].summary == "No DMARC record found"


async def test_walks_past_missing_levels_to_the_first_record_without_a_suffix_list():
    # gtest.example.co.uk: neither the domain nor a parent in the
    # organization needs to be known; the walk finds example.co.uk.
    with _txt({
        "_dmarc.a.gtest.example.co.uk": [],
        "_dmarc.gtest.example.co.uk": [],
        "_dmarc.example.co.uk": ["v=DMARC1; p=reject;"],
    }):
        findings = await dmarc.check("a.gtest.example.co.uk")
    assert findings[0].status == "pass"
    assert "inherits p=reject from example.co.uk" in findings[0].summary


async def test_own_record_takes_priority_over_parent_even_when_both_exist():
    with _txt({"_dmarc.sub.example.com": ["v=DMARC1; p=reject; rua=mailto:x@sub.example.com;"], "_dmarc.example.com": ["v=DMARC1; p=none;"]}):
        findings = await dmarc.check("sub.example.com")
    # should score its OWN record (reject), never touching the parent lookup
    assert any(f.status == "pass" and f.summary == "Policy is p=reject" for f in findings)


async def test_lookup_error_on_own_domain_is_error_not_fail():
    async def raise_error(name):
        raise DnsLookupError("timeout")

    with patch("app.services.dns_checks.dmarc.resolve_txt_strict", raise_error):
        findings = await dmarc.check("example.com")
    assert findings == [dmarc.Finding(status="error", summary="DMARC lookup failed: timeout")]


async def test_parent_lookup_error_is_error_not_fail():
    async def fake(name):
        if name == "_dmarc.sub.example.com":
            return []
        raise DnsLookupError("timeout")

    with _patch_both(fake):
        findings = await dmarc.check("sub.example.com")
    assert findings[0].status == "error"
    assert "couldn't check the parent domains' policy" in findings[0].summary


# --- rua=/ruf= vs. the org's own configured mailbox ---


async def test_rua_mismatch_is_a_warn():
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:old-vendor@example.com;"]}):
        findings = await dmarc.check("example.com", destination=ReportDestination.single("reports@example.com"))
    assert any(f.status == "warn" and "rua= doesn't include your report address" in f.summary for f in findings)
    # The existing presence finding is untouched — additional, not replaced.
    assert any(f.status == "pass" and "Aggregate reports (rua) configured" in f.summary for f in findings)


async def test_rua_match_has_no_mismatch_finding():
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:reports@example.com;"]}):
        findings = await dmarc.check("example.com", destination=ReportDestination.single("reports@example.com"))
    assert not any("doesn't include your report address" in f.summary for f in findings)


async def test_no_mismatch_finding_when_rua_points_at_the_hosted_address():
    dest = ReportDestination(address="reports@example.com", accepted=("reports@example.com", "reports+abc@hosted.example"))
    records = {
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:reports+abc@hosted.example;"],
        # RFC 7489 §7.1 authorization for the report address on another domain.
        "example.com._report._dmarc.hosted.example": ["v=DMARC1"],
    }
    with _txt(records):
        findings = await dmarc.check("example.com", destination=dest)
    assert not any("doesn't include your report address" in f.summary for f in findings)


async def test_no_destination_given_means_no_mismatch_finding():
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:old-vendor@example.com;"]}):
        findings = await dmarc.check("example.com")
    assert not any("doesn't include your report address" in f.summary for f in findings)


async def test_ruf_mismatch_is_a_warn(monkeypatch):
    monkeypatch.setattr(dmarc.settings, "forensic_reports_enabled", True)
    # Same domain as the record itself, so this doesn't also trigger the
    # unrelated RFC 7489 §7.1 external-authorization lookup — that's
    # covered by its own tests, not what's under test here.
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:reports@example.com; ruf=mailto:forensics@example.com;"]}):
        findings = await dmarc.check("example.com", destination=ReportDestination.single("reports@example.com"))
    assert any(f.status == "warn" and "ruf= doesn't include your report address" in f.summary for f in findings)

    monkeypatch.setattr(dmarc.settings, "forensic_reports_enabled", False)
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:reports@example.com; ruf=mailto:forensics@example.com;"]}):
        findings = await dmarc.check("example.com", destination=ReportDestination.single("reports@example.com"))
    assert not any("ruf=" in f.summary for f in findings)


async def test_ruf_not_configured_means_no_mismatch_finding():
    # ruf= is optional and its absence isn't flagged at all — nothing to
    # compare a mailbox against when it was never configured.
    with _txt({"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:reports@example.com;"]}):
        findings = await dmarc.check("example.com", destination=ReportDestination.single("reports@example.com"))
    assert not any("ruf=" in f.summary and "doesn't include" in f.summary for f in findings)


async def test_the_record_itself_is_kept_on_the_policy_finding():
    record = "v=DMARC1; p=quarantine; rua=mailto:reports@example.com"
    with _txt({"_dmarc.example.com": [record]}):
        findings = await dmarc.check("example.com")
    assert [f.details["record"] for f in findings if "record" in f.details] == [record]
    assert findings[0].details["recommendation"]


async def test_a_cname_to_a_name_without_a_record_is_no_dmarc_record(cnames):
    cnames["_dmarc.example.com"] = "example.com._dmarc.operator.example"
    with _txt({"_dmarc.example.com": [], "_dmarc.com": []}):
        findings = await dmarc.check("example.com")
    assert [(f.status, f.summary) for f in findings] == [(
        "fail",
        "No DMARC record: _dmarc.example.com is a CNAME to example.com._dmarc.operator.example, "
        "and that name has no DMARC record",
    )]


async def test_a_subdomain_behind_an_empty_cname_says_both(cnames):
    cnames["_dmarc.sub.example.com"] = "sub.example.com._dmarc.operator.example"
    with _txt({"_dmarc.sub.example.com": [], "_dmarc.example.com": ["v=DMARC1; p=reject"]}):
        findings = await dmarc.check("sub.example.com")
    assert _statuses(findings) == ["fail", "pass"]
    assert findings[0].summary.startswith("No DMARC record: _dmarc.sub.example.com is a CNAME")
    assert "inherits p=reject" in findings[1].summary
