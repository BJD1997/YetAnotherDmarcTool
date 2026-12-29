"""Report rows in the database for the protection tests."""

import random
import uuid
from datetime import datetime, timedelta, timezone

from app.models.dmarc_aggregate import DmarcAggregateRecord, DmarcAggregateReport
from app.models.domain import Domain
from app.models.enums import AuthResult, Disposition, DomainVerificationStatus
from app.models.source_ip_identity import SourceIpIdentity


def new_ip() -> str:
    """source_ip_identities isn't emptied between tests."""
    return f"100.{random.randint(64, 127)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


async def add_domain(db, org, name="example.nl", **fields) -> Domain:
    domain = Domain(
        organization_id=org.id, name=name, verification_status=DomainVerificationStatus.verified, **fields
    )
    db.add(domain)
    await db.flush()
    return domain


async def add_report(db, domain, *, days_ago=1, reporter="google.com", policy="none", verified=None, about=None,
                     sp=None, adkim=None, aspf=None):
    now = datetime.now(timezone.utc)
    begin = (now - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
    report = DmarcAggregateReport(
        organization_id=domain.organization_id, domain_id=domain.id, report_id=str(uuid.uuid4()), org_name=reporter,
        date_range_begin=begin, date_range_end=begin + timedelta(days=1), policy_published_domain=about or domain.name,
        policy_p=policy, policy_sp=sp, policy_adkim=adkim, policy_aspf=aspf, sender_verified=verified, received_at=now,
        created_at=now,
    )
    db.add(report)
    await db.flush()
    return report


def add_row(db, report, ip, *, count=1, dkim=False, spf=False, header_from=None, auth=None, reasons=None,
            disposition=Disposition.none, envelope_from=None):
    db.add(DmarcAggregateRecord(
        organization_id=report.organization_id, report_id=report.id, domain_id=report.domain_id,
        sender_verified=report.sender_verified, source_ip=ip, count=count, disposition=disposition,
        dkim_result=AuthResult.pass_ if dkim else AuthResult.fail,
        spf_result=AuthResult.pass_ if spf else AuthResult.fail,
        header_from=header_from or report.policy_published_domain, envelope_from=envelope_from,
        auth_results=auth or {}, policy_evaluated_reasons=reasons, created_at=report.created_at,
    ))


def add_identity(db, ip, ptr, *, confirmed):
    db.add(SourceIpIdentity(
        source_ip=ip, ptr_hostname=ptr, service_label=ptr if confirmed else ip,
        match_method="ptr_domain" if confirmed else "ip_fallback", fcrdns_valid=confirmed,
        resolved_at=datetime.now(timezone.utc),
    ))
