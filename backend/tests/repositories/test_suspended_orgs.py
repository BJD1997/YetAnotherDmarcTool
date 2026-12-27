"""A suspended organization gets no mailbox polls, DNS checks or
verification attempts."""

from datetime import datetime, timedelta, timezone

from app.models.domain import Domain
from app.models.enums import ConsentStatus, DomainVerificationStatus, MailboxKind, OrganizationStatus
from app.models.mailbox_connection import MailboxConnection
from app.models.organization import Organization
from app.repositories.dns_checks import list_domains_due_for_check
from app.repositories.domains import list_pending_domains
from app.repositories.mailbox_connections import list_orgs_with_granted_mailbox_connections

from tests.conftest import seed_org_and_user


async def test_suspended_organizations_are_left_out_of_the_sweeps(api):
    _client, owner_factory = api
    org, _user = await seed_org_and_user(owner_factory)
    async with owner_factory() as db:
        verified = Domain(organization_id=org.id, name="verified.example", verification_status=DomainVerificationStatus.verified)
        pending = Domain(organization_id=org.id, name="pending.example", verification_status=DomainVerificationStatus.pending)
        db.add_all([verified, pending])
        db.add(MailboxConnection(
            organization_id=org.id, kind=MailboxKind.imap, consent_status=ConsentStatus.granted,
            mailbox_address="reports@verified.example",
        ))
        await db.commit()

    async def _listed():
        async with owner_factory() as db:
            return (
                org.id in {row[0] for row in await list_orgs_with_granted_mailbox_connections(db)},
                verified.id in await list_domains_due_for_check(db, datetime.now(timezone.utc) - timedelta(hours=6)),
                pending.id in {d.id for d in await list_pending_domains(db)},
            )

    assert await _listed() == (True, True, True)
    async with owner_factory() as db:
        (await db.get(Organization, org.id)).status = OrganizationStatus.suspended
        await db.commit()
    assert await _listed() == (False, False, False)
