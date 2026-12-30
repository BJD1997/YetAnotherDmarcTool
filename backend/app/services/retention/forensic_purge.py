"""RUF (forensic report) raw-message retention — nulls out
dmarc_forensic_reports.raw_message (and the other fields that can carry
fragments of an actual failing message: authentication_results is just
headers/results text, not message content, so it's left alone) once a row
is older than RETENTION_DAYS. Structured metadata (source IP, dates,
reported_domain) is kept indefinitely for analytics — this is purely about
bounding how long potentially-PII-bearing message content sticks around,
per the confirmed compliance decision (see the plan).

Runs cross-org in one sweep (the is_platform_admin RLS bypass, same
mechanism the scheduler's own org-listing query uses) since this is a pure
background maintenance task with no single-org request context to scope it
to."""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import set_platform_admin_context
from app.db.session import async_session_factory
from app.repositories.dmarc_reports import (
    delete_unverified_reports_older_than,
    purge_forensic_raw_messages_older_than,
)
from app.repositories import msp as msp_repo
from app.repositories.sign_in_events import delete_sign_in_events_older_than
from app.repositories.source_identification import delete_identities_resolved_before

logger = logging.getLogger(__name__)

RETENTION_DAYS = 30
# Reports the sender check left out, and the sign-in and MSP logs.
UNVERIFIED_REPORT_RETENTION_DAYS = 90
SIGN_IN_EVENT_RETENTION_DAYS = 365
UNATTRIBUTED_SIGN_IN_EVENT_RETENTION_DAYS = 30
# Sender lookups shared by all organizations: one not refreshed this long
# belongs to an address no report has shown in a while.
IDENTITY_RETENTION = timedelta(days=90)


async def purge_old_forensic_raw_messages(db: AsyncSession) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    return await purge_forensic_raw_messages_older_than(db, cutoff)


async def run_retention_purge() -> None:
    async with async_session_factory() as db:
        await set_platform_admin_context(db, is_admin=True)
        purged = await purge_old_forensic_raw_messages(db)
        now = datetime.now(timezone.utc)
        unverified = await delete_unverified_reports_older_than(
            db, now - timedelta(days=UNVERIFIED_REPORT_RETENTION_DAYS)
        )
        events = await delete_sign_in_events_older_than(
            db,
            now - timedelta(days=SIGN_IN_EVENT_RETENTION_DAYS),
            unattributed_cutoff=now - timedelta(days=UNATTRIBUTED_SIGN_IN_EVENT_RETENTION_DAYS),
        )
        visits = await msp_repo.delete_older_than(db, now - timedelta(days=SIGN_IN_EVENT_RETENTION_DAYS))
        identities = await delete_identities_resolved_before(db, now - IDENTITY_RETENTION)
        await db.commit()
        if purged:
            logger.info("purged raw_message from %d forensic report(s) older than %d days", purged, RETENTION_DAYS)
        if unverified:
            logger.info("deleted %d left-out report(s) older than %d days", unverified, UNVERIFIED_REPORT_RETENTION_DAYS)
        if events:
            logger.info("deleted %d old sign-in event(s)", events)
        if visits:
            logger.info("deleted %d old line(s) of the MSP log", visits)
        if identities:
            logger.info("deleted %d sender lookup(s) not refreshed in %d days", identities, IDENTITY_RETENTION.days)
