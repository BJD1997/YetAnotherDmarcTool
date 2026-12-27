"""One run = one organization's mailbox. Progress is committed incrementally
every COMMIT_BATCH_SIZE messages (not just once at the end) — a poll run
against a large backlog can take minutes, and holding thousands of inserts
in one uncommitted transaction means any interruption (container restart,
crash, OOM) loses *all* of it. mailbox_connections.delta_link is only
persisted in the FINAL commit though: advancing it early, before every
message in this run has actually been processed, would permanently skip
whatever hadn't been reached yet. If a run is interrupted after an interim
commit, the next run re-fetches the same message set (delta_link wasn't
advanced) — already-written reports are silently skipped via report_writer's
natural-key idempotency, so this only costs some redundant re-fetch/re-parse
work, never duplicate rows or lost reports.

On success, delta_link/job stats are committed together at the end; on
failure, a fresh session records the failure (rather than trying to reuse
the failed session's transaction, which SQLAlchemy will have expired/rolled
back) so mailbox_connections and job_runs reliably reflect what happened
even when the poll itself blew up partway through.

A Postgres session-level advisory lock, keyed per-org, prevents two runs for
the same org overlapping — this can genuinely happen (a manually-triggered
resync racing the scheduler's own interval trigger, or a worker restart
re-registering a job while a manual run from before the restart is still
in flight, as actually happened once during development: the same 4,500+
message backlog got fetched and parsed twice concurrently, wastefully but
harmlessly since report_writer's idempotency caught every duplicate). The
lock is held on its own dedicated connection, independent of the ORM
session(s) below — session-level advisory locks live on the physical
connection that acquired them, and this function's periodic commits would
otherwise risk SQLAlchemy handing back a *different* pooled connection
between commits, silently losing the lock mid-run."""

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import text

from app.config import settings
from app.db.rls import set_org_context
from app.db.session import async_session_factory, engine, lock_engine
from app.models.enums import ConsentStatus, JobStatus, JobType, MailboxKind, SyncStatus
from app.models.job_run import JobRun
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.organizations import get_organization
from app.repositories.domains import email_on_domains, verified_domain_names
from app.services.graph.mailbox_poller import (
    GraphUnavailableError,
    MessageTooLargeError,
    fetch_message_raw_mime,
    fetch_new_message_ids,
)
from app.services.gmail.poll import poll_gmail_mailbox
from app.services.imap.poll import poll_imap_mailbox
from app.services.ingestion import report_writer
from app.services.ingestion.parsedmarc_adapter import UnparseableReportError, in_parse_thread, parse_report_email
from app.services.ingestion.sender_auth import authenticate_report_sender

logger = logging.getLogger(__name__)

COMMIT_BATCH_SIZE = 100


def _empty_stats() -> dict:
    return {
        "messages_seen": 0,
        "aggregate_reports": 0,
        "forensic_reports": 0,
        "tls_rpt_policies": 0,
        "unverified_senders": 0,
        "errors": 0,
    }


def _advisory_lock_key(organization_id: uuid.UUID) -> int:
    # pg_advisory_lock takes a bigint; derive one deterministically from the
    # org's UUID rather than needing a round-trip to hash it DB-side.
    return int.from_bytes(organization_id.bytes[:8], "big", signed=True)


async def poll_org_mailbox(organization_id: uuid.UUID, tenant_id: str | None) -> None:
    lock_key = _advisory_lock_key(organization_id)
    async with (lock_engine or engine).connect() as lock_conn:
        got_lock = (
            await lock_conn.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": lock_key})
        ).scalar_one()
        # Advisory lock acquisition takes effect immediately server-side,
        # independent of transaction commit — but commit anyway so this
        # connection isn't sitting idle-in-transaction for the whole poll.
        await lock_conn.commit()
        if not got_lock:
            logger.info("mailbox poll for org %s already running elsewhere — skipping this trigger", organization_id)
            return
        try:
            await _do_poll(organization_id, tenant_id)
        finally:
            await lock_conn.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": lock_key})
            await lock_conn.commit()


async def _do_poll(organization_id: uuid.UUID, tenant_id: str | None) -> None:
    started_at = datetime.now(timezone.utc)
    stats = _empty_stats()

    try:
        async with async_session_factory() as db:
            await set_org_context(db, organization_id)

            connection = await get_org_mailbox_connection(db, organization_id)
            if connection is None or connection.consent_status != ConsentStatus.granted:
                return

            # Google: the shared service account can read any mailbox in a
            # Workspace that allowed it, so the domain must still be verified.
            if connection.kind == MailboxKind.google and not email_on_domains(
                connection.mailbox_address, await verified_domain_names(db, organization_id)
            ):
                raise RuntimeError(
                    "this mailbox's domain isn't verified any more: add its _yadt-verify TXT record again"
                )
            # Also refused when saved; this stops a connection from before
            # that check, or a hosted mailbox set up later. The operator
            # organization may use it: it sees every report anyway.
            if settings.is_hosted_mailbox(
                connection.mailbox_address, connection.imap_host, connection.imap_username
            ) and not (await get_organization(db, organization_id)).is_operator:
                raise RuntimeError(
                    "this is the server's shared reporting mailbox, which holds every organization's reports: "
                    "connect another mailbox, or use a hosted reporting address"
                )
            if connection.kind in (MailboxKind.imap, MailboxKind.google):
                poll = poll_imap_mailbox if connection.kind == MailboxKind.imap else poll_gmail_mailbox
                await poll(db, organization_id, connection, stats)
                connection = await get_org_mailbox_connection(db, organization_id)
                connection.last_sync_at = datetime.now(timezone.utc)
                connection.last_sync_status = SyncStatus.success
                connection.last_sync_error = None
                db.add(
                    JobRun(
                        job_type=JobType.mailbox_poll,
                        organization_id=organization_id,
                        status=JobStatus.success,
                        started_at=started_at,
                        finished_at=datetime.now(timezone.utc),
                        stats=stats,
                    )
                )
                await db.commit()
                return

            if tenant_id is None:
                raise RuntimeError("this organization has no Microsoft tenant ID for its Microsoft 365 mailbox")
            message_ids, new_delta_link = await fetch_new_message_ids(
                tenant_id=tenant_id, mailbox=connection.mailbox_address, delta_link=connection.delta_link
            )
            stats["messages_seen"] = len(message_ids)

            for i, message_id in enumerate(message_ids, start=1):
                try:
                    raw_mime = await fetch_message_raw_mime(
                        tenant_id=tenant_id, mailbox=connection.mailbox_address, message_id=message_id
                    )
                    parsed = await in_parse_thread(parse_report_email, raw_mime)
                except MessageTooLargeError as exc:
                    logger.warning("skipped message (org %s): %s", organization_id, exc)
                    stats["errors"] += 1
                    continue
                except UnparseableReportError:
                    stats["errors"] += 1
                    continue
                except GraphUnavailableError:
                    # Stop without advancing delta_link so the message is retried.
                    raise
                except Exception:
                    # A single inaccessible/malformed message shouldn't sink
                    # the rest of the batch — log and move on. If the mailbox
                    # or auth is genuinely broken, every message will fail
                    # this way and the pattern will be obvious in job_runs.
                    logger.exception("failed to fetch/parse message %s (org %s)", message_id, organization_id)
                    stats["errors"] += 1
                    continue

                # The report mailbox is public (it's the rua= address in DNS),
                # so the parsed content is attacker-controlled. A bad value
                # can fail here as a Postgres error that aborts the whole
                # transaction — the savepoint confines that to this message.
                # Without it the run fails, delta_link never advances, and
                # every future run re-fetches this message and fails again.
                try:
                    async with db.begin_nested():
                        written = await report_writer.write_report(
                            db, organization_id, parsed, message_id, authenticate_report_sender(raw_mime)
                        )
                except Exception:
                    logger.exception("failed to store report from message %s (org %s)", message_id, organization_id)
                    stats["errors"] += 1
                    continue
                for key, value in written.items():
                    stats[key] += value

                if i % COMMIT_BATCH_SIZE == 0:
                    await db.commit()
                    # Commit ends the transaction the RLS context was set
                    # in — re-set it before the next iteration touches any
                    # RLS-protected table again (see app/db/rls.py).
                    await set_org_context(db, organization_id)
                    logger.info(
                        "mailbox poll org %s: committed progress %d/%d messages",
                        organization_id, i, len(message_ids),
                    )

            connection.delta_link = new_delta_link
            connection.last_sync_at = datetime.now(timezone.utc)
            connection.last_sync_status = SyncStatus.success
            connection.last_sync_error = None

            db.add(
                JobRun(
                    job_type=JobType.mailbox_poll,
                    organization_id=organization_id,
                    status=JobStatus.success,
                    started_at=started_at,
                    finished_at=datetime.now(timezone.utc),
                    stats=stats,
                )
            )
            await db.commit()

    except Exception as exc:
        logger.exception("mailbox poll failed for org %s", organization_id)
        async with async_session_factory() as db:
            await set_org_context(db, organization_id)
            connection = await get_org_mailbox_connection(db, organization_id)
            if connection is not None:
                connection.last_sync_status = SyncStatus.error
                connection.last_sync_error = str(exc)[:2000]
            db.add(
                JobRun(
                    job_type=JobType.mailbox_poll,
                    organization_id=organization_id,
                    status=JobStatus.failure,
                    started_at=started_at,
                    finished_at=datetime.now(timezone.utc),
                    error_message=str(exc)[:2000],
                    stats=stats,
                )
            )
            await db.commit()
