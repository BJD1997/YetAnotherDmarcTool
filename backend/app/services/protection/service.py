"""Protection for one domain as the app shows it, the daily job, and the
only code that changes a domain's DMARC record: apply_change and step_back."""

import asyncio
import dataclasses
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import session as db_session
from app.db.rls import set_org_context, set_platform_admin_context
from app.models.domain import Domain
from app.models.enums import DomainVerificationStatus, OrganizationStatus, ProtectionMode
from app.models.organization import Organization
from app.models.protection import PolicyChange
from app.repositories import protection as repo
from app.repositories.dmarc_reports import latest_published_tags_for_domain
from app.repositories.mailbox_connections import get_org_mailbox_connection
from app.repositories.notifications import insert_if_new, subject_keys
from app.services.dns_checks.dmarc_record import fetch_current_dmarc_record, parse_dmarc_tags, remember_record
from app.services.dns_checks.resolver import DnsLookupError
from app.services.ingestion.clean_values import policy as clean_policy
from app.services.jobs.advisory_lock import try_advisory_lock
from app.services.notifications.kinds import (
    POLICY_CHANGED,
    POLICY_STEPPED_BACK,
    PROTECTION_ATTENTION,
    PROTECTION_PROPOSAL,
)
from app.services.protection import hosted_record, loader, watch
from app.services.protection import memory as mem
from app.services.protection.engine import analyse, to_dict
from app.services.protection.types import Decision
from app.services.rating.domain_rating import min_messages_to_enforce, rating_window_days
from app.services.rating.thresholds import POLICY_STABILITY_MIN_DAYS
from app.services.report_destination import report_destination

logger = logging.getLogger(__name__)

PROTECTION_SHADOW_INTERVAL_SECONDS = 24 * 3600
STORED_FOR = timedelta(hours=24)
# After a change to the record, in either direction, no step up for this long.
STEP_GUARD_DAYS = POLICY_STABILITY_MIN_DAYS
# Read-backs after a write the name servers didn't show yet.
CONFIRM_RETRIES = 3
CONFIRM_RETRY_SECONDS = 2.0
_SHADOW_LOCK_KEY = 0x50524F54  # "PROT"
_P_TAG = re.compile(r"(?i)(^|;)(\s*p\s*=\s*)[^;]*")

SWITCH_OFF = "DNS changes are not switched on for this organization."
NOT_DELEGATED = "Create the CNAME for _dmarc first. See Hosted record on this page."
SUPERSEDED = "A newer analysis replaced this proposal."
CHANGED_OUTSIDE = "The record was changed outside YADT."
ADMIN_ONLY = "Only an admin of your provider can change DNS."
ORG_ADMIN_ONLY = "Only an admin can change DNS."
NO_REPORT_ADDRESS = "Set a report address first. A record without one would end the reports."
NOT_CONFIGURED = "Hosted records are not set up on this server."
NO_CNAME_YET = "Don't create the CNAME yet."
NOT_A_PROPOSAL = "This change is not a proposal anymore."
EMPTY_HOSTED = "The hosted record is empty: this domain has no DMARC record now. See Hosted record on this page."
RESTORED = "The hosted record was empty. YADT put back the last record it saw."
NOT_EMPTY = "The hosted record is not empty anymore."
RECORD_CHANGED = "The record to publish is not the one shown anymore. Load the page again."


class Refused(Exception):
    """Nothing was written and nothing changed."""


@dataclass(frozen=True)
class Published:
    """The domain's own DMARC record in DNS right now."""

    raw: str | None  # None: it has none
    lookup_failed: bool = False
    # No record, and _dmarc is a CNAME to the domain's hosted record.
    hosted_empty: bool = False


async def fetch_published(domain_name: str) -> Published:
    try:
        record = await fetch_current_dmarc_record(domain_name)
        if record is None:
            return Published(None, hosted_empty=await hosted_record.points_at_target(domain_name))
    except (DnsLookupError, TimeoutError):
        return Published(None, lookup_failed=True)
    return Published(record.raw)


def with_policy(raw: str, policy: str) -> str:
    """The same record with another p=; every other tag stays as it is."""
    if _P_TAG.search(raw):
        return _P_TAG.sub(lambda m: f"{m.group(1)}{m.group(2)}{policy}", raw, count=1)
    version, _, rest = raw.partition(";")
    return f"{version.strip()}; p={policy};{rest}".rstrip("; ") if rest.strip() else f"{version.strip()}; p={policy}"


async def _new_record(db: AsyncSession, domain: Domain, policy: str) -> str | None:
    """A first record for the domain. None without a report address: a
    record without rua= would end the reports."""
    destination = report_destination(domain, await get_org_mailbox_connection(db, domain.organization_id))
    if destination is None:
        return None
    return f"v=DMARC1; p={policy}; rua=mailto:{destination.address}"


async def _switch_on(db: AsyncSession, organization_id: uuid.UUID) -> bool:
    """Read from the database each time: the session may hold an older row."""
    query = select(Organization.dns_changes_enabled).where(Organization.id == organization_id)
    return bool((await db.execute(query)).scalar_one_or_none())


async def _domain(db: AsyncSession, domain_id: uuid.UUID) -> Domain | None:
    query = select(Domain).where(Domain.id == domain_id).execution_options(populate_existing=True)
    return (await db.execute(query)).scalar_one_or_none()


async def _outside(db: AsyncSession, organization_id: uuid.UUID, call):
    """A DNS or provider call with no transaction open. What was done so
    far is committed first."""
    await db.commit()
    try:
        return await call
    finally:
        await set_org_context(db, organization_id)


async def _save_domain(db: AsyncSession, domain: Domain) -> None:
    await db.flush()
    await db.refresh(domain)


async def _notify(db: AsyncSession, domain: Domain, kind: str, subject: str, title: str, detail: str) -> None:
    await insert_if_new(
        db, domain.organization_id, kind, subject, domain.id, {"domain_name": domain.name, "title": title, "detail": detail}
    )


def change_out(change: PolicyChange | None) -> dict | None:
    if change is None:
        return None
    return {
        "id": str(change.id),
        "created_at": change.created_at.isoformat(),
        "kind": change.kind,
        "mode": change.mode,
        "status": change.status,
        "old_record": change.old_record,
        "new_record": change.new_record,
        "old_policy": change.old_policy,
        "new_policy": change.new_policy,
        "reasons": change.reasons,
        "actor": change.actor,
        "error": change.error,
        "applied_at": change.applied_at.isoformat() if change.applied_at else None,
        "verified_at": change.verified_at.isoformat() if change.verified_at else None,
    }


# --- analysis ---


async def _recent_change_hold(db: AsyncSession, domain_id: uuid.UUID, today: date) -> str | None:
    back = await repo.latest_step_back(db, domain_id)
    if back is not None and (today - back.created_at.date()).days < STEP_GUARD_DAYS:
        until = back.created_at.date() + timedelta(days=STEP_GUARD_DAYS)
        why = f" {back.reasons[0]}" if back.reasons else ""
        return (
            f"Stepped back to p={back.new_policy} on {back.created_at.date().isoformat()}.{why} "
            f"No new step up before {until.isoformat()}."
        )
    up = await repo.latest_applied_live_step_up(db, domain_id)
    if up is not None and up.applied_at is not None and (today - up.applied_at.date()).days < STEP_GUARD_DAYS:
        return (
            f"p={up.new_policy} was published on {up.applied_at.date().isoformat()}. "
            f"It has to hold for {STEP_GUARD_DAYS} days before the next step up."
        )
    return None


def _back_record(step: PolicyChange) -> str:
    """The record from before a step up. A domain that had no record gets
    the same record with the old policy."""
    return step.old_record or with_policy(step.new_record, step.old_policy or "none")


def _rank(policy: str | None) -> int:
    policy = (policy or "none").lower()
    return watch.ORDER.index(policy) if policy in watch.ORDER else 0


def _back_step(chain: list[PolicyChange], policy: str | None) -> PolicyChange:
    """Of YADT's steps up (newest first) the one to undo to get back to
    `policy`: its old record is put back. Never further back than the first."""
    for step in chain:
        if _rank(step.old_policy) <= _rank(policy):
            return step
    return chain[-1]


async def _own_steps(db: AsyncSession, domain_id: uuid.UUID, record: str | None) -> list[PolicyChange]:
    """The steps up made through YADT that led to this record, newest
    first. Empty when the record was set some other way."""
    chain = await repo.live_steps_in_force(db, domain_id)
    if not chain or chain[0].status != "verified" or not hosted_record.same_record(record, chain[0].new_record):
        return []
    return chain


async def analyse_domain(
    db: AsyncSession, domain: Domain, *, published: Published | None = None, today: date | None = None
) -> dict:
    """What is stored and shown; `memory` is stored and not shown. Needs
    the organization's context. Doesn't commit. `published` is looked up
    here when it isn't given."""
    if published is None:
        published = await fetch_published(domain.name)
    today = today or datetime.now(timezone.utc).date()

    policy, since = await loader.current_policy(db, domain)
    source = "reports" if policy else None
    if published.raw:
        source = "dns"
        in_dns = clean_policy(parse_dmarc_tags(published.raw).get("p"))
        if in_dns != policy:
            # Changed after the last report: how long it has held isn't known.
            policy, since = in_dns, None
    elif published.hosted_empty:
        # The reports still show the record that is gone.
        policy, since, source = None, None, None
    elif not published.lookup_failed and policy and not await loader.reported_recently(db, domain):
        # No record in DNS and no recent report that shows one.
        policy, since, source = None, None, None

    own_back = False
    # A record YADT published itself: the day is known before a report shows it.
    latest = await repo.latest_policy_change(db, domain.id)
    if (
        published.raw and latest is not None and latest.status == "verified" and latest.verified_at is not None
        and hosted_record.same_record(latest.new_record, published.raw)
        and (since is None or latest.verified_at.date() > since)
    ):
        since = latest.verified_at.date()
        # Mail of the day of a step back was still judged under the stricter policy.
        own_back = latest.kind == "step_back"

    window = await rating_window_days(db, domain.organization_id)
    reviews = await loader.load_reviews(db, domain)
    memory = await repo.stored_memory(db, domain.id)
    # Without a memory the engine builds one: give it all it would remember.
    reach = window if mem.usable(memory) else max(window, mem.FORGET_AFTER_DAYS)
    analysis = analyse(
        domain=domain.name,
        records=await loader.load_records(db, domain, since=today - timedelta(days=reach)),
        reviews=reviews,
        today=today,
        current_policy=policy,
        policy_since=since + timedelta(days=1) if own_back else since,
        window_days=window,
        min_messages=await min_messages_to_enforce(db, domain),
        memory=memory,
    )
    result = to_dict(analysis)
    # A sender somebody has spoken on is no question anymore.
    result["new_senders"] = [s for s in result["new_senders"] if s["key"] not in reviews]

    if analysis.decision.action == "step_up":
        hold = await _recent_change_hold(db, domain.id, today)
        if hold:
            result["decision"] = {**result["decision"], "action": "hold", "policy": (policy or "none"), "reasons": [hold]}

    if published.hosted_empty:
        result["decision"] = {**result["decision"], "action": "hold", "policy": "none", "reasons": [EMPTY_HOSTED]}

    decision = result["decision"]
    proposed = None
    own = []
    if decision["action"] == "step_back" and not published.lookup_failed:
        own = await _own_steps(db, domain.id, published.raw)
    if own:
        # One of YADT's own records comes back: the one the engine names,
        # at most the one from before YADT's first step.
        target = _back_step(own, decision["policy"])
        decision["policy"] = target.old_policy or "none"
        proposed = _back_record(target)
    elif decision["action"] != "hold" and not published.lookup_failed:
        if published.raw:
            proposed = with_policy(published.raw, decision["policy"])
        elif domain.parent_domain_id is None:
            proposed = await _new_record(db, domain, decision["policy"])
            if proposed is None and decision["action"] == "step_up":
                decision = result["decision"] = {
                    **decision, "action": "hold", "policy": policy or "none", "reasons": [NO_REPORT_ADDRESS],
                }
            elif proposed is None:
                decision["reasons"] = [*decision["reasons"], NO_REPORT_ADDRESS]
        # A subdomain without a record follows its parent: nothing to publish.

    return {
        **result,
        "policy_since": since.isoformat() if since else None,
        # dns, or reports when DNS shows no record or couldn't be asked.
        "policy_source": source,
        "published_record": {
            "raw": published.raw, "lookup_failed": published.lookup_failed, "hosted_empty": published.hosted_empty,
        },
        "proposed_record": proposed,
        # Senders a step back protects once this step is made.
        "known_senders": watch.known_senders(analysis.judged, reviews),
    }


async def refresh_analysis(
    db: AsyncSession, domain: Domain, *, published: Published | None = None, today: date | None = None
) -> tuple[dict, datetime]:
    """Runs the engine and stores the outcome."""
    result = await analyse_domain(db, domain, published=published, today=today)
    seen = result["published_record"]
    # A page load can be the first to see the record, or that it is gone.
    if seen["raw"] or (seen["hosted_empty"] and domain.hosted_dmarc_status != "empty"):
        remember_record(domain, seen["raw"])
        if seen["hosted_empty"]:
            domain.hosted_dmarc_status, domain.hosted_dmarc_record = "empty", None
        await _save_domain(db, domain)
    lasting = (await repo.listed_by_domain(db, [domain.id], "attention")).get(domain.id, set())
    computed_at = await repo.store_analysis(
        db, organization_id=domain.organization_id, domain_id=domain.id, result=result
    )
    if domain.protection_mode != ProtectionMode.off:
        await _ask_about_new_senders(db, domain, result)
        await _tell_about_hit_senders(db, domain, result, lasting, today or datetime.now(timezone.utc).date())
    return result, computed_at


def new_sender_subject(domain_id: uuid.UUID, key: str) -> str:
    return f"{domain_id}:sender:{key}"[:400]


async def _ask_about_new_senders(db: AsyncSession, domain: Domain, result: dict) -> None:
    """One notification per sender; it is resolved once the sender is
    reviewed or no longer listed (notifications/refresh.py)."""
    for sender in result["new_senders"]:
        await _notify(
            db, domain, PROTECTION_ATTENTION, new_sender_subject(domain.id, sender["key"]),
            f"{domain.name}: new sender {sender['name']}",
            f"{sender['name']} started mailing for {domain.name} after the policy became strict and "
            f"{sender['messages']:,} messages failed. Say whether it is yours.",
        )


def attention_prefix(domain_id: uuid.UUID) -> str:
    return f"{domain_id}:attention:"


def attention_key(subject: str) -> str:
    """The sender key in the subject "<domain>:attention:<day>:<key>"."""
    return subject.partition(":attention:")[2].partition(":")[2]


def _attention_text(domain: Domain, policy: str, sender: dict) -> tuple[str, str]:
    name, n = sender["name"], sender["messages"]
    hit = f"p={policy} hit {n:,} {'message' if n == 1 else 'messages'} of {name} in the last 30 days."
    if sender["why"] == "failing":
        return f"{domain.name}: {name} fails at p={policy}", f"{hit} It passed before. Fix its setup or step back."
    if sender["why"] == "own_name":
        return (
            f"{domain.name}: your own server {name} is hit by p={policy}",
            f"{hit} It is a server named in {domain.name}. Fix its setup.",
        )
    return f"{domain.name}: {name} is hit by p={policy}", f"{hit} You approved it. Fix its setup."


async def _tell_about_hit_senders(db: AsyncSession, domain: Domain, result: dict, lasting: set[str], today: date) -> None:
    """One notification per real sender the current policy hits, made when
    it starts: not again while the sender stays listed (`lasting`: the keys
    the analysis before this one listed). It is resolved once the sender is
    no longer listed (notifications/refresh.py)."""
    listed = result.get("attention") or []
    if not listed:
        return
    asked = {s["key"] for s in result["new_senders"]}  # these have their own question
    prefix = attention_prefix(domain.id)
    told = {attention_key(s) for s in await subject_keys(db, domain.organization_id, PROTECTION_ATTENTION, prefix)}
    for sender in listed:
        key = sender["key"]
        if key in asked or (key in lasting and key in told):
            continue
        title, detail = _attention_text(domain, result["current_policy"] or "none", sender)
        await _notify(db, domain, PROTECTION_ATTENTION, f"{prefix}{today.isoformat()}:{key}"[:400], title, detail)


async def fresh_stored(db: AsyncSession, domain: Domain) -> tuple[dict, datetime] | None:
    stored = await repo.stored_analysis(db, domain.id)
    if stored is None or stored.computed_at < datetime.now(timezone.utc) - STORED_FOR:
        return None
    return stored.result, stored.computed_at


async def _copy_record(db: AsyncSession, domain: Domain, published: dict) -> tuple[str | None, bool, str | None]:
    """What the hosted record has to hold before the CNAME is created:
    (record, whether it is a first record, why there is none)."""
    if published["raw"]:
        return published["raw"], False, None
    if published["lookup_failed"]:
        return None, False, "The record in DNS could not be looked up just now. Recalculate first."
    if domain.parent_domain_id is not None:
        return None, False, f"{domain.name} has no DMARC record of its own. Publish one at _dmarc.{domain.name} first."
    record = await _new_record(db, domain, "none")
    return record, record is not None, None if record else NO_REPORT_ADDRESS


async def _delegation_out(db: AsyncSession, domain: Domain, published: dict, *, switch: bool, refusal: str | None) -> dict:
    try:
        target = hosted_record.target_name(domain.name)
    except hosted_record.HostedRecordError:
        target = None
    status = domain.hosted_dmarc_status
    checked = domain.hosted_dmarc_checked_at
    detail = None
    if status not in ("ok", "empty") and hosted_record.has_pct(published["raw"]):
        detail = f"{hosted_record.pct_instruction(domain.name)} {NO_CNAME_YET}"
    out = {
        "status": status,
        "target": target,
        "instruction": hosted_record.instruction_for(domain.name, status),
        "detail": detail,
        "checked_at": checked.isoformat() if checked else None,
    }
    if status == "empty":
        out["recovery"] = await _recovery_out(db, domain, target, switch=switch, refusal=refusal)
    elif status != "ok":
        record, first, note = await _copy_record(db, domain, published)
        out.update(
            copy_record=record, copy_first=first, copy_note=note,
            # The hosted record holds it, read back: the CNAME changes nothing.
            copied=record is not None and hosted_record.same_record(domain.hosted_dmarc_record, record),
        )
    return out


def _matches(latest: PolicyChange, result: dict) -> bool:
    """Whether the proposal is what the analysis says now. A proposed step
    back stays until somebody applies it or a newer change replaces it."""
    if latest.kind == "step_back":
        return True
    return (result["decision"]["action"], result["proposed_record"]) == (latest.kind, latest.new_record)


async def view(
    db: AsyncSession, domain: Domain, result: dict, computed_at: datetime, *, refusal: str | None = None
) -> dict:
    """The stored analysis with what is true right now around it. In shadow
    and live the proposal for the current decision is recorded here when it
    isn't there yet. `refusal`: why the person asking may not change DNS."""
    if domain.protection_mode != ProtectionMode.off:
        await propose(db, domain, result)
    switch = await _switch_on(db, domain.organization_id)
    configured = hosted_record.configured()
    published = result["published_record"]["raw"]
    latest = await repo.latest_policy_change(db, domain.id)
    reason = None
    if latest is None or latest.status != "proposed" or not _matches(latest, result):
        reason = "Nothing is proposed."
    elif not switch:
        reason = SWITCH_OFF
    elif not configured:
        reason = NOT_CONFIGURED
    elif domain.hosted_dmarc_status == "empty":
        reason = EMPTY_HOSTED
    elif domain.hosted_dmarc_status != "ok" and hosted_record.has_pct(published):
        reason = hosted_record.pct_instruction(domain.name)
    elif domain.hosted_dmarc_status != "ok":
        reason = NOT_DELEGATED
    elif refusal:
        reason = refusal
    out = {key: value for key, value in result.items() if key not in ("known_senders", "memory")}
    return {
        **out,
        "computed_at": computed_at.isoformat(),
        "mode": domain.protection_mode.value,
        "dns_changes_enabled": switch,
        "has_dns_connection": await repo.dns_connection_for(db, domain.organization_id, domain.name) is not None,
        "hosted_configured": configured,
        "delegation": await _delegation_out(
            db, domain, result["published_record"], switch=switch, refusal=refusal
        ),
        "latest_change": change_out(latest),
        "can_apply": reason is None,
        "cannot_apply_reason": reason,
        "can_step_back": (
            switch and not refusal and await repo.latest_applied_live_step_up(db, domain.id) is not None
        ),
        "reviews": await loader.load_reviews(db, domain),
    }


async def record_proposal(db: AsyncSession, domain: Domain, analysis: dict) -> PolicyChange | None:
    """Writes what the engine would change, unless the newest row already says so."""
    decision = analysis["decision"]
    new_record = analysis["proposed_record"]
    if decision["action"] not in ("step_up", "step_back") or not new_record:
        return None
    old_record = analysis["published_record"]["raw"]
    latest = await repo.latest_policy_change(db, domain.id)
    if latest is not None and latest.status == "applied":
        return None  # a write is waiting to be read back
    if latest is not None and (latest.mode, latest.status, latest.kind, latest.old_record, latest.new_record) == (
        "shadow", "proposed", decision["action"], old_record, new_record,
    ):
        return None
    if _same_step_back(latest, decision["action"], new_record):
        return None
    return await repo.add_policy_change(
        db, organization_id=domain.organization_id, domain_id=domain.id, kind=decision["action"], mode="shadow",
        status="proposed", old_record=old_record, new_record=new_record, old_policy=analysis["current_policy"],
        new_policy=decision["policy"], reasons=decision["reasons"], actor="engine",
    )


def _same_step_back(latest: PolicyChange | None, kind: str, new_record: str) -> bool:
    """One open step back to a record is enough, whoever proposed it."""
    return (
        kind == "step_back"
        and latest is not None
        and (latest.kind, latest.status) == ("step_back", "proposed")
        and hosted_record.same_record(latest.new_record, new_record)
    )


def step_back_subject(change_id: uuid.UUID) -> str:
    return f"{change_id}:step_back"


async def propose(db: AsyncSession, domain: Domain, analysis: dict) -> PolicyChange | None:
    """record_proposal, and a notification for the new row: in shadow, and
    in any mode for a step back from a policy that wasn't set through YADT,
    which is never made automatically."""
    change = await record_proposal(db, domain, analysis)
    if change is None:
        return None
    why = change.reasons[0] if change.reasons else "See the Protection page."
    if change.kind == "step_back" and not await _own_steps(db, domain.id, change.old_record):
        await _notify(
            db, domain, PROTECTION_ATTENTION, step_back_subject(change.id),
            f"{domain.name}: a known sender fails at p={change.old_policy}",
            f"{why} The policy was not set through YADT, so nothing was changed. "
            f"A step back to p={change.new_policy} is proposed on the Protection page.",
        )
    elif domain.protection_mode == ProtectionMode.shadow:
        back = "back" if change.kind == "step_back" else "up"
        await _notify(
            db, domain, PROTECTION_PROPOSAL, str(change.id),
            f"{domain.name}: step {back} to p={change.new_policy} proposed", why,
        )
    return change


# --- delegation ---


def _note_delegation(domain: Domain, delegation: hosted_record.Delegation) -> None:
    domain.hosted_dmarc_status = delegation.status
    domain.hosted_dmarc_checked_at = datetime.now(timezone.utc)
    if delegation.status == "ok":
        domain.hosted_dmarc_record = delegation.target_record
    elif delegation.status == "empty":
        domain.hosted_dmarc_record = None
    remember_record(domain, delegation.current_record)


def _not_ok(status: str) -> str:
    return EMPTY_HOSTED if status == "empty" else NOT_DELEGATED


async def check_delegation(db: AsyncSession, domain: Domain, actor: str = "engine", *, retries: int = 0) -> dict:
    """Checks the CNAME and stores the outcome. While the customer hasn't
    switched yet, the record they publish now is copied to the target, if
    DNS changes are on for the organization; a domain without a record gets
    a first one there. An empty target under the CNAME gets the last record
    seen back (see _recover). Doesn't commit the outcome."""
    switch = await _switch_on(db, domain.organization_id)
    delegation = await _outside(db, domain.organization_id, hosted_record.check_delegation(domain.name))
    detail, prepared = delegation.detail, False
    if delegation.status in ("not_delegated", "wrong_target"):
        if switch:
            copy = await _outside(db, domain.organization_id, hosted_record.prepare(domain.name))
            delegation = copy.delegation or delegation
            prepared = copy.status in ("copied", "unchanged")
            if prepared:
                domain.hosted_dmarc_record = copy.record
                detail = "The current record was copied to the hosted record. You can create the CNAME now."
            elif copy.status == "cannot_copy":
                detail = f"{copy.detail} {NO_CNAME_YET}"
            else:
                detail = (
                    f"The current record could not be copied to the hosted record: "
                    f"{copy.detail or delegation.detail} {NO_CNAME_YET}"
                )
        else:
            detail = f"{SWITCH_OFF} The current record was not copied to the hosted record. {NO_CNAME_YET}"
    elif delegation.status == "missing":
        detail, prepared = await _first_record(db, domain, switch, retries)
    elif delegation.status == "empty":
        delegation, change = await _recover(db, domain, delegation, actor, switch=switch, retries=retries)
        detail = None
        if change is not None:
            detail = RESTORED if change.status == "verified" else f"The record could not be put back: {change.error}"
        await repo.expire_analysis(db, domain.id)
    await _note(db, domain, delegation)
    return {
        "status": delegation.status,
        "target": delegation.target,
        "instruction": delegation.instruction,
        "detail": detail,
        "checked_at": domain.hosted_dmarc_checked_at.isoformat(),
        "prepared": prepared,
    }


async def _note(db: AsyncSession, domain: Domain, delegation: hosted_record.Delegation) -> None:
    _note_delegation(domain, delegation)
    await _save_domain(db, domain)
    if delegation.status == "empty" and domain.protection_mode != ProtectionMode.off:
        await _tell_empty(db, domain)


async def _first_record(db: AsyncSession, domain: Domain, switch: bool, retries: int) -> tuple[str, bool]:
    """A domain without a DMARC record: its first record goes to the target
    before the CNAME is created. (what to tell, whether it is there)."""
    if not switch:
        return f"{SWITCH_OFF} {NO_CNAME_YET}", False
    record, _, note = await _copy_record(db, domain, {"raw": None, "lookup_failed": False})
    if record is None:
        return f"{note} {NO_CNAME_YET}", False
    outcome, why = await _outside(db, domain.organization_id, _write(domain.name, record, retries))
    if outcome != "verified":
        return f"The first record could not be written to the hosted record: {why} {NO_CNAME_YET}", False
    domain.hosted_dmarc_record = record
    return "A first record was put in the hosted record. You can create the CNAME now.", True


# --- an empty hosted record ---


@dataclass(frozen=True)
class Recovery:
    """The record an empty hosted record should get."""

    record: str | None
    # seen: the last record YADT saw. reports: made from the newest report,
    # never seen by YADT, so a person publishes it.
    source: str | None = None
    seen_at: datetime | None = None
    writable: bool = False
    detail: str | None = None


async def _record_from_reports(db: AsyncSession, domain: Domain) -> str | None:
    tags = await latest_published_tags_for_domain(db, domain.id)
    policy = clean_policy(tags["p"]) if tags else None
    destination = report_destination(domain, await get_org_mailbox_connection(db, domain.organization_id))
    if policy is None or destination is None:
        return None
    parts = ["v=DMARC1", f"p={policy}"]
    sp = clean_policy(tags["sp"])
    if sp and sp != policy:
        parts.append(f"sp={sp}")
    parts += [f"{tag}=s" for tag in ("adkim", "aspf") if (tags[tag] or "").strip().lower() == "s"]
    return "; ".join([*parts, f"rua=mailto:{destination.address}"])


async def recovery_for(db: AsyncSession, domain: Domain) -> Recovery:
    seen = domain.last_dmarc_record
    if seen:
        try:
            return Recovery(hosted_record.validate_record(seen), "seen", domain.last_dmarc_record_at, True)
        except hosted_record.HostedRecordError as exc:
            return Recovery(
                seen, "seen", domain.last_dmarc_record_at, False,
                f"The last record YADT saw can't be a hosted record: {exc}. "
                f"Remove the CNAME at _dmarc.{domain.name} and publish this record there as a TXT record.",
            )
    built = await _record_from_reports(db, domain)
    if built:
        return Recovery(built, "reports", None, True)
    return Recovery(None)


async def _recovery_out(db: AsyncSession, domain: Domain, target: str | None, *, switch: bool, refusal: str | None) -> dict:
    recovery = await recovery_for(db, domain)
    detail = recovery.detail
    by_hand = f"Remove the CNAME at _dmarc.{domain.name}, or add a TXT record at {target} by hand."
    if recovery.record is None:
        detail = f"YADT has no record to put back. {by_hand}"
    elif recovery.writable and not switch:
        detail = f"{SWITCH_OFF} {by_hand}"
    elif recovery.writable and not hosted_record.configured():
        detail = f"{NOT_CONFIGURED} {by_hand}"
    elif recovery.writable and refusal:
        detail = refusal
    return {
        "record": recovery.record,
        "source": recovery.source,
        "seen_at": recovery.seen_at.isoformat() if recovery.seen_at else None,
        "detail": detail,
        "can_publish": recovery.writable and switch and hosted_record.configured() and not refusal,
    }


async def _tell_empty(db: AsyncSession, domain: Domain) -> None:
    """One notification while it lasts; resolved once the target holds a
    record again (notifications/refresh.py)."""
    prefix = empty_prefix(domain.id)
    if await subject_keys(db, domain.organization_id, PROTECTION_ATTENTION, prefix, open_only=True):
        return
    await _notify(
        db, domain, PROTECTION_ATTENTION, f"{prefix}{datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"{domain.name} has no DMARC record: the hosted record is empty",
        f"The CNAME at _dmarc.{domain.name} points at the hosted record, and that holds no record. "
        "See Hosted record on the Protection page.",
    )


def empty_prefix(domain_id: uuid.UUID) -> str:
    return f"{domain_id}:empty:"


async def publish_recovery(
    db: AsyncSession, domain: Domain, actor: str, recovery: Recovery, *, retries: int = 0
) -> PolicyChange:
    """Writes the record to the empty target and records it as a `restore`.
    It ends verified or failed. Commits before the write."""
    record = recovery.record
    why = "The last record YADT saw was put back." if recovery.source == "seen" else "This record was made from the newest report."
    values = {
        "status": "applied", "applied_at": datetime.now(timezone.utc), "actor": actor, "error": None,
        "reasons": [f"The hosted record was empty. {why}"],
    }
    change = await repo.latest_restore(db, domain.id)
    if change is not None and change.status == "failed" and hosted_record.same_record(change.new_record, record):
        # The same try again: one row.
        for key, value in values.items():
            setattr(change, key, value)
        await db.flush()
    else:
        change = await repo.add_policy_change(
            db, organization_id=domain.organization_id, domain_id=domain.id, kind="restore", mode="live",
            old_record=None, new_record=record, old_policy=None,
            new_policy=clean_policy(parse_dmarc_tags(record).get("p")) or "none", **values,
        )
    outcome, detail = await _outside(db, domain.organization_id, _write(domain.name, record, retries))
    if outcome == "verified":
        change.status, change.verified_at = "verified", datetime.now(timezone.utc)
    else:
        change.status, change.applied_at = "failed", None
        change.error = detail or "The record could not be written."
    await db.flush()
    return change


def _recovered(delegation: hosted_record.Delegation, change: PolicyChange) -> hosted_record.Delegation:
    if change.status != "verified":
        return delegation
    return dataclasses.replace(
        delegation, status="ok", current_record=change.new_record, record_count=1, target_record=change.new_record,
        detail=None,
    )


async def _recover(
    db: AsyncSession, domain: Domain, delegation: hosted_record.Delegation, actor: str, *, switch: bool, retries: int = 0
) -> tuple[hosted_record.Delegation, PolicyChange | None]:
    """An empty target under the CNAME: the last record YADT saw goes back,
    in shadow and live, with DNS changes on. The same record, so no step.
    A record YADT never saw is not written here."""
    if not switch or not hosted_record.configured() or domain.protection_mode == ProtectionMode.off:
        return delegation, None
    recovery = await recovery_for(db, domain)
    if recovery.source != "seen" or not recovery.writable:
        return delegation, None
    change = await publish_recovery(db, domain, actor, recovery, retries=retries)
    return _recovered(delegation, change), change


async def publish_by_hand(db: AsyncSession, domain: Domain, actor: str, record: str, *, retries: int = 0) -> PolicyChange:
    """A person publishes the record the page showed at the empty target.
    Raises Refused when nothing may be written. The caller commits."""
    if not await _switch_on(db, domain.organization_id):
        raise Refused(SWITCH_OFF)
    if not hosted_record.configured():
        raise Refused(NOT_CONFIGURED)
    delegation = await _outside(db, domain.organization_id, hosted_record.check_delegation(domain.name))
    if delegation.status != "empty":
        await _note(db, domain, delegation)
        raise Refused(NOT_EMPTY)
    recovery = await recovery_for(db, domain)
    if not recovery.writable or not hosted_record.same_record(recovery.record, record):
        raise Refused(RECORD_CHANGED)
    change = await publish_recovery(db, domain, actor, recovery, retries=retries)
    await repo.expire_analysis(db, domain.id)
    await _note(db, domain, _recovered(delegation, change))
    return change


# --- changing the record ---


async def _write(domain_name: str, record: str, retries: int) -> tuple[str, str | None]:
    """(verified | applied | failed, detail). `applied`: the provider took
    the record, the name servers don't show it yet."""
    result = await hosted_record.write_target(domain_name, record)
    if result.status in ("written", "unchanged"):
        return "verified", None
    if result.status != "unconfirmed":
        return "failed", result.detail or "The record could not be written."
    for _ in range(retries):
        await asyncio.sleep(CONFIRM_RETRY_SECONDS)
        try:
            if hosted_record.same_record(await hosted_record.read_target(domain_name), record):
                return "verified", None
        except (DnsLookupError, hosted_record.HostedRecordError):
            continue
    return "applied", result.detail


async def _finish(db: AsyncSession, domain: Domain, change: PolicyChange, outcome: str, detail: str | None) -> None:
    """Records how a write ended. Only `verified` counts as done."""
    now = datetime.now(timezone.utc)
    if outcome == "failed":
        change.status, change.error, change.applied_at = "failed", detail, None
        await _notify(
            db, domain, PROTECTION_ATTENTION, str(change.id),
            f"{domain.name}: the DMARC record could not be changed to p={change.new_policy}",
            detail or "The record could not be written.",
        )
    elif outcome == "applied":
        change.error = detail
    else:
        change.status, change.error, change.verified_at = "verified", None, now
        change.applied_at = change.applied_at or now
        if change.kind == "step_back":
            # Every step up this undoes: down to the one whose old record is back.
            for step in await repo.live_steps_in_force(db, domain.id):
                if step.created_at > change.created_at:
                    continue
                step.status = "rolled_back"
                if hosted_record.same_record(_back_record(step), change.new_record):
                    break
            await _notify(
                db, domain, POLICY_STEPPED_BACK, str(change.id),
                f"{domain.name} is back at p={change.new_policy}",
                change.reasons[0] if change.reasons else "The previous record was put back.",
            )
        else:
            await _notify(
                db, domain, POLICY_CHANGED, str(change.id),
                f"{domain.name} now publishes p={change.new_policy}",
                f"Was p={change.old_policy or 'none'}. The old record comes back if a known sender starts to fail.",
            )
    await db.flush()
    if outcome == "verified":
        await refresh_analysis(db, domain, published=Published(change.new_record))


async def _fail(db: AsyncSession, change: PolicyChange, error: str) -> PolicyChange:
    """The proposal no longer holds: the analysis it came from is worked out again."""
    change.status, change.error = "failed", error
    await repo.expire_analysis(db, change.domain_id)
    await db.flush()
    return change


async def apply_change(
    db: AsyncSession,
    change: PolicyChange,
    actor: str,
    *,
    delegation: hosted_record.Delegation | None = None,
    analysis: dict | None = None,
    retries: int = 0,
) -> PolicyChange:
    """Publishes a proposed change. Raises Refused when nothing may be
    written. A proposal that no longer holds ends as failed, unwritten.
    `delegation` and `analysis`: what the caller worked out just now.
    Commits before the write; the caller commits the outcome."""
    domain = await _domain(db, change.domain_id)
    if domain is None or change.status != "proposed":
        raise Refused(NOT_A_PROPOSAL)
    if not await _switch_on(db, domain.organization_id):
        raise Refused(SWITCH_OFF)
    if delegation is None:
        delegation = await _outside(db, domain.organization_id, hosted_record.check_delegation(domain.name))
        _note_delegation(domain, delegation)
        await _save_domain(db, domain)
    if delegation.status != "ok":
        raise Refused(_not_ok(delegation.status))

    latest = await repo.latest_policy_change(db, domain.id)
    if latest is None or latest.id != change.id:
        return await _fail(db, change, SUPERSEDED)
    if not hosted_record.same_record(delegation.target_record, change.old_record):
        return await _fail(db, change, CHANGED_OUTSIDE)
    known = None
    if change.kind == "step_up":
        if analysis is None:
            analysis = await analyse_domain(db, domain, published=Published(delegation.target_record))
        if (analysis["decision"]["action"], analysis["proposed_record"]) != ("step_up", change.new_record):
            return await _fail(db, change, SUPERSEDED)
        known = analysis["known_senders"]

    if not await repo.claim_policy_change(db, change.id, actor=actor, known_senders=known):
        raise Refused(NOT_A_PROPOSAL)
    await db.refresh(change)
    outcome, detail = await _outside(db, domain.organization_id, _write(domain.name, change.new_record, retries))
    await _finish(db, domain, change, outcome, detail)
    return change


async def step_back(
    db: AsyncSession,
    domain: Domain,
    actor: str,
    reasons: list[str],
    *,
    delegation: hosted_record.Delegation | None = None,
    retries: int = 0,
    to_policy: str | None = None,
) -> PolicyChange:
    """Puts back the record from before the last step up made through YADT;
    with `to_policy`, the record that had that policy, at most the one from
    before the first of the steps that still hold. Raises Refused when
    nothing may be written. Commits before the write; the caller commits
    the outcome."""
    chain = await repo.live_steps_in_force(db, domain.id)
    if not chain:
        raise Refused("There is no step up to take back.")
    step = _back_step(chain, to_policy) if to_policy else chain[0]
    if not await _switch_on(db, domain.organization_id):
        raise Refused(SWITCH_OFF)
    if delegation is None:
        delegation = await _outside(db, domain.organization_id, hosted_record.check_delegation(domain.name))
        _note_delegation(domain, delegation)
        await _save_domain(db, domain)
    if delegation.status != "ok":
        raise Refused(_not_ok(delegation.status))

    record = _back_record(step)
    change = await repo.add_policy_change(
        db, organization_id=domain.organization_id, domain_id=domain.id, kind="step_back", mode="live",
        status="applied", applied_at=datetime.now(timezone.utc), old_record=delegation.target_record,
        new_record=record, old_policy=chain[0].new_policy, new_policy=step.old_policy or "none", reasons=reasons,
        actor=actor,
    )
    outcome, detail = await _outside(db, domain.organization_id, _write(domain.name, record, retries))
    await _finish(db, domain, change, outcome, detail)
    return change


async def confirm_pending(db: AsyncSession, domain: Domain, change: PolicyChange) -> bool:
    """A write the name servers didn't show last time: read again. False
    when it still can't be told."""
    try:
        seen = await _outside(db, domain.organization_id, hosted_record.read_target(domain.name))
    except (DnsLookupError, hosted_record.HostedRecordError):
        return False
    if hosted_record.same_record(seen, change.new_record):
        await _finish(db, domain, change, "verified", None)
    else:
        await _finish(db, domain, change, "failed", "The name servers never showed the new record.")
    return True


# --- the daily job ---


async def _watch(db: AsyncSession, domain: Domain, today: date) -> tuple[PolicyChange | None, Decision | None]:
    """When a sender known at YADT's last step up fails now: the step back,
    and the step whose old record it puts back. A sender that fails a little
    takes the policy down one step, a broken one to before YADT's first
    step: quarantine hits that sender too. A sender that came after the
    step isn't in `known_senders` and never gives a step back here."""
    chain = await repo.live_steps_in_force(db, domain.id)
    if not chain:
        return None, None
    step, origin = chain[0], chain[-1]
    if step.status != "verified" or not step.known_senders or step.applied_at is None:
        return origin, None
    reviews = await loader.load_reviews(db, domain)
    known = {key: name for key, name in step.known_senders.items() if reviews.get(key) != "blocked"}
    window = await rating_window_days(db, domain.organization_id)
    since = max(step.applied_at.date(), today - timedelta(days=window))
    back = await repo.latest_step_back(db, domain.id)
    if back is not None and back.status == "verified" and back.verified_at > step.applied_at:
        # After a step back the look starts again: what failed until then was under the stricter policy.
        since = max(since, back.verified_at.date() + timedelta(days=1))
    # The weeks before come along: they show what failed before the step.
    records = await loader.load_records(db, domain, since=since - timedelta(days=watch.BASELINE_DAYS))
    previous = origin.old_policy or "none"
    # What the engine remembers from before the policy became strict wins over those weeks.
    memory = await repo.stored_memory(db, domain.id)
    remembered = memory["senders"] if mem.usable(memory) else {}
    based = {key: remembered[key] for key in known if (remembered.get(key) or {}).get("base") is not None}
    decision = watch.should_step_back_for_keys(
        known=known, records_after=records, domain=domain.name, previous_policy=previous, stepped_on=since,
        origin_policy=previous, current_policy=step.new_policy,
        baseline={key: m["base"] for key, m in based.items()},
        peaks={key: m.get("base_peak") or 0.0 for key, m in based.items()},
    )
    if decision is None:
        return origin, None
    return _back_step(chain, decision.policy), decision


async def _propose_step_back(db: AsyncSession, domain: Domain, target: PolicyChange, decision: Decision) -> None:
    record = _back_record(target)
    latest = await repo.latest_policy_change(db, domain.id)
    if _same_step_back(latest, "step_back", record):
        return
    step = await repo.latest_applied_live_step_up(db, domain.id) or target
    change = await repo.add_policy_change(
        db, organization_id=domain.organization_id, domain_id=domain.id, kind="step_back", mode="shadow",
        status="proposed", old_record=step.new_record, new_record=record, old_policy=step.new_policy,
        new_policy=target.old_policy or "none", reasons=list(decision.reasons), actor="engine",
    )
    await _notify(
        db, domain, PROTECTION_PROPOSAL, str(change.id),
        f"{domain.name}: step back to p={change.new_policy} proposed", change.reasons[0],
    )


async def _lost_delegation(db: AsyncSession, domain: Domain, delegation: hosted_record.Delegation) -> None:
    _note_delegation(domain, delegation)
    domain.protection_mode = ProtectionMode.shadow
    await _save_domain(db, domain)
    await _notify(
        db, domain, PROTECTION_ATTENTION, f"{domain.id}:delegation:{domain.hosted_dmarc_checked_at.date().isoformat()}",
        f"{domain.name}: the CNAME for the hosted record is gone",
        f"{delegation.detail or 'The CNAME at _dmarc is gone.'} The mode went back to Shadow. "
        "Nothing is changed until the CNAME is back.",
    )


async def run_domain(db: AsyncSession, organization_id: uuid.UUID, domain_id: uuid.UUID) -> bool:
    """One domain's daily run; True when a new proposal was recorded.
    Commits around every DNS call and leaves the last part to the caller."""
    await set_org_context(db, organization_id)
    domain = await _domain(db, domain_id)
    if domain is None or domain.protection_mode == ProtectionMode.off:
        return False
    today = datetime.now(timezone.utc).date()

    pending = await repo.latest_policy_change(db, domain.id)
    if pending is not None and pending.status == "applied" and pending.verified_at is None:
        if not await confirm_pending(db, domain, pending):
            return False

    # Only this may step: live, and the organization's switch on.
    switch = await _switch_on(db, organization_id)
    live = domain.protection_mode == ProtectionMode.live and switch
    delegation, published = None, None
    if not live:
        published = await _outside(db, organization_id, fetch_published(domain.name))
    if live or published.hosted_empty or domain.hosted_dmarc_status == "empty":
        delegation = await _outside(db, organization_id, hosted_record.check_delegation(domain.name))
        if delegation.status == "empty":
            delegation, _ = await _recover(db, domain, delegation, "engine", switch=switch)
        if delegation.status == "lookup_failed":
            live = False  # this run only
        elif delegation.status == "empty":
            await _note(db, domain, delegation)
            live, published = False, Published(None, hosted_empty=True)
        elif delegation.status != "ok":
            if live:
                await _lost_delegation(db, domain, delegation)
            else:
                await _note(db, domain, delegation)
            live = False
        else:
            await _note(db, domain, delegation)
            published = Published(delegation.target_record)
    if published is None:
        published = await _outside(db, organization_id, fetch_published(domain.name))

    # Two things can ask for a step back: the watch on YADT's own step, then
    # the analysis. Whichever does first ends the run.
    target, back = await _watch(db, domain, today)
    if back is not None:
        if live:
            try:
                await step_back(db, domain, "engine", list(back.reasons), delegation=delegation, to_policy=back.policy)
            except Refused:
                await _propose_step_back(db, domain, target, back)
        else:
            await _propose_step_back(db, domain, target, back)
            await refresh_analysis(db, domain, published=published, today=today)
        return False

    analysis, _ = await refresh_analysis(db, domain, published=published, today=today)
    if analysis["decision"]["action"] == "step_back":
        # Written by itself only when it undoes a step made through YADT.
        if live and await _own_steps(db, domain.id, published.raw):
            try:
                await step_back(
                    db, domain, "engine", list(analysis["decision"]["reasons"]), delegation=delegation,
                    to_policy=analysis["decision"]["policy"],
                )
                return False
            except Refused:
                pass
        return await propose(db, domain, analysis) is not None
    change = await propose(db, domain, analysis)
    if not live:
        return change is not None

    latest = change or await repo.latest_policy_change(db, domain.id)
    if latest is not None and (latest.status, latest.kind) == ("proposed", "step_up") and _matches(latest, analysis):
        try:
            await apply_change(db, latest, "engine", delegation=delegation, analysis=analysis)
        except Refused:
            pass
    return change is not None


async def propose_for_all(db: AsyncSession) -> int:
    """Every domain in shadow or live, each in its own organization's
    context: confirm, watch, analyse, propose and, in live, apply. Returns
    the number of new proposals. Commits per domain."""
    await set_platform_admin_context(db, is_admin=True)
    domains = (
        await db.execute(
            select(Domain.id, Domain.organization_id)
            .join(Organization, Organization.id == Domain.organization_id)
            .where(
                Domain.protection_mode.in_([ProtectionMode.shadow, ProtectionMode.live]),
                Domain.verification_status == DomainVerificationStatus.verified,
                Domain.is_active.is_(True),
                Organization.status == OrganizationStatus.active,
            )
            .order_by(Domain.organization_id, Domain.name)
        )
    ).all()
    await db.commit()
    proposed = 0
    for domain_id, organization_id in domains:
        try:
            if await run_domain(db, organization_id, domain_id):
                proposed += 1
            await db.commit()
        except Exception:
            logger.exception("protection job failed for domain %s", domain_id)
            await db.rollback()
    return proposed


async def run_protection_shadow() -> None:
    async with try_advisory_lock(_SHADOW_LOCK_KEY) as acquired:
        if not acquired:
            logger.info("protection job already running elsewhere — skipping this trigger")
            return
        async with db_session.async_session_factory() as db:
            proposed = await propose_for_all(db)
        if proposed:
            logger.info("protection job: %d new proposal(s)", proposed)
