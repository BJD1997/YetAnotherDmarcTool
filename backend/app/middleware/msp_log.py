"""The log of what MSP staff did during a visit. record() writes the line
before the route runs, so no change can go without one; finish() completes
it with how the request ended."""

import json
import logging
import uuid

from fastapi import Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import session as db_session
from app.db.rls import set_org_context
from app.models.domain import Domain
from app.models.msp_log import MspEvent
from app.repositories.msp import add_event
from app.services import msp, msp_actions
from app.services.auth.sign_in_log import client_network_info

logger = logging.getLogger(__name__)


async def _body(request: Request) -> dict:
    try:
        body = json.loads(await request.body())
    except (ValueError, RecursionError):
        return {}
    return body if isinstance(body, dict) else {}


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


async def record(request: Request, db: AsyncSession, visitor: msp.Visitor, *, refused: bool) -> None:
    """In the customer's context; commits, and sets the context again."""
    method, path = request.method, request.scope["path"]
    action = msp_actions.find(method, path)
    if action is None:
        if not refused or msp_actions.is_view(method):
            return
        action = msp_actions.Action("change", f"Tried {method} {path}", {})

    params = dict(action.params)
    names = []
    if domain_id := params.pop("domain_id", None):
        if _is_uuid(domain_id):
            names.append(await db.scalar(select(Domain.name).where(Domain.id == uuid.UUID(domain_id))))
    names += [value for value in params.values() if not _is_uuid(value)]
    details = ""
    if action.kind == "change":
        body = await _body(request)
        # Which fields, never their values: there can be a password in them.
        fields = [key for key in body if isinstance(key, str)]
        if path == "/api/organizations/current" and len(fields) > 1:
            fields = [key for key in fields if key != "name"]  # sent along with every change
        if method in ("PATCH", "PUT"):
            details = ", ".join(fields).replace("_", " ")
        if not any(names):
            names = [body[key] for key in ("name", "domain") if isinstance(body.get(key), str) and method == "POST"][:1]
    event_id = await add_event(
        db, organization_id=visitor.organization_id, msp_organization_id=visitor.msp_organization_id,
        user_id=visitor.id, user_email=visitor.email, visit_id=visitor.visit_id, kind=action.kind, action=action.text,
        subject=" · ".join(name for name in names if name), details=details,
        result="refused" if refused else "ok" if action.kind == "view" else "started",
        ip_address=client_network_info(request)[0],
    )
    await db.commit()
    await set_org_context(db, visitor.organization_id)
    if action.kind == "change" and not refused:
        request.state.msp_event = (event_id, visitor.organization_id)


async def finish_msp_log(request: Request, call_next):
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        event = getattr(request.state, "msp_event", None)
        if event is not None:
            event_id, organization_id = event
            result = "ok" if status_code < 400 else "refused" if status_code == 403 else "failed"
            try:
                async with db_session.async_session_factory() as db:
                    await set_org_context(db, organization_id)
                    await db.execute(update(MspEvent).where(MspEvent.id == event_id).values(result=result))
                    await db.commit()
            except Exception:
                logger.exception("couldn't complete MSP log line %s: it stays on 'started'", event_id)
