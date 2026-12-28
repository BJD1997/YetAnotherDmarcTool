import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.rls import set_platform_admin_context
from app.db.session import get_db
from app.middleware.tenant_context import AdminPrincipal, get_current_platform_admin
from app.models.hosted_reports_poll_state import HostedReportsPollState
from app.models.server_setting import ServerSetting, ServerSettingChange
from app.schemas.server_settings import SettingsChange, UnlockRequest
from app.services import server_settings, server_settings_checks
from app.services.auth import step_up
from app.services.auth.sign_in_log import client_network_info

router = APIRouter(prefix="/admin/server-settings", tags=["platform-admin"])

_LOCKED = "SERVER_SETTINGS_LOCKED is on: settings are changed in the server's environment"


def _field_out(field: server_settings.Field, saved: set[str]) -> dict:
    value = getattr(settings, field.key)
    env = server_settings.set_by_environment(field.key)
    return {
        "key": field.key,
        "env_name": field.key.upper(),
        "kind": server_settings.kind(field.key),
        "options": server_settings.options(field.key),
        "secret": field.secret,
        # A secret is never sent back, only that there is one.
        "value": None if field.secret else value,
        "is_set": value not in (None, "") or (env and field.secret),
        "source": "environment" if env else "saved" if field.key in saved else "default",
    }


async def _out(request: Request, db: AsyncSession, admin: AdminPrincipal) -> dict:
    await set_platform_admin_context(db, is_admin=True)
    saved = set((await db.execute(select(ServerSetting.key))).scalars())
    changes = (
        await db.execute(select(ServerSettingChange).order_by(ServerSettingChange.changed_at.desc()).limit(50))
    ).scalars()
    until = await step_up.elevated_until(request, db, admin)
    return {
        "locked": settings.server_settings_locked,
        "can_unlock": step_up.can_step_up(await step_up.admin_account(db, admin)),
        "unlocked_until": until.isoformat() if until else None,
        "wizard_done": server_settings.WIZARD_DONE_KEY in saved,
        "redirect_uris": {
            "entra_sso": settings.entra_sso_redirect_uri,
            "google_sso": settings.google_sso_redirect_uri,
        },
        "sections": [
            {
                "id": section,
                "testable": section in server_settings_checks.CHECKS,
                "fields": [_field_out(field, saved) for field in fields],
            }
            for section, fields in server_settings.SECTIONS.items()
        ],
        "changes": [
            {
                "changed_at": change.changed_at.isoformat(),
                "actor_email": change.actor_email,
                "ip_address": change.ip_address,
                "env_name": change.key.upper(),
                "action": change.action,
            }
            for change in changes
        ],
    }


def _section(section: str) -> tuple[server_settings.Field, ...]:
    if section not in server_settings.SECTIONS:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return server_settings.SECTIONS[section]


@router.get("")
async def get_server_settings(
    request: Request, db: AsyncSession = Depends(get_db), admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    return await _out(request, db, admin)


@router.get("/latest-change")
async def latest_change(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    """For the notice in the admin console: when and by whom."""
    change = (
        await db.execute(select(ServerSettingChange).order_by(ServerSettingChange.changed_at.desc()).limit(1))
    ).scalar_one_or_none()
    return {
        "changed_at": change.changed_at.isoformat() if change else None,
        "actor_email": change.actor_email if change else None,
    }


@router.post("/unlock")
async def unlock(
    body: UnlockRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    if settings.server_settings_locked:
        raise HTTPException(status.HTTP_403_FORBIDDEN, _LOCKED)
    until = await step_up.step_up(request, db, admin, body.password, body.code)
    return {"unlocked_until": until.isoformat()}


@router.put("/{section}")
async def save_section(
    section: str,
    body: SettingsChange,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    allowed = {field.key for field in _section(section)}
    if settings.server_settings_locked:
        raise HTTPException(status.HTTP_403_FORBIDDEN, _LOCKED)
    await step_up.require_elevated(request, db, admin)

    parsed: dict[str, object] = {}
    for key, value in body.values.items():
        name = key.upper()
        if key not in allowed:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"{name} isn't a setting of this section")
        if server_settings.set_by_environment(key):
            raise HTTPException(status.HTTP_409_CONFLICT, f"{name} is set by the server's environment")
        if value is None or (isinstance(value, str) and not value.strip()):
            parsed[key] = None
            continue
        try:
            parsed[key] = server_settings.parse(key, value)
        except server_settings.InvalidSetting as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"{name} {exc}") from exc

    await set_platform_admin_context(db, is_admin=True)
    ip_address, _ = client_network_info(request)
    changed = set()
    for key, value in parsed.items():
        row = await db.get(ServerSetting, key)
        if value is None:
            if row is None:
                continue
            await db.delete(row)
        else:
            stored = json.dumps(value)
            if row is None:
                db.add(ServerSetting(key=key, value=stored))
            elif row.value == stored:
                continue
            else:
                row.value = stored
        changed.add(key)
        db.add(
            ServerSettingChange(
                actor_email=admin.email, ip_address=ip_address, key=key, action="cleared" if value is None else "set"
            )
        )
    if changed & server_settings.MAILBOX_KEYS:
        await db.execute(update(HostedReportsPollState).values(delta_link=None))
    await db.commit()
    await server_settings.load(db)
    return await _out(request, db, admin)


@router.post("/{section}/test")
async def test_section(
    section: str, db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    _section(section)
    if section not in server_settings_checks.CHECKS:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    return {"results": await server_settings_checks.run(section, db)}


@router.post("/wizard-done", status_code=status.HTTP_204_NO_CONTENT)
async def wizard_done(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> None:
    await db.execute(
        insert(ServerSetting)
        .values(key=server_settings.WIZARD_DONE_KEY, value="true")
        .on_conflict_do_nothing(index_elements=["key"])
    )
    await db.commit()
