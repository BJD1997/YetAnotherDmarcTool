import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.session import get_db
from app.middleware.tenant_context import AdminPrincipal, get_current_platform_admin
from app.models.update_check_state import UpdateCheckState
from app.schemas.admin_updates import UpdateSettingsPatch
from app.services import update_check, updater_client
from app.services.updater_token import from_updater

router = APIRouter(prefix="/admin/updates", tags=["platform-admin"])
public_router = APIRouter(tags=["updates"])


@public_router.get("/update-request")
async def update_request(request: Request, db: AsyncSession = Depends(get_db)) -> dict:
    """The release an admin asked to install, for the Azure updater job (see
    updater/azure_update.py), which sends UPDATER_SHARED_SECRET. Templates
    from before v0.4.0 don't set that; there it's open, but only names a
    release that still has to be installed, never the running one."""
    if not settings.azure_self_update_available:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    if settings.updater_shared_secret and not from_updater(request):
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    state = await update_check.get_or_create_state(db)
    if not settings.updater_shared_secret:
        if state.requested_rehearsal:
            return {"id": state.request_id, "version": None, "rehearsal": True}
        if not state.requested_version or not update_check.is_newer_version(state.requested_version, settings.app_version):
            return {"id": None, "version": None, "rehearsal": False}
    return {"id": state.request_id, "version": state.requested_version, "rehearsal": state.requested_rehearsal}


def _status_out(state: UpdateCheckState) -> dict:
    dev_build = update_check.is_dev_build(settings.app_version)
    update_available = state.latest_version is not None and update_check.is_newer_version(
        state.latest_version, settings.app_version
    )
    return {
        "running_version": settings.app_version,
        "is_dev_build": dev_build,
        "latest_version": state.latest_version,
        "latest_release_url": state.latest_release_url,
        "latest_release_notes": state.latest_release_notes,
        "latest_published_at": state.latest_published_at.isoformat() if state.latest_published_at else None,
        "checked_at": state.checked_at.isoformat() if state.checked_at else None,
        "check_error": state.check_error,
        "include_prereleases": state.include_prereleases,
        "update_available": update_available,
        # False: no updater sidecar here (Azure, Portainer) — the console shows
        # how this deployment updates instead of an "Update now" button.
        "self_update_available": settings.self_update_available,
        # Azure only, and only with UPDATE_REHEARSAL_ENABLED: rehearse the
        # whole update on the running version.
        "rehearsal_available": settings.azure_self_update_available and settings.update_rehearsal_enabled and not dev_build,
        "deployment_platform": settings.deployment_platform,
        "update_check_minutes": settings.update_check_minutes,
        "azure_resource_group": settings.azure_resource_group,
    }


@router.get("")
async def get_update_status(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    state = await update_check.get_or_create_state(db)
    await db.commit()
    return _status_out(state)


@router.patch("")
async def update_settings(
    body: UpdateSettingsPatch,
    db: AsyncSession = Depends(get_db),
    _admin: AdminPrincipal = Depends(get_current_platform_admin),
) -> dict:
    """Operator-facing toggle for the prerelease channel — persisted here
    instead of an env var so it can be flipped from the Updates page
    without editing .env or restarting a container."""
    state = await update_check.get_or_create_state(db)
    state.include_prereleases = body.include_prereleases
    await db.commit()
    return _status_out(state)


@router.post("/check-now")
async def check_now(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    await update_check.run_update_check()
    state = await update_check.get_or_create_state(db)
    return _status_out(state)


@router.post("/trigger", status_code=status.HTTP_202_ACCEPTED)
async def trigger(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    state = await update_check.get_or_create_state(db)
    # A locally-built "dev" image is off the release channel — triggering a
    # pull here would downgrade it to an older tagged release. Refuse plainly
    # rather than via the generic backstop below (whose "no newer version"
    # wording would misleadingly imply there simply isn't one).
    if update_check.is_dev_build(settings.app_version):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "running a development build — updates are managed manually (rebuild/redeploy), not from here",
        )
    # Backstop, not the primary gate — the frontend already only shows the
    # button when update_available is true. Guards against a stale UI
    # state or a direct API call re-triggering a pull of the currently
    # running (or an older) version.
    if state.latest_version is None or not update_check.is_newer_version(state.latest_version, settings.app_version):
        raise HTTPException(status.HTTP_409_CONFLICT, "no newer version available to update to")
    state.requested_version = state.latest_version
    state.requested_rehearsal = False
    state.request_id = str(uuid.uuid4())
    await db.commit()
    try:
        await updater_client.trigger_update(state.latest_version)
    except updater_client.UpdaterUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    return {"status": "update triggered", "target_version": state.latest_version}


@router.post("/rehearse", status_code=status.HTTP_202_ACCEPTED)
async def rehearse(
    db: AsyncSession = Depends(get_db), _admin: AdminPrincipal = Depends(get_current_platform_admin)
) -> dict:
    """Runs the complete Azure update — migrations, worker, api, updater — on
    the version already running, so permissions and steps can be tested
    before a real update exists. The job refuses a rehearsal for any version
    other than the running one."""
    if not settings.azure_self_update_available:
        raise HTTPException(status.HTTP_409_CONFLICT, "a test update is only available on Azure deployments")
    if not settings.update_rehearsal_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "test updates are turned off (UPDATE_REHEARSAL_ENABLED)")
    if update_check.is_dev_build(settings.app_version):
        raise HTTPException(status.HTTP_409_CONFLICT, "running a development build — nothing to rehearse")
    state = await update_check.get_or_create_state(db)
    state.requested_version = settings.app_version
    state.requested_rehearsal = True
    state.request_id = str(uuid.uuid4())
    await db.commit()
    try:
        await updater_client.trigger_update(settings.app_version)
    except updater_client.UpdaterUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    return {"status": "test update started", "target_version": settings.app_version}
