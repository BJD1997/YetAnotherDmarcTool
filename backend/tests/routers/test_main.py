from app.config import settings
from app.models.enums import UserRole

from tests.conftest import login_as, seed_org_and_user


async def test_health_endpoint(api):
    client, _owner_factory = api
    response = await client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_only_signed_in_people_and_the_updater_see_the_version(api, monkeypatch):
    client, owner_factory = api
    monkeypatch.setattr(settings, "app_version", "v9.9.9")
    monkeypatch.setattr(settings, "updater_shared_secret", None)
    assert "version" not in (await client.get("/api/health", headers={"X-Updater-Token": ""})).json()
    monkeypatch.setattr(settings, "updater_shared_secret", "s3cret")
    assert "version" not in (await client.get("/api/health", headers={"X-Updater-Token": "wrong"})).json()
    assert (await client.get("/api/health", headers={"X-Updater-Token": "s3cret"})).json()["version"] == "v9.9.9"

    _org, user = await seed_org_and_user(owner_factory, role=UserRole.member)
    await login_as(client, owner_factory, user)
    assert (await client.get("/api/health")).json()["version"] == "v9.9.9"
    client.cookies.clear()
    client.cookies.set(settings.session_cookie_name, "made-up")
    assert "version" not in (await client.get("/api/health")).json()


async def test_security_headers_present(api):
    client, _owner_factory = api
    response = await client.get("/api/health")
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"


async def test_csrf_header_required_for_post(api):
    client, _owner_factory = api
    response = await client.post("/api/auth/logout", headers={"X-Requested-With": ""})
    assert response.status_code == 403


async def test_demo_read_only_blocks_mutation(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin, is_demo_read_only=True)
    await login_as(client, owner_factory, user)

    response = await client.patch("/api/organizations/current", json={"name": "Renamed"})

    assert response.status_code == 403
    assert "read-only" in response.json()["detail"]
