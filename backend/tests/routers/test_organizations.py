from app.models.enums import UserRole

from tests.conftest import login_as, seed_org_and_user


async def test_get_current_organization(api):
    client, owner_factory = api
    org, user = await seed_org_and_user(owner_factory)
    await login_as(client, owner_factory, user)

    response = await client.get("/api/organizations/current")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == str(org.id)
    assert body["name"] == org.name
    assert body["status"] == "active"


async def test_get_current_organization_requires_auth(api):
    client, _owner_factory = api
    response = await client.get("/api/organizations/current")
    assert response.status_code == 401


async def test_update_current_organization_as_admin(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)

    response = await client.patch("/api/organizations/current", json={"name": "Renamed Org"})

    assert response.status_code == 200
    assert response.json()["name"] == "Renamed Org"


async def test_update_current_organization_requires_admin(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, role=UserRole.member)
    await login_as(client, owner_factory, user)

    response = await client.patch("/api/organizations/current", json={"name": "Renamed Org"})

    assert response.status_code == 403


async def test_rating_window_is_a_per_org_setting(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)

    assert (await client.get("/api/organizations/current")).json()["rating_window_days"] == 90
    response = await client.patch("/api/organizations/current", json={"name": "Org", "rating_window_days": 30})
    assert response.status_code == 200
    assert (await client.get("/api/organizations/current")).json()["rating_window_days"] == 30
    assert (await client.patch("/api/organizations/current", json={"name": "Org", "rating_window_days": 45})).status_code == 422
    assert (await client.get("/api/organizations/current")).json()["min_messages_to_enforce"] == 50
    assert (await client.patch("/api/organizations/current", json={"name": "Org", "min_messages_to_enforce": 25})).status_code == 200
    assert (await client.get("/api/organizations/current")).json()["min_messages_to_enforce"] == 25
    assert (await client.patch("/api/organizations/current", json={"name": "Org", "min_messages_to_enforce": 5})).status_code == 422


async def test_ask_ai_is_unanswered_until_chosen(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, role=UserRole.org_admin)
    await login_as(client, owner_factory, user)

    assert (await client.get("/api/organizations/current")).json()["ask_ai_enabled"] is None
    assert (await client.patch("/api/organizations/current", json={"name": "Org", "ask_ai_enabled": False})).status_code == 200
    assert (await client.get("/api/organizations/current")).json()["ask_ai_enabled"] is False
    await client.patch("/api/organizations/current", json={"name": "Org", "ask_ai_enabled": True})
    assert (await client.get("/api/organizations/current")).json()["ask_ai_enabled"] is True


async def test_current_organization_no_longer_exposes_hosted_opt_in(api):
    client, owner_factory = api
    _org, user = await seed_org_and_user(owner_factory, entra=True)
    await login_as(client, owner_factory, user)

    assert "hosted_mailbox_opt_in" not in (await client.get("/api/organizations/current")).json()
