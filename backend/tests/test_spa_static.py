import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.middleware import spa_static


@pytest.fixture
async def site(tmp_path, monkeypatch):
    public, private = tmp_path / "static", tmp_path / "static-app"
    (private / "app-assets").mkdir(parents=True)
    public.mkdir()
    (tmp_path / "secret.txt").write_text("outside")
    (public / "index.html").write_text("sign in")
    (public / "robots.txt").write_text("robots")
    (private / "app.html").write_text("the app")
    (private / "app-assets" / "app-1.js").write_text("code")
    session = {"live": False}

    async def signed_in(_request):
        return session["live"]

    monkeypatch.setattr(spa_static, "signed_in", signed_in)
    app = FastAPI()
    app.get("/app-assets/{path:path}")(spa_static.make_serve_app_asset(private))
    app.get("/{full_path:path}")(spa_static.make_serve_spa(public, private))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, session


@pytest.mark.parametrize("path", ["/login", "/login/acme", "/set-password?token=x", "/admin/login"])
async def test_sign_in_pages_are_public(site, path):
    client, _ = site
    assert (await client.get(path)).text == "sign in"


@pytest.mark.parametrize(
    ("path", "to"),
    [
        ("/", "/login"), ("/domains/1", "/login"), ("/app.html", "/login"),
        ("/admin", "/admin/login"), ("/admin/updates", "/admin/login"),
    ],
)
async def test_the_app_needs_a_session(site, path, to):
    client, session = site
    response = await client.get(path)
    assert (response.status_code, response.headers["location"]) == (302, to)
    session["live"] = True
    response = await client.get(path)
    assert (response.text, response.headers["cache-control"]) == ("the app", "no-store")


async def test_app_files_need_a_session(site):
    client, session = site
    assert (await client.get("/app-assets/app-1.js")).status_code == 404
    session["live"] = True
    response = await client.get("/app-assets/app-1.js")
    assert response.text == "code"
    assert response.headers["cache-control"].startswith("private")
    assert (await client.get("/app-assets/nope.js")).status_code == 404


@pytest.mark.parametrize("live", [False, True])
async def test_nothing_outside_the_folders(site, live):
    client, session = site
    session["live"] = live
    for path in ("/%2e%2e/secret.txt", "/app-assets/%2e%2e/%2e%2e/secret.txt", "/app-assets/%2e%2e/app.html"):
        response = await client.get(path)
        assert "outside" not in response.text
        assert live or "the app" not in response.text
    assert (await client.get("/robots.txt")).text == "robots"
