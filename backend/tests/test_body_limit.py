import httpx

from app.middleware.body_limit import MAX_BODY_BYTES, BodyLimit


async def _echo(scope, receive, send):
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(len(body)).encode()})


def _client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=BodyLimit(_echo)), base_url="http://test")


async def test_a_normal_body_reaches_the_route():
    async with _client() as client:
        response = await client.post("/api/auth/login", content=b"x" * 100)
    assert response.status_code == 200 and response.text == "100"


async def test_a_large_declared_body_is_refused():
    async with _client() as client:
        response = await client.post("/api/auth/login", content=b"x" * (MAX_BODY_BYTES + 1))
    assert response.status_code == 413


async def test_a_large_chunked_body_is_refused():
    async def _chunks():
        for _ in range(3):
            yield b"x" * (MAX_BODY_BYTES // 2)

    async with _client() as client:
        response = await client.post("/api/auth/login", content=_chunks())
    assert response.status_code == 413


async def test_the_app_refuses_a_large_login(api):
    client, _owner_factory = api
    response = await client.post(
        "/api/auth/login", content=b'{"email": "' + b"a" * (MAX_BODY_BYTES + 10) + b'"}', headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413
