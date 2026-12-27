import gzip

import httpx
import pytest

from app.services.bounded_http import CompressedResponse, ResponseTooLarge, read_limited


async def _read(response_kwargs, max_bytes=1000):
    def _handler(request):
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(200, **response_kwargs)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        async with client.stream("GET", "https://example.test/", headers={"Accept-Encoding": "identity"}) as response:
            return await read_limited(response, max_bytes)


async def test_a_plain_body_is_read():
    assert await _read({"content": b"hello"}) == b"hello"


async def test_a_body_over_the_limit_is_refused():
    with pytest.raises(ResponseTooLarge):
        await _read({"content": b"x" * 1001})


async def test_a_compressed_body_is_refused_before_unpacking():
    bomb = gzip.compress(b"\0" * 10_000_000)
    with pytest.raises(CompressedResponse):
        await _read({"content": bomb, "headers": {"Content-Encoding": "gzip"}}, max_bytes=len(bomb) + 1)
