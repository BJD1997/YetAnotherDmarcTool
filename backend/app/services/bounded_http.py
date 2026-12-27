"""Reading a response body from a server someone else runs."""

import httpx

# Send with every request whose body goes through read_limited.
NO_COMPRESSION = {"Accept-Encoding": "identity"}


class ResponseTooLarge(Exception):
    pass


class CompressedResponse(Exception):
    pass


async def read_limited(response: httpx.Response, max_bytes: int) -> bytes:
    """The body as sent, at most max_bytes. A compressed body is refused:
    its unpacked size isn't known until it's unpacked."""
    encoding = response.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity"):
        raise CompressedResponse(encoding)
    if response.is_stream_consumed:
        # A body given whole (httpx.Response(content=...)), not read from a socket.
        if len(response.content) > max_bytes:
            raise ResponseTooLarge
        return response.content
    body = bytearray()
    async for chunk in response.aiter_raw():
        body += chunk
        if len(body) > max_bytes:
            raise ResponseTooLarge
    return bytes(body)
