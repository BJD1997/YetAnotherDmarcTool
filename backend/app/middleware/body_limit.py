"""Refuses request bodies over MAX_BODY_BYTES before any route reads them.
Counts the bytes as they arrive, so a body without Content-Length (chunked)
is cut off too. No route takes uploads."""

MAX_BODY_BYTES = 1024 * 1024


class BodyLimit:
    def __init__(self, app, max_bytes: int = MAX_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            return await _too_large(send)

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                # The client went away: pass that on.
                return await self.app(scope, _replay([message], receive), send)
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                return await _too_large(send)
            if not message.get("more_body", False):
                break

        return await self.app(scope, _replay([{"type": "http.request", "body": bytes(body), "more_body": False}], receive), send)


def _replay(messages: list, receive):
    async def _receive():
        if messages:
            return messages.pop(0)
        return await receive()

    return _receive


async def _too_large(send):
    body = b'{"detail":"request body too large"}'
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
