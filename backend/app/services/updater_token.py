import hmac

from fastapi import Request

from app.config import settings


def from_updater(request: Request) -> bool:
    """Whether the request carries UPDATER_SHARED_SECRET."""
    token = request.headers.get("x-updater-token", "")
    secret = settings.updater_shared_secret
    return bool(secret) and hmac.compare_digest(token.encode(), secret.encode())
