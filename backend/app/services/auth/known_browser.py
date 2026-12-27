"""A browser that completed a sign-in (password and code) to an account
gets its own password-attempt counter for that account. Someone failing
the password on purpose fills the account's shared counter, which then
only blocks browsers that never signed in to it."""

import json
import secrets

from cryptography.fernet import InvalidToken
from fastapi import Request, Response

from app.services.auth.session_manager import cookie_kwargs
from app.services.crypto.secrets import SecretKeyNotConfigured, fernet

COOKIE = "yadt_known_browser"
MAX_AGE_SECONDS = 180 * 24 * 3600


def account_key(email: str, *, admin: bool = False) -> str:
    key = email.strip().lower()
    return f"admin:{key}" if admin else key


def remember(response: Response, key: str) -> None:
    try:
        token = fernet().encrypt(json.dumps({"k": key, "n": secrets.token_urlsafe(16)}).encode())
    except SecretKeyNotConfigured:
        return
    response.set_cookie(COOKIE, token.decode(), max_age=MAX_AGE_SECONDS, **cookie_kwargs())


def limiter_key(request: Request, key: str) -> str:
    """This browser's own counter when it signed in to `key` before,
    otherwise the account's shared one."""
    token = request.cookies.get(COOKIE)
    if not token:
        return key
    try:
        data = json.loads(fernet().decrypt(token.encode(), ttl=MAX_AGE_SECONDS))
    except (InvalidToken, SecretKeyNotConfigured, ValueError, TypeError):
        return key
    if not isinstance(data, dict) or data.get("k") != key or not isinstance(data.get("n"), str):
        return key
    return f"{key}|{data['n']}"
