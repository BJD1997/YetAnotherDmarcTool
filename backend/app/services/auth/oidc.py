"""A generic OpenID Connect client: Google sign-in and organizations' own
providers (Authentik, Keycloak, ...). Microsoft keeps entra_oidc.py, which
handles its multi-tenant issuers.

Every request to an issuer is checked against private addresses first
(unless Provider.allow_private), never follows redirects and reads at most
MAX_RESPONSE_BYTES: the issuer URL can come from an org admin."""

import asyncio
import dataclasses
import json
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable
from contextvars import ContextVar
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from app.services.bounded_http import NO_COMPRESSION, CompressedResponse, ResponseTooLarge, read_limited
from app.services.dns_checks.ssrf_guard import BlockedAddressError, assert_public_host, public_only_client

CACHE_SECONDS = 3600
MAX_RESPONSE_BYTES = 1_000_000
# Whole request, not per read: a slow server can't hold a request open.
TOTAL_TIMEOUT_SECONDS = 15
MAX_CACHE_ENTRIES = 100
LEEWAY_SECONDS = 60
_ALLOWED_ALGORITHMS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}

# Set per request: whether this provider may be on a private address.
_private_ok: ContextVar[bool] = ContextVar("oidc_private_ok", default=False)


def _client() -> httpx.AsyncClient:
    if _private_ok.get():
        return httpx.AsyncClient(timeout=10, follow_redirects=False)
    return public_only_client(timeout=10, follow_redirects=False)


client_factory: Callable[[], httpx.AsyncClient] = _client

_discovery_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_jwks_cache: OrderedDict[str, tuple[float, jwt.PyJWKSet]] = OrderedDict()


def _cache_get(cache: OrderedDict, key: str):
    entry = cache.get(key)
    if entry is None or time.monotonic() - entry[0] >= CACHE_SECONDS:
        return None
    cache.move_to_end(key)
    return entry[1]


def _cache_put(cache: OrderedDict, key: str, value) -> None:
    cache[key] = (time.monotonic(), value)
    cache.move_to_end(key)
    while len(cache) > MAX_CACHE_ENTRIES:
        cache.popitem(last=False)


class OidcError(Exception):
    """Anything that makes a sign-in through this provider impossible; the
    message is safe to show to the admin setting it up."""


@dataclasses.dataclass(frozen=True)
class Provider:
    issuer: str
    client_id: str
    client_secret: str
    allow_private: bool = False


def clear_caches() -> None:
    _discovery_cache.clear()
    _jwks_cache.clear()


def normalize_issuer(value: str, *, allow_private: bool = False) -> str:
    issuer = value.strip()
    if issuer.endswith("/"):
        issuer = issuer[:-1]
    parts = urlsplit(issuer)
    allowed_schemes = {"https", "http"} if allow_private else {"https"}
    if parts.scheme not in allowed_schemes or not parts.hostname or parts.query or parts.fragment:
        raise OidcError("the issuer must be an https:// address, for example https://auth.example.com/application/o/yadt")
    return issuer


async def _checked_url(url: str, provider: Provider) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" and not (provider.allow_private and parts.scheme == "http"):
        raise OidcError(f"{url} isn't an https:// address")
    if not provider.allow_private:
        try:
            await assert_public_host(parts.hostname or "")
        except BlockedAddressError as exc:
            raise OidcError(str(exc)) from exc
    return url


async def _request(method: str, url: str, what: str, *, allow_private: bool = False, **kwargs) -> tuple[int, bytes]:
    """Status and body, read up to MAX_RESPONSE_BYTES within
    TOTAL_TIMEOUT_SECONDS."""
    kwargs["headers"] = {**kwargs.get("headers", {}), **NO_COMPRESSION}
    token = _private_ok.set(allow_private)
    try:
        async with asyncio.timeout(TOTAL_TIMEOUT_SECONDS):
            async with client_factory() as client:
                async with client.stream(method, url, **kwargs) as response:
                    return response.status_code, await read_limited(response, MAX_RESPONSE_BYTES)
    except ResponseTooLarge as exc:
        raise OidcError(f"{what} is too large") from exc
    except CompressedResponse as exc:
        raise OidcError(f"{what} sent a compressed answer ({exc})") from exc
    except TimeoutError as exc:
        raise OidcError(f"{what} took too long to answer") from exc
    except httpx.HTTPError as exc:
        raise OidcError(f"couldn't reach {what}: {exc.__class__.__name__}") from exc
    finally:
        _private_ok.reset(token)


def _json(status_code: int, body: bytes, what: str) -> dict:
    if status_code != 200:
        raise OidcError(f"{what} answered HTTP {status_code}{_oauth_error(body)}")
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise OidcError(f"{what} isn't JSON") from exc
    if not isinstance(data, dict):
        raise OidcError(f"{what} isn't a JSON object")
    return data


def _oauth_error(body: bytes) -> str:
    """The provider's own reason (RFC 6749 section 5.2), e.g. invalid_client
    for a wrong client secret: it says what to fix."""
    try:
        data = json.loads(body) if len(body) <= 10_000 else {}
    except ValueError:
        return ""
    if not isinstance(data, dict) or not isinstance(data.get("error"), str):
        return ""
    detail = data.get("error_description")
    reason = data["error"][:100] + (f": {detail[:200]}" if isinstance(detail, str) and detail else "")
    return f" ({reason})"


async def _get(url: str, provider: Provider, what: str) -> dict:
    await _checked_url(url, provider)
    return _json(*await _request("GET", url, what, allow_private=provider.allow_private), what)


async def discover(provider: Provider) -> dict:
    cached = _cache_get(_discovery_cache, provider.issuer)
    if cached is not None:
        return cached
    doc = await _get(f"{provider.issuer}/.well-known/openid-configuration", provider, "the discovery document")
    if doc.get("issuer") not in (provider.issuer, provider.issuer + "/"):
        raise OidcError(f"the discovery document is for {doc.get('issuer')!r}, not {provider.issuer!r}")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not isinstance(doc.get(key), str):
            raise OidcError(f"the discovery document has no {key}")
    _cache_put(_discovery_cache, provider.issuer, doc)
    return doc


def authorization_url(
    discovery: dict,
    provider: Provider,
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    login_hint: str | None = None,
    extra: dict[str, str] | None = None,
) -> str:
    params = {
        "client_id": provider.client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        **({"login_hint": login_hint} if login_hint else {}),
        **(extra or {}),
    }
    return f"{discovery['authorization_endpoint']}?{urlencode(params)}"


async def exchange_code(discovery: dict, provider: Provider, *, code: str, code_verifier: str, redirect_uri: str) -> dict:
    url = await _checked_url(discovery["token_endpoint"], provider)
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "client_id": provider.client_id,
        "client_secret": provider.client_secret,
    }
    tokens = _json(*await _request("POST", url, "the token endpoint", allow_private=provider.allow_private, data=data), "the token endpoint")
    if not isinstance(tokens.get("id_token"), str):
        raise OidcError("the token endpoint returned no id_token")
    return tokens


async def _jwks(discovery: dict, provider: Provider, *, refresh: bool = False) -> jwt.PyJWKSet:
    uri = discovery["jwks_uri"]
    cached = None if refresh else _cache_get(_jwks_cache, uri)
    if cached is not None:
        return cached
    try:
        keys = jwt.PyJWKSet.from_dict(await _get(uri, provider, "the signing keys"))
    except jwt.PyJWTError as exc:
        raise OidcError(f"the signing keys can't be read: {exc}") from exc
    _cache_put(_jwks_cache, uri, keys)
    return keys


async def _signing_key(discovery: dict, provider: Provider, id_token: str) -> jwt.PyJWK:
    try:
        kid = jwt.get_unverified_header(id_token).get("kid")
    except jwt.PyJWTError as exc:
        raise OidcError(f"malformed id_token: {exc}") from exc
    for refresh in (False, True):  # a new key: fetch the set once more
        keys = await _jwks(discovery, provider, refresh=refresh)
        matches = [k for k in keys.keys if kid is None or k.key_id == kid]
        if matches:
            return matches[0]
    raise OidcError("the id_token is signed with an unknown key")


async def validate_id_token(discovery: dict, provider: Provider, id_token: str, *, nonce: str) -> dict:
    key = await _signing_key(discovery, provider, id_token)
    supported = set(discovery.get("id_token_signing_alg_values_supported") or ["RS256"])
    algorithms = sorted(supported & _ALLOWED_ALGORITHMS) or ["RS256"]
    try:
        claims = jwt.decode(
            id_token,
            key.key,
            algorithms=algorithms,
            audience=provider.client_id,
            issuer=discovery["issuer"],
            leeway=LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise OidcError(f"the id_token isn't valid: {exc}") from exc
    audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if len(audiences) > 1 and claims.get("azp") != provider.client_id:
        raise OidcError("the id_token is meant for more than this app")
    if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"].encode(), nonce.encode()):
        raise OidcError("the id_token doesn't belong to this sign-in")
    return claims
