"""Tokens for this container app's managed identity, from the endpoint Azure
Container Apps gives every replica."""

import os
import time

import httpx

from app.config import settings

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_TOKEN_EXCHANGE = "api://AzureADTokenExchange"
_cache: dict[str, tuple[float, str]] = {}


class ManagedIdentityError(RuntimeError):
    pass


def token(resource: str) -> str:
    cached = _cache.get(resource)
    if cached and cached[0] - time.time() > 300:
        return cached[1]
    endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
    if not endpoint or not header:
        raise ManagedIdentityError("there's no managed identity here (it only exists on Azure)")
    params = {"resource": resource, "api-version": "2019-08-01"}
    if settings.azure_client_id:
        params["client_id"] = settings.azure_client_id
    try:
        response = httpx.get(endpoint, params=params, headers={"X-IDENTITY-HEADER": header}, timeout=20)
        response.raise_for_status()
        body = response.json()
        _cache[resource] = (float(body["expires_on"]), body["access_token"])
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise ManagedIdentityError(f"couldn't get a managed identity token for {resource}: {type(exc).__name__}") from exc
    return _cache[resource][1]


def client_assertion() -> str:
    """Proves to Microsoft that this server is one of the app registrations
    that trust its identity: instead of a client secret."""
    return token(_TOKEN_EXCHANGE)


def client_proof(secret: str | None) -> dict[str, str]:
    """The form fields that go with a client_id in a token request."""
    if settings.entra_federated_credential:
        return {"client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": client_assertion()}
    return {"client_secret": secret or ""}
