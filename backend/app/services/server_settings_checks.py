"""The Test buttons on the Server settings page: each signs in with the
values in use and changes nothing."""

import asyncio
import ipaddress
from collections.abc import Awaitable, Callable
from urllib.parse import quote

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.services.azure_identity import ManagedIdentityError, client_proof
from app.models.organization import Organization
from app.services.gmail import client as gmail
from app.services.graph.client_credentials import GraphAuthError, get_graph_token
from app.services.imap.client import ImapError, ImapSettings
from app.services.imap.poll import test_connection as imap_test_connection
from app.models.enums import ImapSecurity

client_factory: Callable[[], httpx.AsyncClient] = lambda: httpx.AsyncClient(timeout=15)


class CheckFailed(Exception):
    pass


async def _operator_tenant(db: AsyncSession) -> str | None:
    if settings.hosted_reports_tenant_id:
        return settings.hosted_reports_tenant_id
    return (
        await db.execute(
            select(Organization.entra_tenant_id)
            .where(Organization.is_operator, Organization.entra_tenant_id.is_not(None))
            .limit(1)
        )
    ).scalar_one_or_none()


async def _microsoft_app(tenant: str, client_id: str, secret: str | None) -> str:
    try:
        proof = await asyncio.to_thread(client_proof, secret)
    except ManagedIdentityError as exc:
        raise CheckFailed(f"{exc}.") from exc
    async with client_factory() as client:
        response = await client.post(
            f"https://login.microsoftonline.com/{quote(tenant, safe='')}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                **proof,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
    body = _json(response)
    if response.status_code == 200 and "access_token" in body:
        return "Microsoft accepts the ID and secret."
    detail = str(body.get("error_description") or body.get("error") or f"HTTP {response.status_code}").splitlines()[0]
    raise CheckFailed(f"Microsoft refused: {detail[:300]}")


def _json(response: httpx.Response) -> dict:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


async def _mail_app(db: AsyncSession) -> str:
    return await _microsoft(db, settings.entra_mail_client_id, settings.entra_mail_client_secret)


async def _sso_app(db: AsyncSession) -> str:
    return await _microsoft(db, settings.entra_sso_client_id, settings.entra_sso_client_secret)


async def _microsoft(db: AsyncSession, client_id: str | None, secret: str | None) -> str:
    if not client_id or not (secret or settings.entra_federated_credential):
        raise CheckFailed("Fill in both the ID and the secret.")
    tenant = await _operator_tenant(db)
    if not tenant:
        # Not a failure: Microsoft can only be asked with a tenant.
        return (
            "Saved, not tested yet: Microsoft can only be asked once a tenant is known. Set the report "
            "mailbox's tenant, or your own organization's tenant under Organizations, and test again."
        )
    return await _microsoft_app(tenant, client_id, secret)


async def _google_sso(_db: AsyncSession) -> str:
    if not settings.google_sso_client_id or not settings.google_sso_client_secret:
        raise CheckFailed("Fill in both the ID and the secret.")
    # A made-up code: Google checks the ID and secret before it.
    async with client_factory() as client:
        response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "authorization_code",
                "code": "settings-test",
                "client_id": settings.google_sso_client_id,
                "client_secret": settings.google_sso_client_secret,
                "redirect_uri": settings.google_sso_redirect_uri,
            },
        )
    error = _json(response).get("error")
    if error == "invalid_grant":
        return "Google accepts the ID and secret."
    if error == "redirect_uri_mismatch":
        raise CheckFailed(f"Add {settings.google_sso_redirect_uri} as a redirect URI in the Google Cloud console.")
    if error in ("invalid_client", "unauthorized_client"):
        raise CheckFailed("Google doesn't accept this ID and secret.")
    raise CheckFailed(f"Google answered {error or f'HTTP {response.status_code}'}.")


async def _google_mail(_db: AsyncSession) -> str:
    account = gmail.load_service_account()
    if account is None:
        raise CheckFailed("No service account key is set.")
    if settings.hosted_reports_source != "google" or not settings.hosted_reports_mailbox_address:
        return f"The key is readable (client ID {account.client_id}). Access is tested when a mailbox is connected."
    await gmail.access_token(account, settings.hosted_reports_mailbox_address)
    return f"Google lets the service account read {settings.hosted_reports_mailbox_address}."


async def _report_mailbox(_db: AsyncSession) -> str:
    address = settings.hosted_reports_mailbox_address
    if not address:
        raise CheckFailed("Fill in the mailbox address.")
    if settings.hosted_reports_source == "imap":
        if not (settings.hosted_reports_imap_host and settings.hosted_reports_imap_username and settings.hosted_reports_imap_password):
            raise CheckFailed("Fill in the IMAP server, username and password.")
        count, authserv_id = await imap_test_connection(
            ImapSettings(
                host=settings.hosted_reports_imap_host,
                port=settings.hosted_reports_imap_port,
                security=ImapSecurity(settings.hosted_reports_imap_security),
                username=settings.hosted_reports_imap_username,
                password=settings.hosted_reports_imap_password,
                folder=settings.hosted_reports_imap_folder,
                processed_folder=settings.hosted_reports_imap_processed_folder,
            ),
            allow_private=True,
        )
        message = f"Signed in to {address}: {count} messages in {settings.hosted_reports_imap_folder}."
        if not settings.hosted_reports_imap_authserv_id:
            found = f" The newest message has {authserv_id}." if authserv_id else ""
            message += f" Set the mail server's ID too, or no report is read.{found}"
        return message
    if settings.hosted_reports_source == "google":
        account = gmail.load_service_account()
        if account is None:
            raise CheckFailed("Add the Google service account key under Google Workspace first.")
        count = await gmail.GmailMailbox(account, address).inbox_count()
        return f"Signed in to {address}: {count} messages in the inbox."
    if not settings.hosted_reports_tenant_id:
        raise CheckFailed("Fill in the mailbox's Microsoft tenant.")
    if not settings.entra_mail_client_id or not (
        settings.entra_mail_client_secret or settings.entra_federated_credential
    ):
        raise CheckFailed("Add the mail access app under Microsoft 365 first.")
    token = await get_graph_token(settings.hosted_reports_tenant_id)
    async with client_factory() as client:
        response = await client.get(
            f"https://graph.microsoft.com/v1.0/users/{quote(address, safe='@')}/mailFolders/inbox",
            params={"$select": "totalItemCount"},
            headers={"Authorization": f"Bearer {token}"},
        )
    if response.status_code != 200:
        error = _json(response).get("error")
        code = error.get("code") if isinstance(error, dict) else None
        raise CheckFailed(f"Microsoft doesn't let the app read {address}: {code or f'HTTP {response.status_code}'}.")
    return f"Signed in to {address}: {_json(response).get('totalItemCount', 0)} messages in the inbox."


async def _cloudflare(_db: AsyncSession) -> str:
    if not settings.cloudflare_api_token or not settings.cloudflare_zone_id:
        raise CheckFailed("Fill in both the zone ID and the token.")
    async with client_factory() as client:
        response = await client.get(
            f"https://api.cloudflare.com/client/v4/zones/{quote(settings.cloudflare_zone_id, safe='')}/dns_records",
            params={"per_page": 1, "type": "TXT"},
            headers={"Authorization": f"Bearer {settings.cloudflare_api_token}"},
        )
    if response.status_code != 200:
        errors = _json(response).get("errors") or [{}]
        first = errors[0] if isinstance(errors[0], dict) else {}
        code = f", code {first['code']}" if first.get("code") else ""
        raise CheckFailed(f"Cloudflare refused: {first.get('message') or 'no reason given'} (HTTP {response.status_code}{code}).")
    return "Cloudflare lets the token read this zone's DNS records."


async def _seen_from(local_address: str) -> str | None:
    """The address Cloudflare sees a request from this server come from."""
    transport = httpx.AsyncHTTPTransport(local_address=local_address)
    try:
        async with httpx.AsyncClient(timeout=8, transport=transport) as client:
            response = await client.get("https://www.cloudflare.com/cdn-cgi/trace")
    except (httpx.HTTPError, OSError):
        return None
    for line in response.text.splitlines():
        if line.startswith("ip="):
            try:
                return str(ipaddress.ip_address(line[3:].strip()))
            except ValueError:
                return None
    return None


# A platform may send each connection out from another address of a small set.
OUTBOUND_TRIES = 16


async def outbound_addresses() -> list[str]:
    """This server's outgoing IPv4 and IPv6 addresses, for a token that only
    works from certain addresses: each one seen in a burst of connections."""
    found = await asyncio.gather(*(_seen_from(local) for local in ("0.0.0.0", "::") for _ in range(OUTBOUND_TRIES)))
    return sorted({address for address in found if address}, key=lambda a: (":" in a, ipaddress.ip_address(a)))


CHECKS: dict[str, tuple[tuple[str, Callable[[AsyncSession], Awaitable[str]]], ...]] = {
    "microsoft": (("Mail access app", _mail_app), ("Sign-in app", _sso_app)),
    "google": (("Sign-in app", _google_sso), ("Service account", _google_mail)),
    "report_mailbox": (("Report mailbox", _report_mailbox),),
    "cloudflare": (("Cloudflare", _cloudflare),),
}


async def run(section: str, db: AsyncSession) -> list[dict]:
    results = []
    for name, check in CHECKS[section]:
        try:
            ok, message = True, await asyncio.wait_for(check(db), timeout=40)
        except (CheckFailed, gmail.GmailError, ImapError, GraphAuthError) as exc:
            ok, message = False, str(exc)[:500]
        except (httpx.HTTPError, TimeoutError) as exc:
            ok, message = False, f"Couldn't connect ({type(exc).__name__})."
        results.append({"name": name, "ok": ok, "message": message})
    return results
