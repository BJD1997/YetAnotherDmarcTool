"""Settings a platform admin can change on the Server settings page.

They live encrypted in server_settings and are laid over the `settings`
object, so the rest of the app reads them like any other setting. The
environment wins: a value set there is shown read-only. Every process loads
them at startup and looks for changes every REFRESH_SECONDS.
"""

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Literal, get_args, get_origin

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, settings
from app.db.rls import set_platform_admin_context
from app.models.server_setting import ServerSetting

logger = logging.getLogger(__name__)

REFRESH_SECONDS = 15
WIZARD_DONE_KEY = "_wizard_done"
MAX_VALUE_CHARS = 16_384


@dataclass(frozen=True)
class Field:
    key: str
    secret: bool = False


SECTIONS: dict[str, tuple[Field, ...]] = {
    "microsoft": (
        Field("entra_mail_client_id"),
        Field("entra_mail_client_secret", secret=True),
        Field("entra_sso_client_id"),
        Field("entra_sso_client_secret", secret=True),
    ),
    "google": (
        Field("google_sso_client_id"),
        Field("google_sso_client_secret", secret=True),
        Field("google_mail_service_account_json", secret=True),
    ),
    "report_mailbox": (
        Field("hosted_reports_source"),
        Field("hosted_reports_mailbox_address"),
        Field("hosted_reports_address_domain"),
        Field("hosted_reports_tenant_id"),
        Field("hosted_reports_imap_host"),
        Field("hosted_reports_imap_port"),
        Field("hosted_reports_imap_security"),
        Field("hosted_reports_imap_username"),
        Field("hosted_reports_imap_password", secret=True),
        Field("hosted_reports_imap_folder"),
        Field("hosted_reports_imap_processed_folder"),
        Field("hosted_reports_imap_authserv_id"),
    ),
    "cloudflare": (Field("cloudflare_zone_id"), Field("cloudflare_api_token", secret=True)),
    "instance": (
        Field("msp_mode"),
        Field("require_admin_passkey"),
        Field("security_contact_email"),
        Field("mta_sts_policy_hostname"),
        Field("mta_sts_policy_body"),
        Field("mask_sign_in_ips"),
        Field("update_check_enabled"),
    ),
}
FIELDS = {field.key: field for fields in SECTIONS.values() for field in fields}
# Another mailbox: the saved position in the old one means nothing there.
MAILBOX_KEYS = {"hosted_reports_source", "hosted_reports_mailbox_address", "hosted_reports_tenant_id"}

# Where the IMAP password is sent.
_IMAP_LOGIN_KEYS = ("hosted_reports_imap_host", "hosted_reports_imap_port", "hosted_reports_imap_username")
_IMAP_PASSWORD = "hosted_reports_imap_password"

_DEFAULTS = {key: Settings.model_fields[key].default for key in FIELDS}
# Set in the environment, to something other than the default: compose files
# may pass the defaults along.
_FROM_ENV = frozenset(
    key for key in FIELDS if key in settings.model_fields_set and getattr(settings, key) != _DEFAULTS[key]
)

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$", re.I)
_EMAIL = re.compile(r"^[^@\s<>,;]+@[a-z0-9.-]+\.[a-z0-9-]+$", re.I)
_TOKEN = re.compile(r"^[!-~]+$")
_PATTERNS = {
    "security_contact_email": (_EMAIL, "an email address"),
    "hosted_reports_mailbox_address": (_EMAIL, "an email address"),
    "hosted_reports_address_domain": (_HOSTNAME, "a domain name"),
    "hosted_reports_tenant_id": (_HOSTNAME, "a tenant ID or domain name"),
    "mta_sts_policy_hostname": (_HOSTNAME, "a host name"),
    "cloudflare_zone_id": (re.compile(r"^[0-9a-f]{32}$", re.I), "a zone ID (32 letters and digits)"),
    "entra_mail_client_id": (_TOKEN, "an ID without spaces"),
    "entra_sso_client_id": (_TOKEN, "an ID without spaces"),
    "google_sso_client_id": (_TOKEN, "an ID without spaces"),
    "hosted_reports_imap_authserv_id": (_TOKEN, "one word"),
}
_GOOGLE_TOKEN_URIS = {"https://oauth2.googleapis.com/token", "https://accounts.google.com/o/oauth2/token"}


class InvalidSetting(ValueError):
    pass


def set_by_environment(key: str) -> bool:
    if key == "google_mail_service_account_json" and settings.google_mail_service_account_file:
        return True  # the file wins
    return key in _FROM_ENV


def options(key: str) -> list[str] | None:
    annotation = Settings.model_fields[key].annotation
    return list(get_args(annotation)) if get_origin(annotation) is Literal else None


def kind(key: str) -> str:
    annotation = Settings.model_fields[key].annotation
    if annotation is bool:
        return "boolean"
    if annotation is int:
        return "number"
    return "choice" if options(key) else "text"


def parse(key: str, value: object) -> object:
    """The value as the setting's own type, or InvalidSetting with what's wrong."""
    if isinstance(value, str):
        value = value.strip()
        if len(value) > MAX_VALUE_CHARS:
            raise InvalidSetting("is too long")
    try:
        parsed = TypeAdapter(Settings.model_fields[key].annotation).validate_python(value)
    except ValidationError as exc:
        raise InvalidSetting("isn't a valid value") from exc
    if key in _PATTERNS and not _PATTERNS[key][0].match(str(parsed)):
        raise InvalidSetting(f"must be {_PATTERNS[key][1]}")
    if key == "hosted_reports_imap_port" and not 1 <= int(parsed) <= 65535:
        raise InvalidSetting("must be between 1 and 65535")
    if key == "hosted_reports_imap_host" and (not isinstance(parsed, str) or not re.match(r"^[A-Za-z0-9.:-]{1,253}$", parsed)):
        raise InvalidSetting("must be a host name or IP address")
    if key == "google_mail_service_account_json":
        _check_service_account(str(parsed))
    if isinstance(parsed, str) and key != "mta_sts_policy_body" and key != "google_mail_service_account_json":
        if any(ord(c) < 32 for c in parsed):
            raise InvalidSetting("can't contain line breaks")
    return parsed


def password_needed(changes: dict[str, object]) -> str | None:
    """What's missing when `changes` (None: cleared) would send the current
    IMAP password to another server or as another user."""
    moved = any(
        key in changes and (_DEFAULTS[key] if changes[key] is None else changes[key]) != getattr(settings, key)
        for key in _IMAP_LOGIN_KEYS
    )
    if not moved or not settings.hosted_reports_imap_password:
        return None
    if set_by_environment(_IMAP_PASSWORD):
        return (
            "HOSTED_REPORTS_IMAP_PASSWORD is set by the server's environment: "
            "change the IMAP server, port and username there too"
        )
    if _IMAP_PASSWORD in changes:
        return None
    return "Enter the password again: the IMAP server, port or username changed"


def _check_service_account(raw: str) -> None:
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise InvalidSetting("isn't valid JSON: paste the whole key file") from exc
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise InvalidSetting("isn't a service account key")
    if not all(isinstance(data.get(k), str) and data[k] for k in ("client_email", "client_id", "private_key")):
        raise InvalidSetting("is missing client_email, client_id or private_key")
    # The server signs in at this address.
    if data.get("token_uri", "https://oauth2.googleapis.com/token") not in _GOOGLE_TOKEN_URIS:
        raise InvalidSetting("has a token_uri that isn't Google's")


def apply(stored: dict[str, str]) -> None:
    """Lays stored values (JSON) over the settings; keys without one go back
    to the default."""
    changed = False
    for key in FIELDS:
        if key in _FROM_ENV:
            continue
        value = _DEFAULTS[key]
        if key in stored:
            try:
                value = parse(key, json.loads(stored[key]))
            except ValueError as exc:
                logger.error("server setting %s ignored: %s", key, exc)
        if getattr(settings, key) != value:
            setattr(settings, key, value)
            changed = True
    if changed:
        _forget_cached_sign_ins()


def _forget_cached_sign_ins() -> None:
    from app.services.gmail import client as gmail_client
    from app.services.graph import client_credentials

    client_credentials._apps.clear()
    gmail_client.clear_tokens()


async def load(db: AsyncSession) -> None:
    await set_platform_admin_context(db, is_admin=True)
    rows = (await db.execute(select(ServerSetting.key, ServerSetting.value))).all()
    # None: written under a FERNET_KEY this server no longer has (logged there).
    apply({row.key: row.value for row in rows if row.key in FIELDS and row.value is not None})


async def _version(db: AsyncSession) -> tuple:
    await set_platform_admin_context(db, is_admin=True)
    return tuple((await db.execute(select(func.count(), func.max(ServerSetting.updated_at)))).one())


async def refresh_loop(session_factory) -> None:
    seen: tuple | None = None
    while True:
        try:
            async with session_factory() as db:
                version = await _version(db)
                if version != seen:
                    await load(db)
                    seen = version
                await db.rollback()
        except Exception:
            logger.exception("couldn't refresh the server settings")
        await asyncio.sleep(REFRESH_SECONDS)
