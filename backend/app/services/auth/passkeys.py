"""Passkeys (WebAuthn) for accounts that sign in here: local users and the
platform's own admins. A passkey replaces password and code together, so the
authenticator must verify the person (PIN, fingerprint, face)."""

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response, status
from sqlalchemy import delete, exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import settings
from app.models.passkey import Passkey, PasskeyChallenge
from app.models.platform_admin import PlatformAdmin
from app.models.user import User
from app.services.auth.session_manager import cookie_kwargs
from app.services.auth.tokens import hash_token, new_opaque_token

COOKIE = "yadt_passkey"
TTL = timedelta(minutes=5)
MAX_PER_ACCOUNT = 10
NEEDED = "add a passkey first"

Account = User | PlatformAdmin


def _host() -> str:
    return urlsplit(settings.public_base_url).hostname or ""


def available() -> bool:
    """Browsers offer passkeys on https:// with a host name, and on localhost."""
    host = _host()
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return settings.public_base_url.startswith("https://")


def require_available() -> None:
    if not available():
        raise HTTPException(
            status.HTTP_409_CONFLICT, "passkeys need PUBLIC_BASE_URL to be an https:// address with a host name"
        )


def _origin() -> str:
    url = urlsplit(settings.public_base_url)
    return f"{url.scheme}://{url.netloc}"


def _owner_column(account: Account):
    return Passkey.platform_admin_id if isinstance(account, PlatformAdmin) else Passkey.user_id


def _owner(account: Account) -> dict:
    return {"platform_admin_id" if isinstance(account, PlatformAdmin) else "user_id": account.id}


async def has_passkey(db: AsyncSession, account: Account) -> bool:
    return (await db.execute(select(exists().where(_owner_column(account) == account.id)))).scalar_one()


async def list_for(db: AsyncSession, account: Account) -> list[Passkey]:
    rows = await db.execute(select(Passkey).where(_owner_column(account) == account.id).order_by(Passkey.created_at))
    return list(rows.scalars())


async def remove_all(db: AsyncSession, account: Account) -> None:
    await db.execute(delete(Passkey).where(_owner_column(account) == account.id))


async def _new_challenge(db: AsyncSession, response: Response, challenge: bytes, purpose: str, owner: dict) -> None:
    now = datetime.now(timezone.utc)
    await db.execute(delete(PasskeyChallenge).where(PasskeyChallenge.expires_at < now))
    raw, token_hash = new_opaque_token()
    db.add(PasskeyChallenge(token_hash=token_hash, challenge=challenge, purpose=purpose, expires_at=now + TTL, **owner))
    response.set_cookie(COOKIE, raw, max_age=int(TTL.total_seconds()), **cookie_kwargs())


async def _take_challenge(db: AsyncSession, request: Request, purpose: str, owner: dict) -> bytes:
    """Deletes it in the same statement, so an answer counts once."""
    token = request.cookies.get(COOKIE)
    challenge = None
    if token:
        conditions = [
            PasskeyChallenge.token_hash == hash_token(token),
            PasskeyChallenge.purpose == purpose,
            PasskeyChallenge.expires_at > func.now(),
            *(getattr(PasskeyChallenge, column) == value for column, value in owner.items()),
        ]
        challenge = (
            await db.execute(delete(PasskeyChallenge).where(*conditions).returning(PasskeyChallenge.challenge))
        ).scalar_one_or_none()
    if challenge is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "that took too long: please try again")
    return challenge


async def registration_options(db: AsyncSession, response: Response, account: Account) -> dict:
    require_available()
    existing = await list_for(db, account)
    if len(existing) >= MAX_PER_ACCOUNT:
        raise HTTPException(status.HTTP_409_CONFLICT, f"an account can have {MAX_PER_ACCOUNT} passkeys: remove one first")
    options = generate_registration_options(
        rp_id=_host(),
        rp_name="YetAnotherDmarcTool",
        user_id=account.id.bytes,
        user_name=account.email,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=p.credential_id) for p in existing],
    )
    await _new_challenge(db, response, options.challenge, "register", _owner(account))
    return json.loads(options_to_json(options))


async def register(db: AsyncSession, request: Request, account: Account, credential: dict, name: str) -> Passkey:
    challenge = await _take_challenge(db, request, "register", _owner(account))
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=_host(),
            expected_origin=_origin(),
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this passkey couldn't be checked: please try again") from exc
    taken = await db.execute(select(exists().where(Passkey.credential_id == verified.credential_id)))
    if taken.scalar_one():
        raise HTTPException(status.HTTP_409_CONFLICT, "this passkey is already in use")
    passkey = Passkey(
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        name=name.strip() or "Passkey",
        **_owner(account),
    )
    db.add(passkey)
    return passkey


async def sign_in_options(db: AsyncSession, response: Response, realm: str) -> dict:
    """The same for everyone: the browser shows the passkeys it has here."""
    require_available()
    options = generate_authentication_options(rp_id=_host(), user_verification=UserVerificationRequirement.REQUIRED)
    await _new_challenge(db, response, options.challenge, f"sign-in-{realm}", {})
    return json.loads(options_to_json(options))


async def confirm_options(db: AsyncSession, response: Response, account: Account) -> dict:
    """For someone already signed in: only their own passkeys."""
    require_available()
    options = generate_authentication_options(
        rp_id=_host(),
        user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=p.credential_id) for p in await list_for(db, account)],
    )
    await _new_challenge(db, response, options.challenge, "confirm", _owner(account))
    return json.loads(options_to_json(options))


async def check_confirm(db: AsyncSession, request: Request, account: Account, credential: dict) -> bool:
    challenge = await _take_challenge(db, request, "confirm", _owner(account))
    return await _check(db, challenge, credential, _owner_column(account) == account.id) is not None


async def check_sign_in(db: AsyncSession, request: Request, realm: str, credential: dict) -> Passkey | None:
    """The passkey that signed, or None when it isn't one of this realm's."""
    challenge = await _take_challenge(db, request, f"sign-in-{realm}", {})
    owner_column = Passkey.platform_admin_id if realm == "admin" else Passkey.user_id
    return await _check(db, challenge, credential, owner_column.is_not(None))


async def _check(db: AsyncSession, challenge: bytes, credential: dict, belongs) -> Passkey | None:
    try:
        credential_id = base64url_to_bytes(str(credential.get("id", "")))
    except ValueError:
        return None
    passkey = (
        await db.execute(
            select(Passkey)
            .where(Passkey.credential_id == credential_id, belongs)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if passkey is None:
        return None
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=_host(),
            expected_origin=_origin(),
            credential_public_key=passkey.public_key,
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError):
        return None
    passkey.sign_count = verified.new_sign_count
    passkey.last_used_at = datetime.now(timezone.utc)
    return passkey
