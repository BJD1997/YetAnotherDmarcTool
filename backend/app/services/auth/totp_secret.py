"""SQLAlchemy column type that encrypts a secret at rest with the app's
Fernet key (see app/services/crypto/secrets.py), so no call site has to
remember to. Writing one needs FERNET_KEY."""

import logging

from cryptography.fernet import InvalidToken
from sqlalchemy import String
from sqlalchemy.types import TypeDecorator

from app.services.crypto.secrets import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)


class EncryptedSecret(TypeDecorator):
    impl = String
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect) -> str | None:
        if value is None:
            return None
        return encrypt_secret(value).decode("ascii")

    def process_result_value(self, value: str | None, dialect) -> str | None:
        if value is None:
            return None
        try:
            return decrypt_secret(value.encode("ascii"))
        except (InvalidToken, ValueError):
            # None, not an exception: a recovery code must still work.
            logger.error(
                "a stored secret can't be decrypted with any configured FERNET_KEY — if the key was rotated, "
                "keep the previous key listed after the new one (FERNET_KEY=<new>,<old>)"
            )
            return None
