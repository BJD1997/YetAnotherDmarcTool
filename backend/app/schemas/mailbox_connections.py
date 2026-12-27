import re

from pydantic import BaseModel, Field, field_validator, model_validator

from app.models.enums import ImapSecurity


class GoogleMailboxRequest(BaseModel):
    mailbox_address: str = Field(max_length=320)

    @field_validator("mailbox_address")
    @classmethod
    def _address(cls, value: str) -> str:
        value = value.strip().lower()
        if not _ADDRESS_RE.match(value):
            raise ValueError("not a valid email address")
        return value


class MailboxConnectionSetRequest(BaseModel):
    mailbox_address: str = Field(max_length=320)

    @field_validator("mailbox_address")
    @classmethod
    def _address(cls, value: str) -> str:
        # It ends up in a Microsoft Graph URL path: no other characters.
        value = value.strip().lower()
        if not _GRAPH_ADDRESS_RE.match(value):
            raise ValueError("not a valid email address")
        return value
    # For an organization without Microsoft sign-in: the ticket from a
    # passed test sign-in with Microsoft, which names the mailbox's tenant.
    ticket: str | None = Field(default=None, max_length=4096)


_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")
# Printable ASCII: IMAP folder names outside it need a special encoding.
_FOLDER_RE = re.compile(r"^[ -~]{1,255}$")
_GRAPH_ADDRESS_RE = re.compile(r"^[a-z0-9._%+'-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}$")
_ADDRESS_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


class ImapConnectionRequest(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)
    security: ImapSecurity
    username: str = Field(min_length=1, max_length=320)
    # Left out: keep the stored password (only for the same server and user).
    password: str | None = Field(default=None, min_length=1, max_length=512)
    # The address reports are sent to (the DMARC rua= target). Left out: the
    # username, which is usually that address. Some providers sign in with a
    # different name.
    report_address: str | None = Field(default=None, max_length=320)
    folder: str = "INBOX"
    processed_folder: str = "DMARC processed"
    # The mail server's Authentication-Results ID (RFC 8601), usually its
    # host name: only its checks count for the report sender check. Empty
    # until known; Test connection detects it.
    authserv_id: str | None = Field(default=None, max_length=255)

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        value = value.strip().lower().rstrip(".")
        if not _HOST_RE.match(value):
            raise ValueError("not a valid server name")
        return value

    @field_validator("folder", "processed_folder")
    @classmethod
    def _folder(cls, value: str) -> str:
        value = value.strip()
        if not _FOLDER_RE.match(value):
            raise ValueError("use letters, digits, spaces and common punctuation only")
        return value

    @field_validator("authserv_id")
    @classmethod
    def _authserv_id(cls, value: str | None) -> str | None:
        value = (value or "").strip().lower()
        if not value:
            return None
        if not re.fullmatch(r"[a-z0-9._:-]{1,255}", value):
            raise ValueError("an Authentication-Results ID looks like a host name, for example mx.example.com")
        return value

    @field_validator("report_address")
    @classmethod
    def _report_address(cls, value: str | None) -> str | None:
        value = (value or "").strip().lower()
        if not value:
            return None
        if not _ADDRESS_RE.match(value):
            raise ValueError("not a valid email address")
        return value

    @model_validator(mode="after")
    def _different_folders(self) -> "ImapConnectionRequest":
        if self.folder.lower() == self.processed_folder.lower():
            raise ValueError("the processed folder must be different from the folder reports arrive in")
        return self

    @property
    def mailbox_address(self) -> str | None:
        """The report address, or the username when that is an address."""
        if self.report_address:
            return self.report_address
        username = self.username.strip().lower()
        return username if _ADDRESS_RE.match(username) else None
