import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class DnsConnectionRequest(BaseModel):
    provider: Literal["cloudflare"]
    zone_name: str = Field(max_length=253)
    credential: str = Field(min_length=1, max_length=2000)
    zone_ref: str | None = Field(default=None, max_length=255)

    @field_validator("zone_name")
    @classmethod
    def _zone(cls, value: str) -> str:
        value = value.strip().lower().rstrip(".")
        if not re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z0-9-]{2,}", value):
            raise ValueError("not a DNS zone name, for example example.com")
        return value

    @field_validator("credential")
    @classmethod
    def _credential(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("enter the provider's API token")
        return value


class ProtectionReviewRequest(BaseModel):
    sender_key: str = Field(min_length=1, max_length=300)
    status: Literal["approved", "blocked"] | None


class PublishRecordRequest(BaseModel):
    # The record the page showed; nothing else is published.
    record: str = Field(min_length=1, max_length=1024)
