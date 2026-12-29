"""Stands in for hosted_record and the DNS lookups: no test reaches
Cloudflare or a name server."""

import pytest

from app.config import settings
from app.services.dns_checks.resolver import DnsLookupError
from app.services.protection import hosted_record, service
from app.services.protection.hosted_record import Delegation, PrepareResult, WriteResult

ZONE = "dmarc.operator.example"


class FakeDns:
    def __init__(self):
        self.shown: dict[str, str | None] = {}  # what the name servers show per domain
        # Delegation status per domain. Not set: the CNAME is right, so "ok"
        # when a record is shown and "empty" when none is.
        self.status: dict[str, str] = {}
        self.write_status = "written"
        self.read_fails = False
        self.writes: list[tuple[str, str]] = []
        self.checks: list[str] = []
        self.prepared: list[str] = []
        self._accepted: dict[str, str] = {}  # taken by the provider, not shown yet

    def show_accepted(self):
        self.shown.update(self._accepted)
        self._accepted.clear()

    async def check_delegation(self, name):
        self.checks.append(name)
        record = self.shown.get(name)
        status = self.status.get(name) or ("ok" if record else "empty")
        if status == "empty":
            return Delegation(
                status="empty", domain=name, name=f"_dmarc.{name}", target=f"{name}._dmarc.{ZONE}",
                detail=f"{name}._dmarc.{ZONE} has no DMARC record: {name} has no DMARC record right now.",
            )
        return Delegation(
            status=status, domain=name, name=f"_dmarc.{name}", target=f"{name}._dmarc.{ZONE}",
            current_record=record, record_count=1 if record else 0,
            target_record=record if status == "ok" else None,
            detail=None if status == "ok" else f"_dmarc.{name} is {status}.",
            instruction=None if status == "ok" else f"Create a CNAME at _dmarc.{name}.",
        )

    async def write_target(self, name, record):
        self.writes.append((name, record))
        if self.write_status in ("failed", "unconfigured"):
            return WriteResult(status=self.write_status, detail="Cloudflare said no.")
        if self.write_status == "unconfirmed":
            self._accepted[name] = record
            return WriteResult(status="unconfirmed", detail="The name servers don't show it yet.", record=record)
        self.shown[name] = record
        return WriteResult(status="written", record=record)

    async def read_target(self, name):
        if self.read_fails:
            raise DnsLookupError("no name server answered")
        return self.shown.get(name)

    async def prepare(self, name):
        self.prepared.append(name)
        if hosted_record.has_pct(self.shown.get(name)):
            return PrepareResult(
                status="cannot_copy", detail=hosted_record.pct_instruction(name), record=self.shown.get(name),
                delegation=await self.check_delegation(name),
            )
        return PrepareResult(status="copied", record=self.shown.get(name), delegation=await self.check_delegation(name))

    async def fetch_published(self, name):
        record = self.shown.get(name)
        return service.Published(record, hosted_empty=record is None and name not in self.status)


@pytest.fixture
def dns(monkeypatch):
    from app.services.source_identification import service_identifier

    fake = FakeDns()

    async def _no_ptr(ip):
        return None

    for name in ("check_delegation", "write_target", "read_target", "prepare"):
        monkeypatch.setattr(hosted_record, name, getattr(fake, name))
    monkeypatch.setattr(service, "fetch_published", fake.fetch_published)
    monkeypatch.setattr(service, "CONFIRM_RETRY_SECONDS", 0)
    monkeypatch.setattr(service_identifier, "resolve_ptr", _no_ptr)
    monkeypatch.setattr(settings, "hosted_dmarc_domain", ZONE)
    # Never used: write_target is the fake's.
    monkeypatch.setattr(settings, "cloudflare_api_token", "not-a-token")
    monkeypatch.setattr(settings, "cloudflare_zone_id", "not-a-zone")
    return fake
