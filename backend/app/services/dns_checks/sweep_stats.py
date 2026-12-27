"""Per-organization time in the shared sweeps: a budget per run, and what
the last run took, for the admin console."""

import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.organization import Organization

# Minutes one organization's domains may take per sweep run. The rest wait
# for the next run, where they're the longest waiting and go first.
DEFAULT_SWEEP_BUDGET_MINUTES = 30


def _now() -> float:
    return time.monotonic()


class SweepClock:
    def __init__(self):
        self._orgs: dict[uuid.UUID, dict] = {}
        self._budgets: dict[uuid.UUID, float] = {}

    def _entry(self, organization_id: uuid.UUID) -> dict:
        return self._orgs.setdefault(
            organization_id, {"domains": 0, "seconds": 0.0, "failed": 0, "timed_out": 0, "deferred": 0}
        )

    def set_budget(self, organization_id: uuid.UUID, minutes: int | None) -> None:
        self._budgets[organization_id] = (minutes or DEFAULT_SWEEP_BUDGET_MINUTES) * 60

    def over_budget(self, organization_id: uuid.UUID) -> bool:
        budget = self._budgets.get(organization_id, DEFAULT_SWEEP_BUDGET_MINUTES * 60)
        return self._entry(organization_id)["seconds"] >= budget

    def defer(self, organization_id: uuid.UUID) -> None:
        self._entry(organization_id)["deferred"] += 1

    def start(self) -> float:
        return _now()

    def done(self, organization_id: uuid.UUID, started: float, *, failed: bool = False, timed_out: bool = False) -> None:
        entry = self._entry(organization_id)
        entry["domains"] += 1
        entry["seconds"] += _now() - started
        entry["failed"] += failed
        entry["timed_out"] += timed_out

    async def save(self, db: AsyncSession, column: str) -> None:
        """Writes each organization's numbers to organizations.<column>.
        Caller commits."""
        finished_at = datetime.now(timezone.utc).isoformat()
        for organization_id, entry in self._orgs.items():
            stats = {**entry, "seconds": round(entry["seconds"], 1), "finished_at": finished_at}
            await db.execute(update(Organization).where(Organization.id == organization_id).values({column: stats}))
