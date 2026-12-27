"""Marks a one-time code as used with a conditional UPDATE, so two parallel
requests with the same code can't both get in: the second one waits for the
first to commit and then matches no row."""

from sqlalchemy import func, or_, update
from sqlalchemy.ext.asyncio import AsyncSession


async def claim_totp_step(db: AsyncSession, model, row_id, step: int) -> bool:
    """model is User or PlatformAdmin."""
    result = await db.execute(
        update(model)
        .where(model.id == row_id, or_(model.otp_last_used_step.is_(None), model.otp_last_used_step < step))
        .values(otp_last_used_step=step)
        .execution_options(synchronize_session="fetch")
    )
    return result.rowcount == 1


async def claim_unused(db: AsyncSession, model, row_id) -> bool:
    """model is a table with used_at: recovery codes, password setup links."""
    result = await db.execute(
        update(model)
        .where(model.id == row_id, model.used_at.is_(None))
        .values(used_at=func.now())
        .execution_options(synchronize_session="fetch")
    )
    return result.rowcount == 1
