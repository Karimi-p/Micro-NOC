"""Runtime settings stored in the database (threshold overrides from the admin page)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.config import Thresholds
from micro_noc.models import AppSetting

THRESHOLDS_KEY = "thresholds"


async def get_thresholds(session: AsyncSession, defaults: Thresholds) -> Thresholds:
    row = await session.get(AppSetting, THRESHOLDS_KEY)
    if row is None:
        return defaults
    merged: dict[str, Any] = {**defaults.model_dump(), **row.value}
    return Thresholds.model_validate(merged)


async def save_thresholds(session: AsyncSession, th: Thresholds) -> None:
    row = await session.get(AppSetting, THRESHOLDS_KEY)
    if row is None:
        session.add(AppSetting(key=THRESHOLDS_KEY, value=th.model_dump()))
    else:
        row.value = th.model_dump()
    await session.flush()
