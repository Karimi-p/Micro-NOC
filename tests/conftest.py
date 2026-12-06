from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet

# Settings are read from the environment; set them before the app modules load.
os.environ.setdefault("MICRONOC_ENV", "test")
os.environ.setdefault("MICRONOC_SECRET_KEY", "test-secret")
os.environ.setdefault("MICRONOC_ENCRYPTION_KEYS", Fernet.generate_key().decode())
os.environ.setdefault("MICRONOC_LOG_FORMAT", "console")
os.environ.setdefault("MICRONOC_DATABASE_URL", "sqlite+aiosqlite://")

from micro_noc.config import Thresholds, get_settings
from micro_noc.db import Database, set_database
from micro_noc.models import Base

T0 = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


@pytest.fixture
def th() -> Thresholds:
    return Thresholds()


@pytest.fixture
def t0() -> datetime:
    return T0


@pytest.fixture(autouse=True)
def _settings_cache() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def db(tmp_path: object) -> AsyncIterator[Database]:
    # A file database so several connections (app + test) see the same data.
    from pathlib import Path

    path = Path(str(tmp_path)) / "test.db"
    database = Database(f"sqlite+aiosqlite:///{path}")
    async with database.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    set_database(database)
    yield database
    set_database(None)
    await database.dispose()
