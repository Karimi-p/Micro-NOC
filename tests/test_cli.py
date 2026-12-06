from __future__ import annotations

import pytest
from sqlalchemy import select

from micro_noc import cli
from micro_noc.models import ApiToken, Role, Router, User
from micro_noc.security import SecretBox


def test_generate_key(capsys) -> None:
    cli.main(["generate-key"])
    key = capsys.readouterr().out.strip()
    SecretBox([key])  # valid Fernet key


def test_create_user_token_and_rotate(db, monkeypatch, capsys) -> None:
    import asyncio

    monkeypatch.setenv("MICRONOC_NEW_PASSWORD", "short")
    with pytest.raises(SystemExit):
        cli.main(["create-user", "peter"])
    monkeypatch.setenv("MICRONOC_NEW_PASSWORD", "long-enough-password")
    # The CLI disposes the engine after each command; point it at a fresh one each time.
    from micro_noc.db import Database, set_database

    url = str(db.engine.url)
    for argv in (
        ["create-user", "peter", "--role", "engineer"],
        ["create-user", "peter"],
        ["create-user", "peter", "--role", "admin", "--update"],
        ["create-token", "peter", "--name", "ci"],
        ["rotate-keys"],
    ):
        set_database(Database(url))
        cli.main(argv)
    out = capsys.readouterr().out
    assert "created engineer user peter" in out
    assert "already exists" in out
    assert "updated admin user peter" in out
    assert "mnoc_" in out
    assert "re-encrypted 0 router credentials" in out

    async def check() -> None:
        fresh = Database(url)
        async with fresh.session() as s:
            u = (await s.scalars(select(User))).one()
            assert u.role == Role.admin
            assert (await s.scalars(select(ApiToken))).one().name == "ci"
            assert (await s.scalars(select(Router))).all() == []
        await fresh.dispose()

    asyncio.run(check())
