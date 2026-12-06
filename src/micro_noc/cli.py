"""Command line: ``micro-noc <command>``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path

from sqlalchemy import select

from micro_noc.config import get_settings
from micro_noc.db import get_database
from micro_noc.models import ApiToken, Role, Router, User
from micro_noc.security import SecretBox, generate_api_token, hash_password


def _alembic_config() -> object:
    from alembic.config import Config

    here = Path(__file__).resolve()
    for candidate in (Path.cwd() / "alembic.ini", here.parents[2] / "alembic.ini"):
        if candidate.exists():
            cfg = Config(str(candidate))
            cfg.set_main_option("script_location", str(candidate.parent / "alembic"))
            return cfg
    raise SystemExit("alembic.ini not found; run from the project directory")


def cmd_migrate(_: argparse.Namespace) -> None:
    from alembic import command

    command.upgrade(_alembic_config(), "head")  # type: ignore[arg-type]
    print("database is up to date")


def cmd_generate_key(_: argparse.Namespace) -> None:
    print(SecretBox.generate_key())


async def _create_user(username: str, password: str, role: Role, update: bool) -> str:
    db = get_database()
    async with db.session() as session:
        existing = (await session.scalars(select(User).where(User.username == username))).first()
        if existing and not update:
            return f"user {username} already exists (use --update to reset the password)"
        if existing:
            existing.password_hash = hash_password(password)
            existing.role = role
            existing.is_active = True
        else:
            session.add(User(username=username, role=role, password_hash=hash_password(password)))
        await session.commit()
    await db.dispose()
    return f"{'updated' if existing else 'created'} {role} user {username}"


def cmd_create_user(args: argparse.Namespace) -> None:
    password = os.environ.get("MICRONOC_NEW_PASSWORD") or getpass.getpass("Password: ")
    if len(password) < 10:
        raise SystemExit("passwords need at least 10 characters")
    print(asyncio.run(_create_user(args.username, password, Role(args.role), args.update)))


async def _create_token(username: str, name: str) -> str:
    db = get_database()
    async with db.session() as session:
        user = (await session.scalars(select(User).where(User.username == username))).first()
        if user is None:
            raise SystemExit(f"no user {username}")
        token, prefix, digest = generate_api_token()
        session.add(ApiToken(user_id=user.id, name=name, prefix=prefix, token_hash=digest))
        await session.commit()
    await db.dispose()
    return token


def cmd_create_token(args: argparse.Namespace) -> None:
    token = asyncio.run(_create_token(args.username, args.name))
    print("Store this token now; it is not shown again:")
    print(token)


async def _rotate() -> int:
    box = SecretBox(get_settings().encryption_key_list)
    db = get_database()
    n = 0
    async with db.session() as session:
        for r in (await session.scalars(select(Router))).all():
            if r.password_enc:
                r.password_enc = box.rotate(r.password_enc)
                n += 1
        await session.commit()
    await db.dispose()
    return n


def cmd_rotate_keys(_: argparse.Namespace) -> None:
    print(f"re-encrypted {asyncio.run(_rotate())} router credentials with the first key")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="micro-noc", description="Micro-NOC administration")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply database migrations").set_defaults(fn=cmd_migrate)
    sub.add_parser("generate-key", help="print a new encryption key").set_defaults(
        fn=cmd_generate_key
    )
    p = sub.add_parser("create-user", help="create or reset a user")
    p.add_argument("username")
    p.add_argument("--role", choices=[r.value for r in Role], default="admin")
    p.add_argument("--update", action="store_true", help="reset password if the user exists")
    p.set_defaults(fn=cmd_create_user)
    p = sub.add_parser("create-token", help="create an API token for a user")
    p.add_argument("username")
    p.add_argument("--name", default="cli")
    p.set_defaults(fn=cmd_create_token)
    sub.add_parser("rotate-keys", help="re-encrypt secrets with the newest key").set_defaults(
        fn=cmd_rotate_keys
    )
    args = parser.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main(sys.argv[1:])
