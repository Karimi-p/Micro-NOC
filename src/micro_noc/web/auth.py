"""Authentication: session login for the dashboard, bearer tokens for the REST API, roles, CSRF."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.db import get_database
from micro_noc.models import ApiToken, Role, User
from micro_noc.security import constant_time_equals, hash_token
from micro_noc.timeutil import utcnow

ROLE_RANK = {Role.viewer: 0, Role.engineer: 1, Role.admin: 2}
CSRF_SESSION_KEY = "csrf"


async def get_session() -> AsyncIterator[AsyncSession]:
    async with get_database().session() as session:
        yield session


class LoginRequired(Exception):
    """Raised for dashboard pages; the app turns it into a redirect to /login."""


def csrf_token(request: Request) -> str:
    token = request.session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(24)
        request.session[CSRF_SESSION_KEY] = token
    return str(token)


async def verify_csrf(request: Request) -> None:
    expected = request.session.get(CSRF_SESSION_KEY)
    supplied = request.headers.get("x-csrf-token")
    if supplied is None:
        form = await request.form()
        value = form.get("csrf_token")
        supplied = value if isinstance(value, str) else None
    if not expected or not supplied or not constant_time_equals(str(expected), supplied):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF check failed; reload the page")


async def _session_user(request: Request, session: AsyncSession) -> User | None:
    uid = request.session.get("uid")
    if not isinstance(uid, int):
        return None
    user = await session.get(User, uid)
    if user is None or not user.is_active:
        request.session.clear()
        return None
    # A password change invalidates existing sessions (roles are read fresh every request).
    if request.session.get("pwv") != user.password_hash[-12:]:
        request.session.clear()
        return None
    return user


async def _token_user(request: Request, session: AsyncSession) -> User | None:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    token = header[7:].strip()
    row = (
        await session.scalars(
            select(ApiToken).where(
                ApiToken.token_hash == hash_token(token), ApiToken.revoked.is_(False)
            )
        )
    ).first()
    if row is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid or revoked token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = await session.get(User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "token owner is disabled")
    row.last_used_at = utcnow()
    await session.commit()
    return user


def page_user(min_role: Role = Role.viewer) -> Callable[..., Awaitable[User]]:
    async def dep(request: Request, session: AsyncSession = Depends(get_session)) -> User:
        user = await _session_user(request, session)
        if user is None:
            raise LoginRequired
        if ROLE_RANK[user.role] < ROLE_RANK[min_role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"{min_role} role required")
        request.state.user = user
        return user

    return dep


def api_user(min_role: Role = Role.viewer) -> Callable[..., Awaitable[User]]:
    """Bearer token, or the dashboard session (state-changing calls then need a CSRF header)."""

    async def dep(request: Request, session: AsyncSession = Depends(get_session)) -> User:
        user = await _token_user(request, session)
        if user is None:
            user = await _session_user(request, session)
            if user is not None and request.method not in ("GET", "HEAD", "OPTIONS"):
                expected = request.session.get(CSRF_SESSION_KEY)
                supplied = request.headers.get("x-csrf-token", "")
                if not expected or not constant_time_equals(str(expected), supplied):
                    raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF check failed")
        if user is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if ROLE_RANK[user.role] < ROLE_RANK[min_role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"{min_role} role required")
        return user

    return dep


class LoginThrottle:
    """Blocks an address after too many failed logins in a window (per process)."""

    def __init__(self, max_failures: int = 8, window_seconds: float = 900) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self._fails: dict[str, deque[float]] = defaultdict(deque)

    def _trim(self, key: str, now: float) -> deque[float]:
        q = self._fails[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        return len(self._trim(key, time.monotonic())) >= self.max_failures

    def fail(self, key: str) -> None:
        self._trim(key, time.monotonic()).append(time.monotonic())

    def reset(self, key: str) -> None:
        self._fails.pop(key, None)


login_throttle = LoginThrottle()


def login_session(request: Request, user: User) -> None:
    request.session.clear()
    request.session["uid"] = user.id
    request.session["pwv"] = user.password_hash[-12:]
    request.session["ts"] = int(time.time())
    csrf_token(request)
