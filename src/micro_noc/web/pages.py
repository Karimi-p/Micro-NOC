"""Server-rendered dashboard (Jinja2 + HTMX)."""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from micro_noc.collectors.base import CollectorError
from micro_noc.collectors.routeros import RouterOSCollector
from micro_noc.config import Thresholds, get_settings
from micro_noc.detection import engine
from micro_noc.detection.rules import RULE_LABELS
from micro_noc.models import (
    ApiToken,
    Client,
    Incident,
    IncidentStatus,
    Interface,
    Role,
    Router,
    SessionEvent,
    User,
)
from micro_noc.security import (
    SecretBox,
    generate_api_token,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from micro_noc.settings_store import get_thresholds, save_thresholds
from micro_noc.timeutil import utcnow
from micro_noc.web import queries
from micro_noc.web.auth import (
    csrf_token,
    get_session,
    login_session,
    login_throttle,
    page_user,
    verify_csrf,
)
from micro_noc.web.templating import make_templates

router = APIRouter(include_in_schema=False)
templates = make_templates()

Session = Annotated[AsyncSession, Depends(get_session)]
Viewer = Annotated[User, Depends(page_user(Role.viewer))]
Engineer = Annotated[User, Depends(page_user(Role.engineer))]
Admin = Annotated[User, Depends(page_user(Role.admin))]
CSRF = Depends(verify_csrf)


async def render(
    request: Request,
    session: AsyncSession,
    user: User | None,
    template: str,
    status_code: int = 200,
    **context: Any,
) -> HTMLResponse:
    summary = await queries.summary(session) if user else None
    base = {
        "user": user,
        "csrf": csrf_token(request),
        "summary": summary,
        "path": request.url.path,
        "can_edit": user is not None and user.role in (Role.engineer, Role.admin),
        "is_admin": user is not None and user.role == Role.admin,
    }
    return templates.TemplateResponse(
        request, template, {**base, **context}, status_code=status_code
    )


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


def _safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return "/"


# --- login -----------------------------------------------------------------


@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, session: Session, next: str = "/") -> HTMLResponse:
    return await render(request, session, None, "login.html", next=_safe_next(next), error=None)


@router.post("/login", response_class=HTMLResponse, dependencies=[CSRF])
async def login(
    request: Request,
    session: Session,
    username: Annotated[str, Form(max_length=64)],
    password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form()] = "/",
) -> Response:
    client_ip = request.client.host if request.client else "unknown"
    key = f"{client_ip}:{username.lower()}"
    if login_throttle.blocked(key):
        return await render(
            request,
            session,
            None,
            "login.html",
            status_code=429,
            next=_safe_next(next),
            error="Too many failed attempts. Wait 15 minutes and try again.",
        )
    user = (await session.scalars(select(User).where(User.username == username))).first()
    if user is None or not user.is_active or not verify_password(user.password_hash, password):
        login_throttle.fail(key)
        return await render(
            request,
            session,
            None,
            "login.html",
            status_code=401,
            next=_safe_next(next),
            error="Wrong username or password.",
        )
    login_throttle.reset(key)
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.last_login_at = utcnow()
    await session.commit()
    login_session(request, user)
    return redirect(_safe_next(next))


@router.post("/logout", dependencies=[CSRF])
async def logout(request: Request) -> Response:
    request.session.clear()
    return redirect("/login")


# --- overview --------------------------------------------------------------


@router.get("/", response_class=HTMLResponse)
async def overview(request: Request, session: Session, user: Viewer) -> HTMLResponse:
    rows = await queries.router_rows(session)
    grid = await queries.client_grid(session)
    incidents = await queries.active_incidents(session, limit=12)
    names = {r.router.id: r.router.name for r in rows}
    return await render(
        request,
        session,
        user,
        "overview.html",
        rows=rows,
        grid=grid,
        incidents=incidents,
        router_names=names,
    )


# --- routers ---------------------------------------------------------------


@router.get("/routers", response_class=HTMLResponse)
async def routers_page(request: Request, session: Session, user: Viewer) -> HTMLResponse:
    rows = await queries.router_rows(session)
    return await render(request, session, user, "routers.html", rows=rows, form_error=None)


@router.post("/routers", response_class=HTMLResponse, dependencies=[CSRF])
async def add_router(
    request: Request,
    session: Session,
    user: Admin,
    name: Annotated[str, Form(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")],
    host: Annotated[str, Form(min_length=1, max_length=255)],
    username: Annotated[str, Form(min_length=1, max_length=64)],
    password: Annotated[str, Form(min_length=1, max_length=256)],
    site: Annotated[str, Form(max_length=64)] = "",
    port: Annotated[int, Form(ge=1, le=65535)] = 8729,
    use_ssl: Annotated[bool, Form()] = False,
    verify_tls: Annotated[bool, Form()] = False,
) -> Response:
    try:
        box = SecretBox(get_settings().encryption_key_list)
    except ValueError as exc:
        rows = await queries.router_rows(session)
        return await render(
            request, session, user, "routers.html", status_code=400, rows=rows, form_error=str(exc)
        )
    r = Router(
        name=name,
        site=site,
        host=host,
        port=port,
        use_ssl=use_ssl,
        verify_tls=verify_tls,
        username=username,
        password_enc=box.encrypt(password),
    )
    session.add(r)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        await session.refresh(user)
        rows = await queries.router_rows(session)
        return await render(
            request,
            session,
            user,
            "routers.html",
            status_code=409,
            rows=rows,
            form_error=f"A router named {name} already exists.",
        )
    return redirect(f"/routers/{r.id}")


@router.get("/routers/{router_id}", response_class=HTMLResponse)
async def router_detail(
    router_id: int, request: Request, session: Session, user: Viewer
) -> HTMLResponse:
    r = await session.get(Router, router_id)
    if r is None:
        raise HTTPException(404, "Router not found")
    ifaces = list(
        (
            await session.scalars(
                select(Interface).where(Interface.router_id == router_id).order_by(Interface.name)
            )
        ).all()
    )
    incidents = await queries.search_incidents(session, status="active", router_id=router_id)
    clients = await queries.search_clients(session, router_id=router_id, limit=1000)
    counts: dict[str, int] = {}
    for c in clients:
        counts[str(c.status)] = counts.get(str(c.status), 0) + 1
    return await render(
        request,
        session,
        user,
        "router_detail.html",
        r=r,
        ifaces=ifaces,
        incidents=incidents,
        clients=clients[:12],
        client_counts=counts,
        client_total=len(clients),
    )


@router.post("/routers/{router_id}/toggle", dependencies=[CSRF])
async def toggle_router(router_id: int, session: Session, _: Admin) -> Response:
    r = await session.get(Router, router_id)
    if r is None:
        raise HTTPException(404, "Router not found")
    r.enabled = not r.enabled
    await session.commit()
    return redirect(f"/routers/{router_id}")


@router.post("/routers/{router_id}/delete", dependencies=[CSRF])
async def delete_router(router_id: int, session: Session, _: Admin) -> Response:
    r = await session.get(Router, router_id)
    if r is None:
        raise HTTPException(404, "Router not found")
    await session.delete(r)
    await session.commit()
    return redirect("/routers")


@router.post("/routers/{router_id}/test", response_class=HTMLResponse, dependencies=[CSRF])
async def test_router(router_id: int, request: Request, session: Session, _: Admin) -> HTMLResponse:
    r = await session.get(Router, router_id)
    if r is None:
        raise HTTPException(404, "Router not found")
    if r.is_simulated:
        ok, message = True, "Simulated router: nothing to connect to."
    else:
        try:
            password = SecretBox(get_settings().encryption_key_list).decrypt(r.password_enc)
            snap = await RouterOSCollector(
                r.host,
                r.username,
                password,
                port=r.port,
                use_ssl=r.use_ssl,
                verify_tls=r.verify_tls,
                timeout=get_settings().router_timeout_seconds,
            ).collect()
            ok = True
            message = (
                f"Connected to {snap.resource.identity or r.host} "
                f"({snap.resource.board}, RouterOS {snap.resource.version}). "
                f"{len(snap.interfaces)} interfaces, {len(snap.sessions)} sessions, "
                f"{len(snap.leases)} leases."
            )
        except (CollectorError, ValueError) as exc:
            ok, message = False, str(exc)
    return templates.TemplateResponse(
        request, "partials/test_result.html", {"ok": ok, "message": message}
    )


@router.post("/interfaces/{interface_id}", dependencies=[CSRF])
async def update_interface(
    interface_id: int,
    session: Session,
    _: Engineer,
    capacity_mbps: Annotated[str, Form(max_length=12)] = "",
    monitored: Annotated[bool, Form()] = False,
    back: Annotated[str, Form()] = "",
) -> Response:
    iface = await session.get(Interface, interface_id)
    if iface is None:
        raise HTTPException(404, "Interface not found")
    value = capacity_mbps.strip()
    if value:
        try:
            mbps = float(value)
        except ValueError as exc:
            raise HTTPException(400, "Capacity must be a number of Mbit/s") from exc
        if mbps < 0 or mbps > 400_000:
            raise HTTPException(400, "Capacity must be between 0 and 400000 Mbit/s")
        iface.capacity_bps = int(mbps * 1_000_000) or None
    else:
        iface.capacity_bps = None
    iface.monitored = monitored
    await session.commit()
    return redirect(_safe_next(back) if back else f"/interfaces/{interface_id}")


@router.get("/interfaces/{interface_id}", response_class=HTMLResponse)
async def interface_detail(
    interface_id: int,
    request: Request,
    session: Session,
    user: Viewer,
    hours: Annotated[float, Query(gt=0, le=336)] = 6,
) -> HTMLResponse:
    iface = await session.get(Interface, interface_id)
    if iface is None:
        raise HTTPException(404, "Interface not found")
    r = await session.get(Router, iface.router_id)
    th = await get_thresholds(session, get_settings().thresholds)
    return await render(
        request, session, user, "interface_detail.html", iface=iface, r=r, hours=hours, th=th
    )


# --- clients ---------------------------------------------------------------


@router.get("/clients", response_class=HTMLResponse)
async def clients_page(
    request: Request,
    session: Session,
    user: Viewer,
    q: str = "",
    status_: Annotated[
        str, Query(alias="status", pattern="^(|online|degraded|offline|unknown)$")
    ] = "",
    router_id: int | None = None,
    kind: Annotated[str, Query(pattern="^(|pppoe|hotspot|dhcp)$")] = "",
) -> HTMLResponse:
    clients = await queries.search_clients(
        session,
        q=q or None,
        status=status_ or None,
        router_id=router_id,
        kind=kind or None,
        limit=300,
    )
    routers = list((await session.scalars(select(Router).order_by(Router.name))).all())
    names = {r.id: r.name for r in routers}
    ctx: dict[str, Any] = {
        "clients": clients,
        "routers": routers,
        "router_names": names,
        "q": q,
        "status": status_,
        "router_id": router_id,
        "kind": kind,
    }
    if request.headers.get("hx-request") and request.headers.get("hx-target") == "client-rows":
        return templates.TemplateResponse(request, "partials/client_rows.html", ctx)
    return await render(request, session, user, "clients.html", **ctx)


@router.get("/clients/{client_id}", response_class=HTMLResponse)
async def client_detail(
    client_id: int, request: Request, session: Session, user: Viewer
) -> HTMLResponse:
    c = await session.get(Client, client_id)
    if c is None:
        raise HTTPException(404, "Client not found")
    r = await session.get(Router, c.router_id)
    events = list(
        (
            await session.scalars(
                select(SessionEvent)
                .where(SessionEvent.client_id == client_id)
                .order_by(SessionEvent.ts.desc())
                .limit(20)
            )
        ).all()
    )
    incidents = list(
        (
            await session.scalars(
                select(Incident)
                .where(Incident.subject_type == "client", Incident.subject_id == c.id)
                .order_by(Incident.opened_at.desc())
                .limit(10)
            )
        ).all()
    )
    th = await get_thresholds(session, get_settings().thresholds)
    return await render(
        request,
        session,
        user,
        "client_detail.html",
        c=c,
        r=r,
        events=events,
        incidents=incidents,
        th=th,
    )


# --- incidents -------------------------------------------------------------


@router.get("/incidents", response_class=HTMLResponse)
async def incidents_page(
    request: Request,
    session: Session,
    user: Viewer,
    status_: Annotated[
        str, Query(alias="status", pattern="^(|active|open|acknowledged|resolved)$")
    ] = "active",
    severity: Annotated[str, Query(pattern="^(|info|warning|critical)$")] = "",
    rule: str = "",
    router_id: int | None = None,
    q: str = "",
) -> HTMLResponse:
    items = await queries.search_incidents(
        session,
        status=status_ or None,
        severity=severity or None,
        rule=rule or None,
        router_id=router_id,
        q=q or None,
        limit=200,
    )
    routers = list((await session.scalars(select(Router).order_by(Router.name))).all())
    names = {r.id: r.name for r in routers}
    ctx: dict[str, Any] = {
        "items": items,
        "routers": routers,
        "router_names": names,
        "status": status_,
        "severity": severity,
        "rule": rule,
        "router_id": router_id,
        "q": q,
        "rules": RULE_LABELS,
        "query": urlencode(
            {
                k: v
                for k, v in {"status": status_, "severity": severity, "rule": rule, "q": q}.items()
                if v
            }
        ),
    }
    if request.headers.get("hx-request") and request.headers.get("hx-target") == "incident-rows":
        return templates.TemplateResponse(
            request,
            "partials/incident_rows.html",
            {**ctx, "csrf": csrf_token(request), "can_edit": user.role != Role.viewer},
        )
    return await render(request, session, user, "incidents.html", **ctx)


@router.get("/incidents/{incident_id}", response_class=HTMLResponse)
async def incident_detail(
    incident_id: int, request: Request, session: Session, user: Viewer
) -> HTMLResponse:
    inc = (
        await session.scalars(
            select(Incident)
            .where(Incident.id == incident_id)
            .options(selectinload(Incident.events))
        )
    ).first()
    if inc is None:
        raise HTTPException(404, "Incident not found")
    r = await session.get(Router, inc.router_id) if inc.router_id else None
    return await render(request, session, user, "incident_detail.html", inc=inc, r=r)


@router.post("/incidents/{incident_id}/{action}", dependencies=[CSRF])
async def incident_action(
    incident_id: int,
    action: str,
    request: Request,
    session: Session,
    user: Engineer,
    note: Annotated[str, Form(max_length=1000)] = "",
    back: Annotated[str, Form()] = "",
) -> Response:
    inc = await session.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    now = utcnow()
    if action == "ack":
        await engine.acknowledge(session, inc, user.username, now, note.strip())
    elif action == "resolve":
        await engine.resolve(session, inc, user.username, now, note.strip())
    elif action == "note":
        if not note.strip():
            raise HTTPException(400, "Write a note first")
        await engine.add_note(session, inc, user.username, now, note.strip())
    else:
        raise HTTPException(404, "Unknown action")
    await session.commit()
    if request.headers.get("hx-request"):
        return Response(status_code=204, headers={"HX-Refresh": "true"})
    return redirect(_safe_next(back) if back else f"/incidents/{incident_id}")


# --- admin -----------------------------------------------------------------


async def _admin_ctx(session: AsyncSession) -> dict[str, Any]:
    users = list((await session.scalars(select(User).order_by(User.username))).all())
    tokens = list(
        (
            await session.scalars(
                select(ApiToken)
                .options(selectinload(ApiToken.user))
                .order_by(ApiToken.created_at.desc())
            )
        ).all()
    )
    th = await get_thresholds(session, get_settings().thresholds)
    settings = get_settings()
    channels = {
        "Telegram": bool(settings.telegram_bot_token and settings.telegram_chat_id),
        "Email": bool(settings.smtp_host and settings.smtp_to),
        "Webhook": bool(settings.webhook_url),
    }
    return {
        "users": users,
        "tokens": tokens,
        "th": th,
        "channels": channels,
        "settings": settings,
        "roles": list(Role),
        "new_token": None,
        "message": None,
    }


@router.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request, session: Session, user: Admin) -> HTMLResponse:
    return await render(request, session, user, "admin.html", **(await _admin_ctx(session)))


@router.post("/admin/users", response_class=HTMLResponse, dependencies=[CSRF])
async def admin_add_user(
    request: Request,
    session: Session,
    user: Admin,
    username: Annotated[str, Form(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")],
    password: Annotated[str, Form(min_length=10, max_length=256)],
    role: Annotated[Role, Form()],
    full_name: Annotated[str, Form(max_length=128)] = "",
) -> Response:
    session.add(
        User(
            username=username, full_name=full_name, role=role, password_hash=hash_password(password)
        )
    )
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        await session.refresh(user)
        ctx = await _admin_ctx(session)
        ctx["message"] = f"User {username} already exists."
        return await render(request, session, user, "admin.html", status_code=409, **ctx)
    return redirect("/admin#users")


@router.post("/admin/users/{user_id}", dependencies=[CSRF])
async def admin_update_user(
    user_id: int,
    session: Session,
    admin: Admin,
    role: Annotated[Role, Form()],
    is_active: Annotated[bool, Form()] = False,
    password: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    target = await session.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == admin.id and (role != Role.admin or not is_active):
        raise HTTPException(400, "You cannot demote or disable your own account")
    target.role = role
    target.is_active = is_active
    if password:
        if len(password) < 10:
            raise HTTPException(400, "Passwords need at least 10 characters")
        target.password_hash = hash_password(password)
    await session.commit()
    return redirect("/admin#users")


@router.post("/admin/tokens", response_class=HTMLResponse, dependencies=[CSRF])
async def admin_create_token(
    request: Request,
    session: Session,
    user: Admin,
    name: Annotated[str, Form(min_length=1, max_length=64)],
    owner_id: Annotated[int, Form()],
) -> HTMLResponse:
    owner = await session.get(User, owner_id)
    if owner is None:
        raise HTTPException(404, "User not found")
    token, prefix, digest = generate_api_token()
    session.add(ApiToken(user_id=owner.id, name=name, prefix=prefix, token_hash=digest))
    await session.commit()
    ctx = await _admin_ctx(session)
    ctx["new_token"] = token
    return await render(request, session, user, "admin.html", **ctx)


@router.post("/admin/tokens/{token_id}/revoke", dependencies=[CSRF])
async def admin_revoke_token(token_id: int, session: Session, _: Admin) -> Response:
    tok = await session.get(ApiToken, token_id)
    if tok is None:
        raise HTTPException(404, "Token not found")
    tok.revoked = True
    await session.commit()
    return redirect("/admin#tokens")


@router.post("/admin/thresholds", response_class=HTMLResponse, dependencies=[CSRF])
async def admin_thresholds(request: Request, session: Session, user: Admin) -> Response:
    form = await request.form()
    current = await get_thresholds(session, get_settings().thresholds)
    data = current.model_dump()
    for key in data:
        if key in form and str(form[key]).strip():
            data[key] = str(form[key]).strip()
    try:
        th = Thresholds.model_validate(data)
    except ValueError as exc:
        ctx = await _admin_ctx(session)
        ctx["message"] = f"Thresholds not saved: {exc}"
        return await render(request, session, user, "admin.html", status_code=400, **ctx)
    await save_thresholds(session, th)
    await session.commit()
    return redirect("/admin#thresholds")


@router.get("/incidents-count", response_class=HTMLResponse)
async def incidents_count(session: Session, _: Viewer) -> HTMLResponse:
    """Tiny fragment for the nav badge, refreshed by HTMX."""
    open_n = len(
        list(
            (
                await session.scalars(
                    select(Incident.id).where(Incident.status == IncidentStatus.open)
                )
            ).all()
        )
    )
    return HTMLResponse(str(open_n) if open_n else "")
