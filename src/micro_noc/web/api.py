"""REST API, version 1. Authenticate with ``Authorization: Bearer mnoc_...``."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from micro_noc.config import Thresholds, get_settings
from micro_noc.detection import engine
from micro_noc.models import Client, Incident, Interface, Role, Router, User
from micro_noc.security import SecretBox
from micro_noc.settings_store import get_thresholds, save_thresholds
from micro_noc.timeutil import utcnow
from micro_noc.web import queries
from micro_noc.web.auth import api_user, get_session
from micro_noc.web.schemas import (
    ClientOut,
    IncidentAction,
    IncidentDetailOut,
    IncidentOut,
    InterfaceOut,
    InterfaceUpdate,
    RouterCreate,
    RouterOut,
    RouterUpdate,
    SeriesOut,
    SummaryOut,
)

router = APIRouter(prefix="/api/v1", tags=["api"])

Session = Annotated[AsyncSession, Depends(get_session)]
Viewer = Annotated[User, Depends(api_user(Role.viewer))]
Engineer = Annotated[User, Depends(api_user(Role.engineer))]
Admin = Annotated[User, Depends(api_user(Role.admin))]
Hours = Annotated[float, Query(gt=0, le=24 * 14)]


def secret_box() -> SecretBox:
    return SecretBox(get_settings().encryption_key_list)


async def _get[T](session: AsyncSession, model: type[T], obj_id: int) -> T:
    obj = await session.get(model, obj_id)
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{model.__name__.lower()} not found")
    return obj


def _series(data: dict[str, list[Any]]) -> SeriesOut:
    t = data.pop("t")
    return SeriesOut(t=t, series=data)


@router.get("/summary", response_model=SummaryOut)
async def get_summary(session: Session, _: Viewer) -> SummaryOut:
    s = await queries.summary(session)
    return SummaryOut(
        routers_total=s.routers_total,
        routers_up=s.routers_up,
        routers_down=s.routers_down,
        clients_total=s.clients_total,
        clients_by_status=s.clients_by_status,
        incidents_open=s.incidents_open,
        incidents_acknowledged=s.incidents_ack,
        incidents_by_severity=s.incidents_by_severity,
        simulated=s.simulated,
        poller_seen_at=s.poller_seen_at,
    )


# --- routers ---------------------------------------------------------------


@router.get("/routers", response_model=list[RouterOut])
async def list_routers(session: Session, _: Viewer) -> list[Router]:
    return list((await session.scalars(select(Router).order_by(Router.name))).all())


@router.post("/routers", response_model=RouterOut, status_code=status.HTTP_201_CREATED)
async def create_router(body: RouterCreate, session: Session, _: Admin) -> Router:
    data = body.model_dump(exclude={"password"})
    r = Router(**data, password_enc=secret_box().encrypt(body.password))
    session.add(r)
    try:
        await session.commit()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "a router with that name exists") from exc
    return r


@router.get("/routers/{router_id}", response_model=RouterOut)
async def get_router(router_id: int, session: Session, _: Viewer) -> Router:
    return await _get(session, Router, router_id)


@router.patch("/routers/{router_id}", response_model=RouterOut)
async def update_router(router_id: int, body: RouterUpdate, session: Session, _: Admin) -> Router:
    r = await _get(session, Router, router_id)
    if r.is_simulated:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "simulated routers cannot be edited")
    for key, value in body.model_dump(exclude_unset=True, exclude={"password"}).items():
        setattr(r, key, value)
    if body.password:
        r.password_enc = secret_box().encrypt(body.password)
    await session.commit()
    return r


@router.delete("/routers/{router_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_router(router_id: int, session: Session, _: Admin) -> None:
    r = await _get(session, Router, router_id)
    await session.delete(r)
    await session.commit()


@router.get("/routers/{router_id}/interfaces", response_model=list[InterfaceOut])
async def router_interfaces(router_id: int, session: Session, _: Viewer) -> list[Interface]:
    await _get(session, Router, router_id)
    stmt = select(Interface).where(Interface.router_id == router_id).order_by(Interface.name)
    return list((await session.scalars(stmt)).all())


@router.get("/routers/{router_id}/health", response_model=SeriesOut)
async def router_health(router_id: int, session: Session, _: Viewer, hours: Hours = 6) -> SeriesOut:
    await _get(session, Router, router_id)
    return _series(await queries.health_series(session, router_id, hours))


# --- interfaces ------------------------------------------------------------


@router.patch("/interfaces/{interface_id}", response_model=InterfaceOut)
async def update_interface(
    interface_id: int, body: InterfaceUpdate, session: Session, _: Engineer
) -> Interface:
    iface = await _get(session, Interface, interface_id)
    data = body.model_dump(exclude_unset=True)
    if "capacity_bps" in data:
        iface.capacity_bps = data["capacity_bps"] or None
    if data.get("monitored") is not None:
        iface.monitored = data["monitored"]
    await session.commit()
    return iface


@router.get("/interfaces/{interface_id}/series", response_model=SeriesOut)
async def interface_series(
    interface_id: int, session: Session, _: Viewer, hours: Hours = 6
) -> SeriesOut:
    await _get(session, Interface, interface_id)
    return _series(await queries.interface_series(session, interface_id, hours))


# --- clients ---------------------------------------------------------------


@router.get("/clients", response_model=list[ClientOut])
async def list_clients(
    session: Session,
    _: Viewer,
    q: str | None = None,
    status_: Annotated[
        str | None, Query(alias="status", pattern="^(online|degraded|offline|unknown)$")
    ] = None,
    router_id: int | None = None,
    kind: Annotated[str | None, Query(pattern="^(pppoe|hotspot|dhcp)$")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Client]:
    return await queries.search_clients(
        session, q=q, status=status_, router_id=router_id, kind=kind, limit=limit, offset=offset
    )


@router.get("/clients/{client_id}", response_model=ClientOut)
async def get_client(client_id: int, session: Session, _: Viewer) -> Client:
    return await _get(session, Client, client_id)


@router.get("/clients/{client_id}/series", response_model=SeriesOut)
async def client_series(client_id: int, session: Session, _: Viewer, hours: Hours = 6) -> SeriesOut:
    await _get(session, Client, client_id)
    return _series(await queries.client_series(session, client_id, hours))


# --- incidents -------------------------------------------------------------


@router.get("/incidents", response_model=list[IncidentOut])
async def list_incidents(
    session: Session,
    _: Viewer,
    status_: Annotated[
        str | None, Query(alias="status", pattern="^(active|open|acknowledged|resolved)$")
    ] = "active",
    severity: Annotated[str | None, Query(pattern="^(info|warning|critical)$")] = None,
    rule: str | None = None,
    router_id: int | None = None,
    q: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[Incident]:
    return await queries.search_incidents(
        session,
        status=status_,
        severity=severity,
        rule=rule,
        router_id=router_id,
        q=q,
        limit=limit,
        offset=offset,
    )


async def _incident_with_events(session: AsyncSession, incident_id: int) -> Incident:
    stmt = (
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.events))
        .execution_options(populate_existing=True)
    )
    inc = (await session.scalars(stmt)).first()
    if inc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
    return inc


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
async def get_incident(incident_id: int, session: Session, _: Viewer) -> Incident:
    return await _incident_with_events(session, incident_id)


@router.post("/incidents/{incident_id}/ack", response_model=IncidentDetailOut)
async def ack_incident(
    incident_id: int, session: Session, user: Engineer, body: IncidentAction | None = None
) -> Incident:
    inc = await _get(session, Incident, incident_id)
    if not await engine.acknowledge(
        session, inc, user.username, utcnow(), body.note if body else ""
    ):
        raise HTTPException(status.HTTP_409_CONFLICT, f"incident is {inc.status}")
    await session.commit()
    return await _incident_with_events(session, incident_id)


@router.post("/incidents/{incident_id}/resolve", response_model=IncidentDetailOut)
async def resolve_incident(
    incident_id: int, session: Session, user: Engineer, body: IncidentAction | None = None
) -> Incident:
    inc = await _get(session, Incident, incident_id)
    if not await engine.resolve(session, inc, user.username, utcnow(), body.note if body else ""):
        raise HTTPException(status.HTTP_409_CONFLICT, "incident is already resolved")
    await session.commit()
    return await _incident_with_events(session, incident_id)


# --- settings --------------------------------------------------------------


@router.get("/settings/thresholds", response_model=Thresholds)
async def get_threshold_settings(session: Session, _: Viewer) -> Thresholds:
    return await get_thresholds(session, get_settings().thresholds)


@router.put("/settings/thresholds", response_model=Thresholds)
async def put_threshold_settings(body: Thresholds, session: Session, _: Admin) -> Thresholds:
    await save_thresholds(session, body)
    await session.commit()
    return body
