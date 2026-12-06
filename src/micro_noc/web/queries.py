"""Read queries shared by the dashboard and the REST API."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.models import (
    AppSetting,
    Client,
    ClientSample,
    ClientStatus,
    Incident,
    IncidentStatus,
    Interface,
    InterfaceSample,
    Router,
    RouterHealthSample,
    RouterStatus,
    Severity,
)
from micro_noc.timeutil import as_utc, utcnow

ACTIVE = (IncidentStatus.open, IncidentStatus.acknowledged)
SEVERITY_ORDER = {Severity.critical: 0, Severity.warning: 1, Severity.info: 2}


@dataclass
class RouterRow:
    router: Router
    clients_total: int = 0
    clients_by_status: dict[str, int] = field(default_factory=dict)
    incidents: int = 0
    worst: Severity | None = None
    uplink: Interface | None = None


@dataclass
class Summary:
    routers_total: int
    routers_up: int
    routers_down: int
    clients_total: int
    clients_by_status: dict[str, int]
    incidents_open: int
    incidents_ack: int
    incidents_by_severity: dict[str, int]
    simulated: bool
    poller_seen_at: datetime | None


async def summary(session: AsyncSession) -> Summary:
    routers = (await session.scalars(select(Router).where(Router.enabled.is_(True)))).all()
    by_status: dict[str, int] = {s.value: 0 for s in ClientStatus}
    for st, n in (
        await session.execute(
            select(Client.status, func.count())
            .where(Client.monitored.is_(True))
            .group_by(Client.status)
        )
    ).all():
        by_status[str(st)] = int(n)
    sev: dict[str, int] = {s.value: 0 for s in Severity}
    open_n = ack_n = 0
    for inc_status, sv, n in (
        await session.execute(
            select(Incident.status, Incident.severity, func.count())
            .where(Incident.status.in_(ACTIVE))
            .group_by(Incident.status, Incident.severity)
        )
    ).all():
        sev[str(sv)] += int(n)
        if inc_status == IncidentStatus.open:
            open_n += int(n)
        else:
            ack_n += int(n)
    hb = await session.get(AppSetting, "poller_heartbeat")
    seen = datetime.fromisoformat(hb.value["at"]) if hb and "at" in hb.value else None
    return Summary(
        routers_total=len(routers),
        routers_up=sum(1 for r in routers if r.status == RouterStatus.up),
        routers_down=sum(1 for r in routers if r.status == RouterStatus.down),
        clients_total=sum(by_status.values()),
        clients_by_status=by_status,
        incidents_open=open_n,
        incidents_ack=ack_n,
        incidents_by_severity=sev,
        simulated=any(r.is_simulated for r in routers),
        poller_seen_at=seen,
    )


async def router_rows(session: AsyncSession) -> list[RouterRow]:
    routers = (await session.scalars(select(Router).order_by(Router.name))).all()
    rows = {r.id: RouterRow(router=r) for r in routers}
    for rid, st, n in (
        await session.execute(
            select(Client.router_id, Client.status, func.count())
            .where(Client.monitored.is_(True))
            .group_by(Client.router_id, Client.status)
        )
    ).all():
        rows[rid].clients_by_status[str(st)] = int(n)
        rows[rid].clients_total += int(n)
    for inc_router_id, sv, n in (
        await session.execute(
            select(Incident.router_id, Incident.severity, func.count())
            .where(Incident.status.in_(ACTIVE), Incident.router_id.is_not(None))
            .group_by(Incident.router_id, Incident.severity)
        )
    ).all():
        row = rows.get(inc_router_id or -1)
        if row is None:
            continue
        row.incidents += int(n)
        sv = Severity(sv)
        if row.worst is None or sv.rank > row.worst.rank:
            row.worst = sv
    # The busiest interface with a configured capacity stands in for "the uplink".
    for iface in (
        await session.scalars(
            select(Interface).where(
                Interface.capacity_bps.is_not(None), Interface.monitored.is_(True)
            )
        )
    ).all():
        row = rows.get(iface.router_id)
        if row is None:
            continue
        if row.uplink is None or _traffic(iface) > _traffic(row.uplink):
            row.uplink = iface
    return list(rows.values())


def _traffic(iface: Interface) -> float:
    return (iface.rx_bps or 0.0) + (iface.tx_bps or 0.0)


def active_incidents_stmt() -> Select[Incident]:
    return select(Incident).where(Incident.status.in_(ACTIVE))


async def active_incidents(session: AsyncSession, limit: int = 50) -> list[Incident]:
    items = list((await session.scalars(active_incidents_stmt())).all())
    items.sort(
        key=lambda i: (
            SEVERITY_ORDER[Severity(i.severity)],
            i.status != IncidentStatus.open,
            -as_utc(i.opened_at).timestamp(),
        )
    )
    return items[:limit]


async def search_incidents(
    session: AsyncSession,
    *,
    status: str | None = None,
    severity: str | None = None,
    rule: str | None = None,
    router_id: int | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Incident]:
    stmt = select(Incident)
    if status == "active":
        stmt = stmt.where(Incident.status.in_(ACTIVE))
    elif status:
        stmt = stmt.where(Incident.status == IncidentStatus(status))
    if severity:
        stmt = stmt.where(Incident.severity == Severity(severity))
    if rule:
        stmt = stmt.where(Incident.rule == rule)
    if router_id:
        stmt = stmt.where(Incident.router_id == router_id)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(Incident.summary.ilike(like), Incident.subject_label.ilike(like)))
    stmt = stmt.order_by(Incident.opened_at.desc())
    if status == "active":
        # Worst first, then unacknowledged, then newest: the order someone should work them.
        items = list((await session.scalars(stmt)).all())
        items.sort(
            key=lambda i: (SEVERITY_ORDER[Severity(i.severity)], i.status != IncidentStatus.open)
        )
        return items[offset : offset + limit]
    stmt = stmt.limit(limit).offset(offset)
    return list((await session.scalars(stmt)).all())


async def search_clients(
    session: AsyncSession,
    *,
    q: str | None = None,
    status: str | None = None,
    router_id: int | None = None,
    kind: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[Client]:
    stmt = select(Client)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Client.name.ilike(like),
                Client.ip.ilike(like),
                Client.mac.ilike(like),
                Client.comment.ilike(like),
            )
        )
    if status:
        stmt = stmt.where(Client.status == ClientStatus(status))
    if router_id:
        stmt = stmt.where(Client.router_id == router_id)
    if kind:
        stmt = stmt.where(Client.kind == kind)
    order = {
        ClientStatus.offline: 0,
        ClientStatus.degraded: 1,
        ClientStatus.unknown: 2,
        ClientStatus.online: 3,
    }
    rows = list((await session.scalars(stmt.order_by(Client.name))).all())
    rows.sort(key=lambda c: (order[ClientStatus(c.status)], c.name))
    return rows[offset : offset + limit]


async def client_grid(session: AsyncSession) -> dict[int, list[Client]]:
    """Every monitored client grouped by router, worst first, for the fleet matrix."""
    grid: dict[int, list[Client]] = defaultdict(list)
    for c in (
        await session.scalars(
            select(Client).where(Client.monitored.is_(True)).order_by(Client.name)
        )
    ).all():
        grid[c.router_id].append(c)
    return grid


async def interface_series(
    session: AsyncSession, interface_id: int, hours: float
) -> dict[str, list[Any]]:
    since = utcnow() - timedelta(hours=hours)
    rows = (
        await session.execute(
            select(
                InterfaceSample.ts,
                InterfaceSample.rx_bps,
                InterfaceSample.tx_bps,
                InterfaceSample.util_pct,
            )
            .where(InterfaceSample.interface_id == interface_id, InterfaceSample.ts >= since)
            .order_by(InterfaceSample.ts)
        )
    ).all()
    return {
        "t": [int(as_utc(r[0]).timestamp()) for r in rows],
        "rx_bps": [round(r[1]) for r in rows],
        "tx_bps": [round(r[2]) for r in rows],
        "util_pct": [r[3] for r in rows],
    }


async def health_series(
    session: AsyncSession, router_id: int, hours: float
) -> dict[str, list[Any]]:
    since = utcnow() - timedelta(hours=hours)
    rows = (
        await session.execute(
            select(
                RouterHealthSample.ts,
                RouterHealthSample.cpu_pct,
                RouterHealthSample.memory_pct,
                RouterHealthSample.temperature_c,
                RouterHealthSample.active_clients,
            )
            .where(RouterHealthSample.router_id == router_id, RouterHealthSample.ts >= since)
            .order_by(RouterHealthSample.ts)
        )
    ).all()
    return {
        "t": [int(as_utc(r[0]).timestamp()) for r in rows],
        "cpu_pct": [r[1] for r in rows],
        "memory_pct": [r[2] for r in rows],
        "temperature_c": [r[3] for r in rows],
        "active_clients": [r[4] for r in rows],
    }


async def client_series(
    session: AsyncSession, client_id: int, hours: float
) -> dict[str, list[Any]]:
    since = utcnow() - timedelta(hours=hours)
    rows = (
        await session.execute(
            select(
                ClientSample.ts,
                ClientSample.rtt_ms,
                ClientSample.jitter_ms,
                ClientSample.loss_pct,
                ClientSample.rate_down_bps,
                ClientSample.rate_up_bps,
            )
            .where(ClientSample.client_id == client_id, ClientSample.ts >= since)
            .order_by(ClientSample.ts)
        )
    ).all()
    return {
        "t": [int(as_utc(r[0]).timestamp()) for r in rows],
        "rtt_ms": [r[1] for r in rows],
        "jitter_ms": [r[2] for r in rows],
        "loss_pct": [r[3] for r in rows],
        "rate_down_bps": [r[4] for r in rows],
        "rate_up_bps": [r[5] for r in rows],
    }
