"""Creates the simulated fleet's routers in the database and back-fills some history."""

from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.collectors.simulator import SimulatedFleet
from micro_noc.models import Interface, InterfaceSample, Router, RouterHealthSample
from micro_noc.timeutil import utcnow

log = logging.getLogger(__name__)


async def ensure_simulated_routers(
    session: AsyncSession, fleet: SimulatedFleet, *, history_hours: float = 6.0
) -> list[Router]:
    routers: list[Router] = []
    now = utcnow()
    for sim in fleet.routers.values():
        router = (await session.scalars(select(Router).where(Router.name == sim.name))).first()
        created = router is None
        if router is None:
            router = Router(
                name=sim.name,
                site=sim.site,
                host=sim.ip,
                port=8729,
                use_ssl=True,
                username="readonly",
                password_enc="",
                is_simulated=True,
                model=sim.board,
            )
            session.add(router)
            await session.flush()
        elif not router.is_simulated:
            log.warning("a real router uses a simulator name; skipping", extra={"router": sim.name})
            continue
        routers.append(router)
        existing = {
            i.name: i
            for i in (
                await session.scalars(select(Interface).where(Interface.router_id == router.id))
            ).all()
        }
        for si in sim.interfaces:
            if si.name not in existing:
                iface = Interface(
                    router_id=router.id,
                    name=si.name,
                    type=si.type,
                    comment=si.comment,
                    capacity_bps=si.capacity_bps,
                    running=True,
                )
                session.add(iface)
                existing[si.name] = iface
        await session.flush()

        has_samples = await session.scalar(
            select(func.count())
            .select_from(InterfaceSample)
            .join(Interface)
            .where(Interface.router_id == router.id)
        )
        if created or not has_samples:
            await _backfill(session, fleet, router, existing, history_hours, now)
    await session.flush()
    return routers


async def _backfill(
    session: AsyncSession,
    fleet: SimulatedFleet,
    router: Router,
    ifaces: dict[str, Interface],
    hours: float,
    now: object,
) -> None:
    step = 120
    seen_ts = set()
    rows = fleet.history(router.name, hours, step)
    for ts, name, rx, tx, cpu, temp in rows:
        iface = ifaces.get(name)
        if iface is None:
            continue
        util = round(100 * max(rx, tx) / iface.capacity_bps, 2) if iface.capacity_bps else None
        session.add(
            InterfaceSample(interface_id=iface.id, ts=ts, rx_bps=rx, tx_bps=tx, util_pct=util)
        )
        if ts not in seen_ts:
            seen_ts.add(ts)
            session.add(
                RouterHealthSample(
                    router_id=router.id,
                    ts=ts,
                    cpu_pct=round(cpu, 1),
                    memory_pct=30.0,
                    temperature_c=temp,
                    active_clients=len(fleet.routers[router.name].clients),
                )
            )
    log.info("simulator history back-filled", extra={"router": router.name, "rows": len(rows)})
