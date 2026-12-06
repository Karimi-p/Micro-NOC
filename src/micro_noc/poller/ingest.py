"""Turns a router snapshot and ping results into stored state, samples and findings."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.collectors.base import PingResult, RouterSnapshot
from micro_noc.config import Thresholds
from micro_noc.detection import rules
from micro_noc.detection.rates import compute_rate, utilisation_pct
from micro_noc.detection.rules import ClientView, Finding, HealthSample
from micro_noc.models import (
    Client,
    ClientSample,
    ClientStatus,
    Interface,
    InterfaceSample,
    Router,
    RouterHealthSample,
    RouterStatus,
    SessionEvent,
)
from micro_noc.timeutil import as_utc


@dataclass(slots=True)
class Observed:
    key: str
    kind: str
    name: str
    ip: str | None
    mac: str | None
    uptime: int | None
    comment: str


def observed_clients(snap: RouterSnapshot) -> dict[str, Observed]:
    """Merge sessions and DHCP leases into one view keyed by a stable client key."""
    out: dict[str, Observed] = {}
    session_ips = set()
    for s in snap.sessions:
        if not s.name:
            continue
        key = f"{s.kind}:{s.name}"
        out[key] = Observed(key, s.kind, s.name, s.ip, s.mac, s.uptime_seconds, s.comment)
        if s.ip:
            session_ips.add(s.ip)
    arp_ok = {a.ip for a in snap.arp if a.complete}
    for lease in snap.leases:
        if lease.ip in session_ips or lease.status != "bound":
            continue
        if lease.ip not in arp_ok:
            continue  # lease is still bound but the device is not answering ARP
        key = f"dhcp:{lease.mac}"
        name = lease.comment or lease.host_name or lease.mac
        if lease.host_name and lease.comment:
            name = lease.host_name
        out[key] = Observed(key, "dhcp", name, lease.ip, lease.mac, None, lease.comment)
    return out


def apply_router_resource(
    router: Router, snap: RouterSnapshot, now: datetime, duration_ms: float
) -> None:
    res = snap.resource
    router.status = RouterStatus.up
    router.identity = res.identity or router.identity
    router.model = res.board or router.model
    router.version = res.version or router.version
    router.uptime_seconds = res.uptime_seconds
    router.cpu_pct = res.cpu_pct
    router.memory_pct = res.memory_pct
    router.temperature_c = res.temperature_c
    router.last_poll_at = now
    router.last_success_at = now
    router.last_error = ""
    router.poll_duration_ms = duration_ms


async def ingest_interfaces(
    session: AsyncSession, router: Router, snap: RouterSnapshot, now: datetime
) -> list[Interface]:
    existing = {
        i.name: i
        for i in (
            await session.scalars(select(Interface).where(Interface.router_id == router.id))
        ).all()
    }
    touched: list[Interface] = []
    for stat in snap.interfaces:
        iface = existing.get(stat.name)
        if iface is None:
            iface = Interface(router_id=router.id, name=stat.name, type=stat.type)
            session.add(iface)
            existing[stat.name] = iface
        iface.type = stat.type
        iface.comment = stat.comment
        iface.running = stat.running
        iface.disabled = stat.disabled
        rate = compute_rate(
            iface.last_rx_bytes,
            iface.last_tx_bytes,
            as_utc(iface.last_sample_at) if iface.last_sample_at else None,
            stat.rx_bytes,
            stat.tx_bytes,
            now,
            capacity_bps=iface.capacity_bps,
        )
        iface.last_rx_bytes = stat.rx_bytes
        iface.last_tx_bytes = stat.tx_bytes
        iface.last_sample_at = now
        if rate is not None:
            iface.rx_bps = rate.rx_bps
            iface.tx_bps = rate.tx_bps
            iface.util_pct = utilisation_pct(rate, iface.capacity_bps)
            touched.append(iface)
    await session.flush()
    for iface in touched:
        assert iface.rx_bps is not None
        assert iface.tx_bps is not None
        session.add(
            InterfaceSample(
                interface_id=iface.id,
                ts=now,
                rx_bps=iface.rx_bps,
                tx_bps=iface.tx_bps,
                util_pct=iface.util_pct,
            )
        )
    return list(existing.values())


async def ingest_clients(
    session: AsyncSession, router: Router, snap: RouterSnapshot, now: datetime
) -> list[Client]:
    existing = {
        c.key: c
        for c in (await session.scalars(select(Client).where(Client.router_id == router.id))).all()
    }
    observed = observed_clients(snap)
    queues_by_ip = {q.target.split("/")[0]: q for q in snap.queues if not q.disabled}

    for key, obs in observed.items():
        c = existing.get(key)
        if c is None:
            c = Client(
                router_id=router.id,
                key=key,
                kind=obs.kind,
                name=obs.name,
                first_seen_at=now,
                status=ClientStatus.online,
            )
            session.add(c)
            existing[key] = c
            await session.flush()
            session.add(SessionEvent(client_id=c.id, ts=now, event="up"))
        else:
            if not c.present:
                session.add(SessionEvent(client_id=c.id, ts=now, event="up"))
            elif (
                obs.uptime is not None
                and c.session_uptime_seconds is not None
                and obs.uptime < c.session_uptime_seconds
            ):
                # Session restarted between two polls: a drop we would otherwise miss.
                session.add(SessionEvent(client_id=c.id, ts=now, event="down"))
                session.add(SessionEvent(client_id=c.id, ts=now, event="up"))
        c.present = True
        c.last_seen_at = now
        c.name = obs.name
        c.ip = obs.ip
        c.mac = obs.mac or c.mac
        c.comment = obs.comment or c.comment
        c.session_uptime_seconds = obs.uptime
        q = queues_by_ip.get(obs.ip or "")
        if q is not None:
            c.queue_name = q.name
            c.max_limit_down_bps = q.max_limit_down_bps
            c.max_limit_up_bps = q.max_limit_up_bps
            c.rate_down_bps = q.rate_down_bps
            c.rate_up_bps = q.rate_up_bps
        else:
            c.rate_down_bps = c.rate_up_bps = None

    for key, c in existing.items():
        if key not in observed and c.present:
            c.present = False
            c.rate_down_bps = c.rate_up_bps = None
            session.add(SessionEvent(client_id=c.id, ts=now, event="down"))
    await session.flush()
    return list(existing.values())


def ping_targets(clients: list[Client]) -> list[str]:
    return [c.ip for c in clients if c.monitored and c.present and c.ip]


def apply_pings(
    clients: list[Client], pings: dict[str, PingResult], th: Thresholds, now: datetime
) -> None:
    for c in clients:
        ping = pings.get(c.ip or "") if c.present else None
        if not c.present:
            c.ping_fail_streak = 0
            c.slow_streak = 0
        c.ping_fail_streak, c.slow_streak = rules.update_streaks(
            c.ping_fail_streak, c.slow_streak, ping, th
        )
        if ping is not None:
            c.rtt_ms = ping.rtt_avg_ms
            c.jitter_ms = ping.jitter_ms
            c.loss_pct = ping.loss_pct
            c.last_ping_at = now
        elif not c.present:
            c.rtt_ms = c.jitter_ms = None
            c.loss_pct = None


def client_view(c: Client) -> ClientView:
    return ClientView(
        id=c.id,
        router_id=c.router_id,
        label=c.name,
        present=c.present,
        last_seen_at=as_utc(c.last_seen_at) if c.last_seen_at else None,
        ping_fail_streak=c.ping_fail_streak,
        slow_streak=c.slow_streak,
        rtt_ms=c.rtt_ms,
        jitter_ms=c.jitter_ms,
        loss_pct=c.loss_pct,
        monitored=c.monitored,
    )


def update_client_status(
    clients: list[Client], pings: dict[str, PingResult], th: Thresholds, now: datetime
) -> list[Finding]:
    findings: list[Finding] = []
    for c in clients:
        view = client_view(c)
        found = rules.client_findings(view, th, now)
        findings.extend(found)
        if rules.client_is_offline(view, th, now):
            c.status = ClientStatus.offline
        elif not c.present:
            c.status = ClientStatus.unknown  # missing, but still inside the grace period
        else:
            ping = pings.get(c.ip or "")
            # One bad sample is noise; two in a row is worth showing as "slow".
            slow_now = ping is not None and rules.is_slow_sample(ping, th) and c.slow_streak >= 2
            c.status = ClientStatus.degraded if slow_now or found else ClientStatus.online
    return findings


async def flapping_findings(
    session: AsyncSession, router: Router, clients: list[Client], th: Thresholds, now: datetime
) -> list[Finding]:
    since = now - timedelta(minutes=th.flap_window_minutes)
    ids = [c.id for c in clients]
    if not ids:
        return []
    stmt = select(SessionEvent.client_id, SessionEvent.ts).where(
        SessionEvent.client_id.in_(ids),
        SessionEvent.event == "down",
        SessionEvent.ts >= since,
    )
    drops: dict[int, list[datetime]] = defaultdict(list)
    for client_id, ts in (await session.execute(stmt)).all():
        drops[client_id].append(as_utc(ts))
    by_id = {c.id: c for c in clients}
    out = []
    for client_id, times in drops.items():
        c = by_id[client_id]
        if not c.monitored:
            continue
        f = rules.flapping_finding(
            client_id=c.id, router_id=router.id, label=c.name, down_events=times, th=th, now=now
        )
        if f:
            out.append(f)
    return out


async def congestion_findings(
    session: AsyncSession,
    router: Router,
    interfaces: list[Interface],
    th: Thresholds,
    now: datetime,
) -> list[Finding]:
    watched = [i for i in interfaces if i.monitored and i.capacity_bps]
    if not watched:
        return []
    # Look a bit further back than the window so the run start is visible.
    since = now - timedelta(minutes=th.congestion_minutes * 1.5 + 1)
    stmt = (
        select(InterfaceSample.interface_id, InterfaceSample.ts, InterfaceSample.util_pct)
        .where(
            InterfaceSample.interface_id.in_([i.id for i in watched]), InterfaceSample.ts >= since
        )
        .order_by(InterfaceSample.ts)
    )
    series: dict[int, list[tuple[datetime, float | None]]] = defaultdict(list)
    for iface_id, ts, util in (await session.execute(stmt)).all():
        series[iface_id].append((as_utc(ts), util))
    out = []
    for i in watched:
        f = rules.congestion_finding(
            interface_id=i.id,
            router_id=router.id,
            label=f"{router.name} {i.name}",
            capacity_bps=i.capacity_bps,
            samples=series.get(i.id, []),
            th=th,
        )
        if f:
            out.append(f)
    return out


async def health_findings(session: AsyncSession, router: Router, th: Thresholds) -> list[Finding]:
    stmt = (
        select(RouterHealthSample)
        .where(RouterHealthSample.router_id == router.id)
        .order_by(RouterHealthSample.ts.desc())
        .limit(th.health_consecutive)
    )
    samples = [
        HealthSample(as_utc(s.ts), s.cpu_pct, s.memory_pct, s.temperature_c)
        for s in (await session.scalars(stmt)).all()
    ]
    return rules.router_health_findings(
        router_id=router.id, label=router.name, samples=samples, th=th
    )


async def record_samples(
    session: AsyncSession, router: Router, clients: list[Client], now: datetime
) -> None:
    online = sum(1 for c in clients if c.present)
    session.add(
        RouterHealthSample(
            router_id=router.id,
            ts=now,
            cpu_pct=router.cpu_pct,
            memory_pct=router.memory_pct,
            temperature_c=router.temperature_c,
            active_clients=online,
        )
    )
    for c in clients:
        if c.present:
            session.add(
                ClientSample(
                    client_id=c.id,
                    ts=now,
                    rtt_ms=c.rtt_ms,
                    jitter_ms=c.jitter_ms,
                    loss_pct=c.loss_pct,
                    rate_down_bps=c.rate_down_bps,
                    rate_up_bps=c.rate_up_bps,
                )
            )
    await session.flush()


async def count_clients(session: AsyncSession, router_id: int) -> int:
    stmt = (
        select(func.count())
        .select_from(Client)
        .where(Client.router_id == router_id, Client.monitored.is_(True))
    )
    return int((await session.scalar(stmt)) or 0)
