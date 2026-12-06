from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select

from micro_noc.alerts.dispatcher import Dispatcher
from micro_noc.collectors.base import (
    ActiveSession,
    ArpEntry,
    DhcpLease,
    InterfaceStat,
    PingResult,
    RouterSnapshot,
    SimpleQueue,
    SystemResource,
)
from micro_noc.collectors.simulator import SimulatedFleet
from micro_noc.config import Settings, Thresholds
from micro_noc.models import (
    AppSetting,
    Client,
    ClientStatus,
    Incident,
    IncidentStatus,
    Interface,
    InterfaceSample,
    Router,
    RouterStatus,
    SessionEvent,
)
from micro_noc.poller import ingest
from micro_noc.poller.bootstrap import ensure_simulated_routers
from micro_noc.poller.service import Poller
from micro_noc.security import SecretBox
from micro_noc.settings_store import save_thresholds
from micro_noc.timeutil import utcnow
from tests.test_alerts import FakeNotifier


def settings(**kw) -> Settings:
    return Settings(database_url="sqlite+aiosqlite://", poller_metrics_port=0, **kw)


async def test_simulated_fleet_end_to_end(db) -> None:
    fleet = SimulatedFleet(seed=7)
    notifier = FakeNotifier("telegram")
    async with db.session() as s:
        routers = await ensure_simulated_routers(s, fleet, history_hours=0.5)
        await s.commit()
    assert len(routers) == 5
    async with db.session() as s:  # second call is idempotent
        assert len(await ensure_simulated_routers(s, fleet)) == 5
        await s.commit()

    poller = Poller(settings(), db, fleet=fleet, dispatcher=Dispatcher([notifier]))
    await poller.run_cycle()
    await poller.run_cycle()

    async with db.session() as s:
        statuses = (await s.scalars(select(Router.status))).all()
        assert set(statuses) == {RouterStatus.up}
        n_clients = await s.scalar(select(func.count()).select_from(Client))
        assert n_clients
        assert n_clients > 150
        assert await s.scalar(select(func.count()).select_from(InterfaceSample)) > 0
        uplink = (
            await s.scalars(select(Interface).where(Interface.capacity_bps.is_not(None)))
        ).first()
        assert uplink is not None
        assert uplink.rx_bps is not None
        hb = await s.get(AppSetting, "poller_heartbeat")
        assert hb is not None
        assert hb.value["simulator"] is True

    # Take a router down: after two failed polls a critical incident opens and pages.
    fleet.routers["likii-pop"].down_until = utcnow() + timedelta(hours=1)
    await poller.run_cycle()
    await poller.run_cycle()
    async with db.session() as s:
        r = (await s.scalars(select(Router).where(Router.name == "likii-pop"))).one()
        assert r.status == RouterStatus.down
        assert "simulated" in r.last_error
        inc = (await s.scalars(select(Incident).where(Incident.rule == "router_down"))).one()
        assert inc.status == IncidentStatus.open
    assert any(m.rule == "router_down" for m in notifier.sent)

    # Back up: the incident resolves after two clean polls.
    fleet.routers["likii-pop"].down_until = None
    await poller.run_cycle()
    await poller.run_cycle()
    async with db.session() as s:
        inc = (await s.scalars(select(Incident).where(Incident.rule == "router_down"))).one()
        assert inc.status == IncidentStatus.resolved
    assert any(m.kind == "resolved" for m in notifier.sent)
    await poller.cleanup_if_due(force=True)


async def test_real_router_failure_path(db) -> None:
    s_ = settings(router_timeout_seconds=1)
    box = SecretBox(s_.encryption_key_list)
    async with db.session() as s:
        s.add(
            Router(
                name="lab",
                host="127.0.0.1",
                port=1,
                use_ssl=False,
                username="ro",
                password_enc=box.encrypt("pw"),
            )
        )
        await s.commit()
    poller = Poller(s_, db, dispatcher=Dispatcher([]))
    await poller.run_cycle()
    await poller.run_cycle()
    async with db.session() as s:
        r = (await s.scalars(select(Router))).one()
        assert r.status == RouterStatus.down
        assert "connect to 127.0.0.1:1 failed" in r.last_error


class Scripted:
    """Collector returning prepared snapshots, plus a pinger with fixed answers."""

    def __init__(self, snaps: list[RouterSnapshot]) -> None:
        self.snaps = snaps

    async def collect(self) -> RouterSnapshot:
        return self.snaps.pop(0)


def snap(at, *, sessions=(), rx=0, leases=(), arp=(), cpu=5.0) -> RouterSnapshot:
    return RouterSnapshot(
        taken_at=at,
        resource=SystemResource(cpu, 30.0, 1000, 50.0, "RB4011", "7.16", "lab"),
        interfaces=[InterfaceStat("ether1", "ether", True, False, rx, rx // 4)],
        sessions=list(sessions),
        leases=list(leases),
        queues=[SimpleQueue("q-amina", "10.0.0.5/32", 5_000_000, 10_000_000, 1000.0, 2000.0)],
        arp=list(arp),
    )


def sess(uptime: int) -> ActiveSession:
    return ActiveSession("pppoe", "amina", "10.0.0.5", "AA:BB:CC:DD:EE:01", uptime)


async def test_ingest_session_events_rates_and_flapping(db, t0) -> None:
    th = Thresholds(flap_count=2, flap_window_minutes=15, offline_grace_seconds=60)
    async with db.session() as s:
        r = Router(name="lab", host="h", username="u")
        s.add(r)
        await s.flush()
        s.add(Interface(router_id=r.id, name="ether1", capacity_bps=10_000_000))
        await s.flush()
        timeline = [
            snap(t0, sessions=[sess(100)], rx=0),
            snap(t0 + timedelta(seconds=30), sessions=[sess(130)], rx=30_000_000),
            snap(t0 + timedelta(seconds=60), sessions=[sess(10)], rx=60_000_000),  # reconnect
            snap(t0 + timedelta(seconds=90), sessions=[], rx=90_000_000),  # gone
        ]
        for sn in timeline:
            ifaces = await ingest.ingest_interfaces(s, r, sn, sn.taken_at)
            clients = await ingest.ingest_clients(s, r, sn, sn.taken_at)
        events = (await s.scalars(select(SessionEvent.event).order_by(SessionEvent.id))).all()
        assert list(events) == ["up", "down", "up", "down"]
        iface = ifaces[0]
        assert iface.rx_bps == 8_000_000  # 30 MB in 30 s
        assert iface.util_pct == 80.0
        (c,) = clients
        assert not c.present
        assert c.rate_down_bps is None
        flaps = await ingest.flapping_findings(s, r, clients, th, t0 + timedelta(seconds=90))
        assert [f.rule for f in flaps] == ["session_flapping"]
        # Within grace: "missing" (unknown); after grace: offline with an incident finding
        assert ingest.update_client_status(clients, {}, th, t0 + timedelta(seconds=100)) == []
        assert c.status == ClientStatus.unknown
        found = ingest.update_client_status(clients, {}, th, t0 + timedelta(seconds=200))
        assert [f.rule for f in found] == ["client_offline"]
        assert c.status == ClientStatus.offline


async def test_dhcp_client_needs_arp(db, t0) -> None:
    lease = DhcpLease("10.1.0.9", "AA:00:00:00:00:09", "duka", "bound", "Majengo duka")
    async with db.session() as s:
        r = Router(name="lab", host="h", username="u")
        s.add(r)
        await s.flush()
        clients = await ingest.ingest_clients(s, r, snap(t0, leases=[lease]), t0)
        assert clients == []  # bound lease but silent on ARP: not counted as present
        arp = [ArpEntry("10.1.0.9", "AA:00:00:00:00:09", "bridge", True)]
        clients = await ingest.ingest_clients(s, r, snap(t0, leases=[lease], arp=arp), t0)
        assert [c.key for c in clients] == ["dhcp:AA:00:00:00:00:09"]
        assert clients[0].name == "duka"


async def test_slow_client_via_poll(db) -> None:
    """Pings above the latency threshold for N polls open a client_slow incident."""
    now = utcnow()

    class SlowPinger:
        async def ping_many(self, ips: list[str]) -> dict[str, PingResult]:
            return {ip: PingResult(ip, 4, 4, 400.0, 5.0) for ip in ips}

    snaps = [
        snap(now + timedelta(seconds=i), sessions=[sess(100 + i)], rx=i * 1000) for i in range(4)
    ]
    async with db.session() as s:
        await save_thresholds(s, Thresholds(slow_consecutive=3))
        s.add(Router(id=1, name="lab", host="h", username="u"))
        await s.commit()
    poller = Poller(settings(), db, pinger=SlowPinger(), dispatcher=Dispatcher([]))
    collector = Scripted(snaps)
    poller.collector_for = lambda router: collector  # type: ignore[method-assign]
    for _ in range(3):
        await poller.poll_router(1)
    async with db.session() as s:
        inc = (await s.scalars(select(Incident))).one()
        assert inc.rule == "client_slow"
        assert "latency 400 ms" in inc.summary
        c = (await s.scalars(select(Client))).one()
        assert c.status == ClientStatus.degraded
        assert c.max_limit_down_bps == 10_000_000
