"""Simulated MikroTik fleet for demos and development.

Five routers around Nanyuki with about 200 subscribers (PPPoE, hotspot, DHCP), a daily
traffic curve, and random faults: clients dropping off, slow links, flapping sessions,
uplink congestion, CPU spikes, overheating and an occasionally unreachable router.

Everything here is synthetic. Routers created from it are flagged ``is_simulated`` and the
dashboard labels them so nobody mistakes demo data for the real network.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from micro_noc.collectors.base import (
    ActiveSession,
    ArpEntry,
    CollectorError,
    DhcpLease,
    InterfaceStat,
    PingResult,
    RouterSnapshot,
    SimpleQueue,
    SystemResource,
)
from micro_noc.timeutil import utcnow

MBIT = 1_000_000
# Subscribers rarely use their whole plan at once; this is the average share at peak.
CONTENTION = 0.22
EAT = ZoneInfo("Africa/Nairobi")

FIRST_NAMES = [
    "wanjiku",
    "kamau",
    "otieno",
    "achieng",
    "mwangi",
    "njeri",
    "kiprop",
    "chebet",
    "mutua",
    "wambui",
    "omondi",
    "akinyi",
    "kariuki",
    "nyambura",
    "kiplagat",
    "jepchumba",
    "maina",
    "wairimu",
    "ochieng",
    "atieno",
    "kimani",
    "muthoni",
    "korir",
    "jeruto",
    "njoroge",
    "wanjiru",
    "odhiambo",
    "adhiambo",
    "gitau",
    "nduta",
    "rotich",
    "cherono",
    "macharia",
]
BUSINESSES = [
    "mama-oliech-hotel",
    "likii-agrovet",
    "timau-dairy-coop",
    "kongoni-pharmacy",
    "simba-hardware",
    "baraka-cyber",
    "mlima-guesthouse",
    "jua-kali-garage",
    "faraja-school",
    "neema-salon",
    "tumaini-clinic",
    "naro-moru-butchery",
    "majengo-mpesa",
    "uhuru-bookshop",
]
ESTATES = ["Likii", "Majengo", "Snake Park", "Mukima", "Cedar Mall", "Nkando", "Thingithu"]
PLANS_MBIT = [5, 5, 10, 10, 10, 15, 20, 30]

# (name, site, board, uplink capacity Mbit/s, pppoe, hotspot, dhcp)
FLEET: list[tuple[str, str, str, int, int, int, int]] = [
    ("nyk-core-01", "Nanyuki core", "CCR2004-16G-2S+", 1000, 0, 0, 6),
    ("nyk-town-pop", "Nanyuki town", "CCR1009-7G-1C-1S+", 300, 74, 0, 4),
    ("likii-pop", "Likii", "RB4011iGS+", 100, 40, 12, 0),
    ("timau-pop", "Timau", "RB3011UiAS", 100, 34, 0, 4),
    ("naromoru-pop", "Naro Moru", "hEX S", 80, 0, 18, 10),
]


def diurnal_activity(local: datetime) -> float:
    """Share of subscribers' plan in use at a local time. Peaks 20:00-22:00, dips at 04:00."""
    h = local.hour + local.minute / 60
    base = 0.08 + 0.32 * (1 + math.cos((h - 21) / 24 * 2 * math.pi)) / 2
    workday_bump = 0.12 * math.exp(-(((h - 11) / 2.5) ** 2))
    return min(0.85, base + workday_bump + 0.18 * math.exp(-(((h - 21) / 1.6) ** 2)))


@dataclass
class SimClient:
    router: str
    kind: str
    name: str
    ip: str
    mac: str
    plan_down: int
    plan_up: int
    base_rtt: float
    comment: str
    appetite: float
    offline_from: datetime | None = None
    offline_until: datetime | None = None
    slow_until: datetime | None = None
    chronic_slow: bool = False
    flappy: bool = False
    session_started: datetime = field(default_factory=utcnow)
    rate_down: float = 0.0
    rate_up: float = 0.0

    def online(self, now: datetime) -> bool:
        if self.offline_until is None or now >= self.offline_until:
            return True
        return self.offline_from is not None and now < self.offline_from

    def go_offline(self, now: datetime, until: datetime) -> None:
        self.offline_from = now
        self.offline_until = until
        self.session_started = until


@dataclass
class SimInterface:
    name: str
    type: str
    capacity_bps: int | None
    comment: str = ""
    rx_bytes: int = 0
    tx_bytes: int = 0
    running: bool = True


@dataclass
class SimRouter:
    name: str
    site: str
    board: str
    uplink_bps: int
    ip: str
    clients: list[SimClient]
    interfaces: list[SimInterface]
    boot_at: datetime
    last_tick: datetime | None = None
    down_until: datetime | None = None
    cpu_spike_until: datetime | None = None
    hot_until: datetime | None = None
    surge_from: datetime | None = None
    surge_until: datetime | None = None
    cpu: float = 8.0
    mem: float = 30.0
    temp: float | None = 48.0
    uplink_util: float = 0.0


class SimulatedFleet:
    """Holds the whole fake network. Also acts as the pinger for simulated client IPs."""

    def __init__(self, seed: int = 42, *, start: datetime | None = None) -> None:
        self.rng = random.Random(seed)
        now = start or utcnow()
        self.routers: dict[str, SimRouter] = {}
        self._by_ip: dict[str, tuple[SimRouter, SimClient]] = {}
        used_names: set[str] = set()
        for idx, (name, site, board, uplink, n_ppp, n_hs, n_dhcp) in enumerate(FLEET):
            clients: list[SimClient] = []
            subnet = 20 + idx
            host = 10
            for kind, count in (("pppoe", n_ppp), ("hotspot", n_hs), ("dhcp", n_dhcp)):
                for _ in range(count):
                    cname = self._client_name(kind, used_names)
                    plan = self.rng.choice(PLANS_MBIT) * (3 if kind == "dhcp" else 1)
                    clients.append(
                        SimClient(
                            router=name,
                            kind=kind,
                            name=cname,
                            ip=f"10.{subnet}.{host // 250}.{host % 250 + 2}",
                            mac=self._mac(),
                            plan_down=plan * MBIT,
                            plan_up=max(1, plan // 2) * MBIT,
                            base_rtt=self.rng.uniform(2.5, 18.0) + (6 if kind == "hotspot" else 0),
                            comment=f"{self.rng.choice(ESTATES)}, plot {self.rng.randint(1, 240)}",
                            appetite=self.rng.lognormvariate(0, 0.45),
                            session_started=now - timedelta(minutes=self.rng.randint(5, 20000)),
                        )
                    )
                    host += 1
            interfaces = [
                SimInterface(
                    "sfp-sfpplus1" if "CCR" in board else "ether1",
                    "ether",
                    uplink * MBIT,
                    comment="Uplink to transit",
                ),
                SimInterface("bridge-clients", "bridge", None, comment="Subscriber bridge"),
                SimInterface(
                    "ether2-sector-a", "ether", int(uplink * 0.6) * MBIT, "Sector A radio"
                ),
                SimInterface(
                    "ether3-sector-b", "ether", int(uplink * 0.6) * MBIT, "Sector B radio"
                ),
                SimInterface("ether5-mgmt", "ether", 100 * MBIT, "Management"),
            ]
            if clients and any(c.kind == "pppoe" for c in clients):
                interfaces.append(SimInterface("pppoe-server", "pppoe-in", None))
            router = SimRouter(
                name=name,
                site=site,
                board=board,
                uplink_bps=uplink * MBIT,
                ip=f"192.0.2.{10 + idx}",
                clients=clients,
                interfaces=interfaces,
                boot_at=now
                - timedelta(days=self.rng.randint(3, 90), hours=self.rng.randint(0, 23)),
                temp=None if board == "hEX S" else self.rng.uniform(42, 52),
            )
            self.routers[name] = router
            for c in clients:
                self._by_ip[c.ip] = (router, c)
        self._seed_scenario(now)

    # -- construction helpers -------------------------------------------------
    def _client_name(self, kind: str, used: set[str]) -> str:
        while True:
            if kind == "dhcp" and self.rng.random() < 0.7:
                name = self.rng.choice(BUSINESSES)
            else:
                first = self.rng.choice(FIRST_NAMES)
                name = f"{first}.{self.rng.choice('abcdefghjkmnpqrstw')}{self.rng.randint(1, 99)}"
            if name not in used:
                used.add(name)
                return name

    def _mac(self) -> str:
        oui = self.rng.choice(["50:C7:BF", "B0:4E:26", "4C:5E:0C", "E8:48:B8", "18:FD:74"])
        tail = ":".join(f"{self.rng.randint(0, 255):02X}" for _ in range(3))
        return f"{oui}:{tail}"

    def _seed_scenario(self, now: datetime) -> None:
        """Start with a few known problems so a fresh demo has something to look at."""
        town = self.routers["nyk-town-pop"].clients
        likii = self.routers["likii-pop"]
        timau = self.routers["timau-pop"]
        # These drop shortly after start, so the poller sees them online first.
        for c in self.rng.sample(town, 3):
            c.offline_from = now + timedelta(seconds=self.rng.randint(20, 60))
            c.offline_until = now + timedelta(minutes=self.rng.randint(30, 90))
            c.session_started = c.offline_until
        timau.clients[5].chronic_slow = True
        likii.clients[7].flappy = True
        town[11].slow_until = now + timedelta(minutes=45)
        # Likii's uplink has been filling up for a few minutes already (shows in back-filled
        # history too), so a congestion incident opens soon after start.
        likii.surge_from = now - timedelta(minutes=7)
        likii.surge_until = now + timedelta(minutes=50)
        timau.hot_until = now + timedelta(minutes=40)

    # -- simulation step ------------------------------------------------------
    def _tick(self, r: SimRouter, now: datetime) -> None:
        dt = 0.0 if r.last_tick is None else max(0.0, (now - r.last_tick).total_seconds())
        r.last_tick = now
        rng = self.rng
        minutes = dt / 60

        # Random faults. Probabilities are per minute so poll interval does not matter.
        def chance(per_minute: float) -> bool:
            return rng.random() < 1 - (1 - per_minute) ** minutes if minutes else False

        if chance(0.002) and r.name != "nyk-core-01":
            r.down_until = now + timedelta(minutes=rng.randint(2, 6))
        if chance(0.01):
            r.cpu_spike_until = now + timedelta(minutes=rng.randint(3, 12))
        if r.temp is not None and chance(0.004):
            r.hot_until = now + timedelta(minutes=rng.randint(10, 30))
        if r.uplink_bps <= 100 * MBIT and chance(0.01):
            r.surge_from = now
            r.surge_until = now + timedelta(minutes=rng.randint(8, 25))

        activity = diurnal_activity(now.astimezone(EAT))
        surge = 2.4 if r.surge_until and now < r.surge_until else 1.0
        demand_down = 0.0
        demand_up = 0.0
        for c in r.clients:
            if c.online(now) and chance(0.0015):
                c.go_offline(now, now + timedelta(minutes=rng.randint(3, 40)))
            if c.flappy and c.online(now) and chance(0.35):
                c.go_offline(now, now + timedelta(seconds=rng.randint(30, 90)))
            if chance(0.001):
                c.slow_until = now + timedelta(minutes=rng.randint(5, 30))
            if not c.online(now):
                c.rate_down = c.rate_up = 0.0
                continue
            use = min(1.0, activity * c.appetite * surge * CONTENTION * rng.uniform(0.5, 1.6))
            c.rate_down = c.plan_down * use
            c.rate_up = c.plan_up * use * rng.uniform(0.15, 0.45)
            demand_down += c.rate_down
            demand_up += c.rate_up

        # Core router carries everybody's traffic.
        if r.name == "nyk-core-01":
            for other in self.routers.values():
                if other is not r:
                    demand_down += sum(c.rate_down for c in other.clients)
                    demand_up += sum(c.rate_up for c in other.clients)

        cap = r.uplink_bps
        scale = min(1.0, cap * 0.985 / demand_down) if demand_down else 1.0
        if scale < 1.0:
            for c in r.clients:
                c.rate_down *= scale
        down = demand_down * scale
        up = min(demand_up, cap * 0.985)
        r.uplink_util = down / cap

        uplink, bridge, sec_a, sec_b, mgmt = r.interfaces[:5]
        # Downloads come in on the uplink (rx) and go out to clients (tx), and the reverse.
        self._advance(uplink, rx=down, tx=up, dt=dt)
        self._advance(bridge, rx=up, tx=down, dt=dt)
        self._advance(sec_a, rx=up * 0.55, tx=down * 0.55, dt=dt)
        self._advance(sec_b, rx=up * 0.45, tx=down * 0.45, dt=dt)
        self._advance(mgmt, rx=rng.uniform(20e3, 80e3), tx=rng.uniform(30e3, 150e3), dt=dt)
        if len(r.interfaces) > 5:
            self._advance(r.interfaces[5], rx=up, tx=down, dt=dt)

        n_online = sum(1 for c in r.clients if c.online(now))
        load = 4 + 18 * r.uplink_util + n_online * 0.05 + rng.uniform(-2, 2)
        if r.cpu_spike_until and now < r.cpu_spike_until:
            load = rng.uniform(88, 99)
        r.cpu = max(1.0, min(100.0, load))
        r.mem = max(10.0, min(97.0, r.mem + rng.uniform(-0.4, 0.45)))
        if r.temp is not None:
            target = 46 + 10 * r.uplink_util + (28 if r.hot_until and now < r.hot_until else 0)
            r.temp = (
                r.temp + (target - r.temp) * min(1.0, minutes / 4 + 0.05) + rng.uniform(-0.3, 0.3)
            )

    @staticmethod
    def _advance(iface: SimInterface, *, rx: float, tx: float, dt: float) -> None:
        iface.rx_bytes = (iface.rx_bytes + int(rx * dt / 8)) % 2**64
        iface.tx_bytes = (iface.tx_bytes + int(tx * dt / 8)) % 2**64

    # -- public API -----------------------------------------------------------
    def collector(self, router_name: str) -> SimulatedRouterCollector:
        return SimulatedRouterCollector(self, router_name)

    def snapshot(self, router_name: str, now: datetime | None = None) -> RouterSnapshot:
        now = now or utcnow()
        r = self.routers[router_name]
        if r.down_until and now < r.down_until:
            r.last_tick = now
            raise CollectorError(f"connect to {r.ip}:8729 failed: timed out (simulated)")
        self._tick(r, now)
        online = [c for c in r.clients if c.online(now)]
        sessions = [
            ActiveSession(
                kind=c.kind,
                name=c.name,
                ip=c.ip,
                mac=c.mac,
                uptime_seconds=int((now - c.session_started).total_seconds()),
                comment=c.comment,
            )
            for c in online
            if c.kind in ("pppoe", "hotspot")
        ]
        leases = [
            DhcpLease(
                ip=c.ip,
                mac=c.mac,
                host_name=c.name,
                status="bound",
                comment=c.comment,
                dynamic=False,
            )
            for c in r.clients
            if c.kind == "dhcp"
        ]
        queues = [
            SimpleQueue(
                name=f"{c.kind}-{c.name}" if c.kind != "dhcp" else c.name,
                target=f"{c.ip}/32",
                max_limit_up_bps=c.plan_up,
                max_limit_down_bps=c.plan_down,
                rate_up_bps=round(c.rate_up),
                rate_down_bps=round(c.rate_down),
            )
            for c in r.clients
        ]
        arp = [
            ArpEntry(ip=c.ip, mac=c.mac, interface="bridge-clients", complete=True) for c in online
        ]
        return RouterSnapshot(
            taken_at=now,
            resource=SystemResource(
                cpu_pct=round(r.cpu, 1),
                memory_pct=round(r.mem, 1),
                uptime_seconds=int((now - r.boot_at).total_seconds()),
                temperature_c=round(r.temp, 1) if r.temp is not None else None,
                board=r.board,
                version="7.16.2 (stable)",
                identity=r.name,
            ),
            interfaces=[
                InterfaceStat(
                    name=i.name,
                    type=i.type,
                    running=i.running,
                    disabled=False,
                    rx_bytes=i.rx_bytes,
                    tx_bytes=i.tx_bytes,
                    comment=i.comment,
                )
                for i in r.interfaces
            ],
            sessions=sessions,
            leases=leases,
            queues=queues,
            arp=arp,
        )

    async def ping_many(self, ips: list[str]) -> dict[str, PingResult]:
        now = utcnow()
        out: dict[str, PingResult] = {}
        for ip in set(ips):
            found = self._by_ip.get(ip)
            if found is None:
                out[ip] = PingResult(ip, 4, 0, None, None)
                continue
            r, c = found
            if not c.online(now) or (r.down_until and now < r.down_until):
                out[ip] = PingResult(ip, 4, 0, None, None)
                continue
            rtt = c.base_rtt * self.rng.uniform(0.85, 1.25)
            jitter = rtt * self.rng.uniform(0.05, 0.25)
            loss_p = 0.0
            if r.uplink_util > 0.9:  # bufferbloat on a full uplink
                rtt += self.rng.uniform(40, 140)
                jitter += self.rng.uniform(10, 45)
                loss_p = 0.03
            if c.chronic_slow or (c.slow_until and now < c.slow_until):
                rtt += self.rng.uniform(180, 320)
                jitter += self.rng.uniform(30, 90)
                loss_p = max(loss_p, 0.12)
            received = sum(1 for _ in range(4) if self.rng.random() > loss_p)
            out[ip] = PingResult(
                ip,
                4,
                received,
                round(rtt, 2) if received else None,
                round(jitter, 2) if received > 1 else None,
            )
        return out

    def interface_capacity(self, router_name: str, iface: str) -> int | None:
        for i in self.routers[router_name].interfaces:
            if i.name == iface:
                return i.capacity_bps
        return None

    def history(
        self, router_name: str, hours: float, step_seconds: int, now: datetime | None = None
    ) -> list[tuple[datetime, str, float, float, float, float | None]]:
        """Synthetic past traffic for graphs on first start: (ts, iface, rx, tx, cpu, temp)."""
        now = now or utcnow()
        r = self.routers[router_name]
        rng = random.Random(hash(router_name) & 0xFFFF)
        total_plan = sum(c.plan_down * c.appetite for c in r.clients) * CONTENTION
        if r.name == "nyk-core-01":
            total_plan = CONTENTION * sum(
                c.plan_down * c.appetite for o in self.routers.values() for c in o.clients
            )
        rows: list[tuple[datetime, str, float, float, float, float | None]] = []
        steps = int(hours * 3600 / step_seconds)
        for i in range(steps, 0, -1):
            ts = now - timedelta(seconds=i * step_seconds)
            act = diurnal_activity(ts.astimezone(EAT)) * rng.uniform(0.85, 1.15)
            if r.surge_from and r.surge_until and r.surge_from <= ts < r.surge_until:
                act *= 2.4
            down = min(r.uplink_bps * 0.985, total_plan * act)
            up = down * rng.uniform(0.18, 0.3)
            cpu = 4 + 18 * down / r.uplink_bps + rng.uniform(0, 4)
            temp = 46 + 10 * down / r.uplink_bps if r.temp is not None else None
            uplink, bridge, sec_a, sec_b = (x.name for x in r.interfaces[:4])
            rows.append((ts, uplink, down, up, cpu, temp))
            rows.append((ts, bridge, up, down, cpu, temp))
            rows.append((ts, sec_a, up * 0.55, down * 0.55, cpu, temp))
            rows.append((ts, sec_b, up * 0.45, down * 0.45, cpu, temp))
        return rows


class SimulatedRouterCollector:
    def __init__(self, fleet: SimulatedFleet, router_name: str) -> None:
        self.fleet = fleet
        self.router_name = router_name

    async def collect(self) -> RouterSnapshot:
        return self.fleet.snapshot(self.router_name)
