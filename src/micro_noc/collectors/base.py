"""Collector interface and the normalised snapshot it returns."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol


@dataclass(slots=True)
class InterfaceStat:
    name: str
    type: str
    running: bool
    disabled: bool
    rx_bytes: int
    tx_bytes: int
    comment: str = ""


@dataclass(slots=True)
class ActiveSession:
    """A PPPoE or hotspot session."""

    kind: str  # "pppoe" | "hotspot"
    name: str
    ip: str | None
    mac: str | None
    uptime_seconds: int | None
    comment: str = ""


@dataclass(slots=True)
class DhcpLease:
    ip: str
    mac: str
    host_name: str
    status: str  # "bound", "waiting", ...
    comment: str = ""
    dynamic: bool = True


@dataclass(slots=True)
class SimpleQueue:
    name: str
    target: str  # usually "10.20.0.15/32"
    max_limit_up_bps: int | None
    max_limit_down_bps: int | None
    rate_up_bps: float | None
    rate_down_bps: float | None
    disabled: bool = False


@dataclass(slots=True)
class ArpEntry:
    ip: str
    mac: str | None
    interface: str
    complete: bool


@dataclass(slots=True)
class SystemResource:
    cpu_pct: float | None
    memory_pct: float | None
    uptime_seconds: int | None
    temperature_c: float | None
    board: str = ""
    version: str = ""
    identity: str = ""


@dataclass(slots=True)
class RouterSnapshot:
    taken_at: datetime
    resource: SystemResource
    interfaces: list[InterfaceStat] = field(default_factory=list)
    sessions: list[ActiveSession] = field(default_factory=list)
    leases: list[DhcpLease] = field(default_factory=list)
    queues: list[SimpleQueue] = field(default_factory=list)
    arp: list[ArpEntry] = field(default_factory=list)


@dataclass(slots=True)
class PingResult:
    ip: str
    sent: int
    received: int
    rtt_avg_ms: float | None
    jitter_ms: float | None

    @property
    def loss_pct(self) -> float:
        if self.sent == 0:
            return 100.0
        return round(100.0 * (self.sent - self.received) / self.sent, 2)


class CollectorError(Exception):
    """The router could not be reached or answered with an error."""


class RouterCollector(Protocol):
    async def collect(self) -> RouterSnapshot: ...


class Pinger(Protocol):
    async def ping_many(self, ips: list[str]) -> dict[str, PingResult]: ...
