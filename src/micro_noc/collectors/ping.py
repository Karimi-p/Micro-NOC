"""ICMP reachability checks with a concurrency limit."""

from __future__ import annotations

import asyncio
import logging

from icmplib import async_ping
from icmplib.exceptions import ICMPLibError

from micro_noc.collectors.base import PingResult

log = logging.getLogger(__name__)


class IcmpPinger:
    """Pings many hosts concurrently, never more than ``concurrency`` at once.

    Unprivileged mode needs ``net.ipv4.ping_group_range`` to include the process group
    (the Compose file sets it). Privileged mode needs CAP_NET_RAW.
    """

    def __init__(
        self,
        *,
        concurrency: int = 64,
        count: int = 4,
        interval: float = 0.2,
        timeout: float = 1.0,
        privileged: bool = False,
    ) -> None:
        self._sem = asyncio.Semaphore(concurrency)
        self.count = count
        self.interval = interval
        self.timeout = timeout
        self.privileged = privileged

    async def ping_one(self, ip: str) -> PingResult:
        async with self._sem:
            try:
                host = await async_ping(
                    ip,
                    count=self.count,
                    interval=self.interval,
                    timeout=self.timeout,
                    privileged=self.privileged,
                )
            except ICMPLibError as exc:
                log.warning("ping failed", extra={"ip": ip, "error": str(exc)})
                return PingResult(
                    ip=ip, sent=self.count, received=0, rtt_avg_ms=None, jitter_ms=None
                )
        received = int(host.packets_received)
        return PingResult(
            ip=ip,
            sent=int(host.packets_sent),
            received=received,
            rtt_avg_ms=round(float(host.avg_rtt), 2) if received else None,
            jitter_ms=round(float(host.jitter), 2) if received > 1 else None,
        )

    async def ping_many(self, ips: list[str]) -> dict[str, PingResult]:
        unique = sorted(set(ips))
        results = await asyncio.gather(*(self.ping_one(ip) for ip in unique))
        return {r.ip: r for r in results}
