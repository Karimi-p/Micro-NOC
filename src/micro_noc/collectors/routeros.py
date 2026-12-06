"""Collector for real MikroTik routers via the RouterOS API (plain 8728 or API-SSL 8729).

Only ``print`` commands are issued, so a RouterOS user in a read-only group is enough.
"""

from __future__ import annotations

import asyncio
import logging
import re
import ssl
from collections.abc import Mapping
from typing import Any

import librouteros
from librouteros.exceptions import LibRouterosError

from micro_noc.collectors.base import (
    ActiveSession,
    ArpEntry,
    CollectorError,
    DhcpLease,
    InterfaceStat,
    RouterSnapshot,
    SimpleQueue,
    SystemResource,
)
from micro_noc.timeutil import utcnow

log = logging.getLogger(__name__)

Row = Mapping[str, Any]

_UPTIME_RE = re.compile(r"(\d+)([wdhms])")
_UPTIME_UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
_RATE_SUFFIX = {"": 1, "k": 1_000, "m": 1_000_000, "g": 1_000_000_000}


def parse_uptime(value: object) -> int | None:
    """Parse RouterOS durations such as ``2w3d04:05:06``, ``1d2h3m4s`` or ``45s``."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    total = 0
    # RouterOS 6 style "3d04:05:06"
    clock = re.search(r"(\d+):(\d{2}):(\d{2})$", text)
    if clock:
        h, m, s = (int(x) for x in clock.groups())
        total += h * 3600 + m * 60 + s
        text = text[: clock.start()]
    matched = False
    for num, unit in _UPTIME_RE.findall(text):
        total += int(num) * _UPTIME_UNITS[unit]
        matched = True
    if not matched and not clock:
        return None
    return total


def parse_bps(value: str) -> int | None:
    """Parse a single rate such as ``10M``, ``512k``, ``1G`` or ``2500000``."""
    text = value.strip().lower()
    if not text:
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([kmg]?)", text)
    if not m:
        return None
    return int(float(m.group(1)) * _RATE_SUFFIX[m.group(2)])


def parse_pair(value: object) -> tuple[int | None, int | None]:
    """Parse a RouterOS ``upload/download`` pair, e.g. ``max-limit=5M/10M``."""
    if value is None:
        return None, None
    parts = str(value).split("/")
    if len(parts) != 2:
        return None, None
    up, down = parse_bps(parts[0]), parse_bps(parts[1])
    # 0 means "unlimited" for max-limit
    return (up or None), (down or None)


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).lower() in {"true", "yes"}


def _as_float(value: object) -> float | None:
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def parse_interfaces(rows: list[Row]) -> list[InterfaceStat]:
    return [
        InterfaceStat(
            name=str(r.get("name", "")),
            type=str(r.get("type", "")),
            running=_as_bool(r.get("running", False)),
            disabled=_as_bool(r.get("disabled", False)),
            rx_bytes=int(r.get("rx-byte", 0) or 0),
            tx_bytes=int(r.get("tx-byte", 0) or 0),
            comment=str(r.get("comment", "")),
        )
        for r in rows
        if r.get("name")
    ]


def parse_ppp_active(rows: list[Row]) -> list[ActiveSession]:
    sessions = []
    for r in rows:
        caller = str(r.get("caller-id", "")) or None
        mac = caller if caller and re.fullmatch(r"[0-9A-Fa-f:]{17}", caller) else None
        sessions.append(
            ActiveSession(
                kind="pppoe",
                name=str(r.get("name", "")),
                ip=str(r["address"]) if r.get("address") else None,
                mac=mac.upper() if mac else None,
                uptime_seconds=parse_uptime(r.get("uptime")),
                comment=str(r.get("comment", "")),
            )
        )
    return sessions


def parse_hotspot_active(rows: list[Row]) -> list[ActiveSession]:
    return [
        ActiveSession(
            kind="hotspot",
            name=str(r.get("user", "")) or str(r.get("mac-address", "")),
            ip=str(r["address"]) if r.get("address") else None,
            mac=str(r["mac-address"]).upper() if r.get("mac-address") else None,
            uptime_seconds=parse_uptime(r.get("uptime")),
            comment=str(r.get("comment", "")),
        )
        for r in rows
    ]


def parse_leases(rows: list[Row]) -> list[DhcpLease]:
    return [
        DhcpLease(
            ip=str(r.get("address", "")),
            mac=str(r.get("mac-address", "")).upper(),
            host_name=str(r.get("host-name", "")),
            status=str(r.get("status", "")),
            comment=str(r.get("comment", "")),
            dynamic=_as_bool(r.get("dynamic", True)),
        )
        for r in rows
        if r.get("address") and r.get("mac-address")
    ]


def parse_queues(rows: list[Row]) -> list[SimpleQueue]:
    queues = []
    for r in rows:
        max_up, max_down = parse_pair(r.get("max-limit"))
        rate_up, rate_down = parse_pair(r.get("rate"))
        queues.append(
            SimpleQueue(
                name=str(r.get("name", "")),
                target=str(r.get("target", "")),
                max_limit_up_bps=max_up,
                max_limit_down_bps=max_down,
                rate_up_bps=float(rate_up) if rate_up is not None else 0.0,
                rate_down_bps=float(rate_down) if rate_down is not None else 0.0,
                disabled=_as_bool(r.get("disabled", False)),
            )
        )
    return queues


def parse_arp(rows: list[Row]) -> list[ArpEntry]:
    return [
        ArpEntry(
            ip=str(r.get("address", "")),
            mac=str(r["mac-address"]).upper() if r.get("mac-address") else None,
            interface=str(r.get("interface", "")),
            complete=bool(r.get("mac-address")) and not _as_bool(r.get("invalid", False)),
        )
        for r in rows
        if r.get("address")
    ]


def parse_temperature(rows: list[Row]) -> float | None:
    """RouterOS 6 returns one row with ``temperature``; RouterOS 7 returns name/value rows."""
    for r in rows:
        if "temperature" in r:
            return _as_float(r["temperature"])
        if "cpu-temperature" in r:
            return _as_float(r["cpu-temperature"])
    for preferred in ("cpu-temperature", "temperature", "board-temperature1", "sfp-temperature"):
        for r in rows:
            if r.get("name") == preferred:
                return _as_float(r.get("value"))
    return None


def parse_resource(res: Row, temperature: float | None, identity: str) -> SystemResource:
    total = _as_float(res.get("total-memory"))
    free = _as_float(res.get("free-memory"))
    mem_pct = round(100.0 * (total - free) / total, 1) if total and free is not None else None
    return SystemResource(
        cpu_pct=_as_float(res.get("cpu-load")),
        memory_pct=mem_pct,
        uptime_seconds=parse_uptime(res.get("uptime")),
        temperature_c=temperature,
        board=str(res.get("board-name", "")),
        version=str(res.get("version", "")),
        identity=identity,
    )


class RouterOSCollector:
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 8729,
        use_ssl: bool = True,
        verify_tls: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.use_ssl = use_ssl
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.use_ssl:
            return None
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            # Most routers use a self-signed certificate on api-ssl. Traffic is still encrypted.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    async def _rows(self, api: Any, *path: str) -> list[Row]:
        try:
            return [row async for row in api.path(*path)]
        except LibRouterosError as exc:
            # Package not installed (e.g. no hotspot) or the user lacks the policy: not fatal.
            log.debug("path unavailable", extra={"path": "/".join(path), "error": str(exc)})
            return []

    async def collect(self) -> RouterSnapshot:
        try:
            api = await librouteros.async_connect(
                self.host,
                self.username,
                self.password,
                port=self.port,
                timeout=self.timeout,
                ssl_wrapper=self._ssl_context(),
            )
        except (OSError, TimeoutError, LibRouterosError) as exc:
            raise CollectorError(f"connect to {self.host}:{self.port} failed: {exc}") from exc
        try:
            return await asyncio.wait_for(self._collect(api), timeout=self.timeout * 3)
        except (OSError, TimeoutError, LibRouterosError) as exc:
            raise CollectorError(f"polling {self.host} failed: {exc}") from exc
        finally:
            try:
                await api.close()
            except Exception:
                log.debug("close failed", exc_info=True)

    async def _collect(self, api: Any) -> RouterSnapshot:
        resource_rows = await self._rows(api, "system", "resource")
        if not resource_rows:
            raise CollectorError("no /system/resource data; check the API user's policies")
        identity_rows = await self._rows(api, "system", "identity")
        health_rows = await self._rows(api, "system", "health")
        identity = str(identity_rows[0].get("name", "")) if identity_rows else ""
        return RouterSnapshot(
            taken_at=utcnow(),
            resource=parse_resource(resource_rows[0], parse_temperature(health_rows), identity),
            interfaces=parse_interfaces(await self._rows(api, "interface")),
            sessions=parse_ppp_active(await self._rows(api, "ppp", "active"))
            + parse_hotspot_active(await self._rows(api, "ip", "hotspot", "active")),
            leases=parse_leases(await self._rows(api, "ip", "dhcp-server", "lease")),
            queues=parse_queues(await self._rows(api, "queue", "simple")),
            arp=parse_arp(await self._rows(api, "ip", "arp")),
        )
