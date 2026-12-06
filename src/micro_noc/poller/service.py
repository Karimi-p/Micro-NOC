"""The poller: polls every router on an interval, runs the rules and sends alerts."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from datetime import timedelta

from prometheus_client import Counter, Gauge, Histogram
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.alerts.dispatcher import Dispatcher
from micro_noc.collectors.base import (
    CollectorError,
    Pinger,
    PingResult,
    RouterCollector,
    RouterSnapshot,
)
from micro_noc.collectors.ping import IcmpPinger
from micro_noc.collectors.routeros import RouterOSCollector
from micro_noc.collectors.simulator import SimulatedFleet
from micro_noc.config import Settings, Thresholds
from micro_noc.db import Database
from micro_noc.detection import engine, rules
from micro_noc.models import (
    AppSetting,
    ClientSample,
    InterfaceSample,
    Router,
    RouterHealthSample,
    RouterStatus,
    SessionEvent,
)
from micro_noc.poller import ingest
from micro_noc.security import SecretBox
from micro_noc.settings_store import get_thresholds
from micro_noc.timeutil import utcnow

log = logging.getLogger(__name__)

POLLS = Counter("micronoc_poller_polls_total", "Router polls", ["router", "result"])
POLL_SECONDS = Histogram(
    "micronoc_poller_poll_seconds",
    "Time to poll and evaluate one router",
    ["router"],
    buckets=(0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 40),
)
CYCLE_SECONDS = Gauge("micronoc_poller_cycle_seconds", "Duration of the last full cycle")
ALERTS_SENT = Counter("micronoc_alerts_sent_total", "Notifications delivered")
INCIDENT_CHANGES = Counter("micronoc_incident_changes_total", "Incident changes", ["kind"])

EVALUATED_ON_SUCCESS = frozenset(
    {rules.ROUTER_DOWN, rules.CONGESTION} | rules.CLIENT_RULES | rules.ROUTER_RULES
)


class Poller:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        *,
        fleet: SimulatedFleet | None = None,
        pinger: Pinger | None = None,
        dispatcher: Dispatcher | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.fleet = fleet
        self.pinger: Pinger = pinger or IcmpPinger(
            concurrency=settings.ping_concurrency,
            count=settings.ping_count,
            interval=settings.ping_interval_seconds,
            timeout=settings.ping_timeout_seconds,
            privileged=settings.ping_privileged,
        )
        self.dispatcher = dispatcher or Dispatcher.from_settings(settings)
        self.failures: dict[int, int] = {}
        self._secrets: SecretBox | None = None
        self._last_cleanup = 0.0
        self._stop = asyncio.Event()

    @property
    def secrets(self) -> SecretBox:
        if self._secrets is None:
            self._secrets = SecretBox(self.settings.encryption_key_list)
        return self._secrets

    def collector_for(self, router: Router) -> RouterCollector | None:
        if router.is_simulated:
            if self.fleet is None or router.name not in self.fleet.routers:
                return None
            return self.fleet.collector(router.name)
        return RouterOSCollector(
            router.host,
            router.username,
            self.secrets.decrypt(router.password_enc) if router.password_enc else "",
            port=router.port,
            use_ssl=router.use_ssl,
            verify_tls=router.verify_tls,
            timeout=self.settings.router_timeout_seconds,
        )

    def pinger_for(self, router: Router) -> Pinger | None:
        if not router.ping_clients or not self.settings.ping_enabled:
            return None
        if router.is_simulated:
            return self.fleet
        return self.pinger

    # -- one router -----------------------------------------------------------
    async def poll_router(self, router_id: int) -> list[engine.Change]:
        started = time.perf_counter()
        async with self.db.session() as session:
            router = await session.get(Router, router_id)
            if router is None or not router.enabled:
                return []
            collector = self.collector_for(router)
            if collector is None:
                return []
            th = await get_thresholds(session, self.settings.thresholds)
            name = router.name
            try:
                snap = await collector.collect()
            except (CollectorError, ValueError) as exc:
                changes = await self._on_failure(session, router, str(exc), th)
                POLLS.labels(name, "error").inc()
            else:
                changes = await self._on_success(session, router, snap, th, started)
                POLLS.labels(name, "ok").inc()
            await self._notify(session, changes)
            await session.commit()
        POLL_SECONDS.labels(name).observe(time.perf_counter() - started)
        return changes

    async def _on_failure(
        self, session: AsyncSession, router: Router, error: str, th: Thresholds
    ) -> list[engine.Change]:
        now = utcnow()
        n = self.failures.get(router.id, 0) + 1
        self.failures[router.id] = n
        router.last_poll_at = now
        router.last_error = error
        if n >= 2:
            router.status = RouterStatus.down
        log.warning("poll failed", extra={"router": router.name, "error": error, "failures": n})
        finding = rules.router_down_finding(
            router_id=router.id, label=router.name, failures=n, error=error
        )
        return await engine.reconcile(
            session,
            router_id=router.id,
            findings=[finding] if finding else [],
            evaluated_rules={rules.ROUTER_DOWN},
            th=th,
            now=now,
        )

    async def _on_success(
        self,
        session: AsyncSession,
        router: Router,
        snap: RouterSnapshot,
        th: Thresholds,
        started: float,
    ) -> list[engine.Change]:
        now = snap.taken_at
        self.failures[router.id] = 0
        ingest.apply_router_resource(router, snap, now, (time.perf_counter() - started) * 1000)
        interfaces = await ingest.ingest_interfaces(session, router, snap, now)
        clients = await ingest.ingest_clients(session, router, snap, now)

        pinger = self.pinger_for(router)
        pings: dict[str, PingResult] = {}
        if pinger is not None:
            targets = ingest.ping_targets(clients)
            if targets:
                pings = await pinger.ping_many(targets)
        ingest.apply_pings(clients, pings, th, now)
        findings = ingest.update_client_status(clients, pings, th, now)
        findings += await ingest.flapping_findings(session, router, clients, th, now)
        findings = rules.collapse_mass(
            findings,
            router_id=router.id,
            router_label=router.name,
            total_clients=sum(1 for c in clients if c.monitored),
        )
        await ingest.record_samples(session, router, clients, now)
        findings += await ingest.congestion_findings(session, router, interfaces, th, now)
        findings += await ingest.health_findings(session, router, th)
        findings = rules.fold_slow_into_congestion(findings)
        router.poll_duration_ms = round((time.perf_counter() - started) * 1000, 1)
        changes = await engine.reconcile(
            session,
            router_id=router.id,
            findings=findings,
            evaluated_rules=EVALUATED_ON_SUCCESS,
            th=th,
            now=now,
        )
        log.info(
            "polled",
            extra={
                "router": router.name,
                "clients": len(clients),
                "findings": len(findings),
                "changes": len(changes),
                "ms": router.poll_duration_ms,
            },
        )
        return changes

    async def _notify(self, session: AsyncSession, changes: list[engine.Change]) -> None:
        if not changes:
            return
        for ch in changes:
            INCIDENT_CHANGES.labels(ch.kind).inc()
        names = {r.id: r.name for r in (await session.scalars(select(Router))).all()}
        sent = await self.dispatcher.dispatch(session, changes, names, utcnow())
        ALERTS_SENT.inc(sent)

    # -- cycle ----------------------------------------------------------------
    async def run_cycle(self) -> None:
        started = time.perf_counter()
        async with self.db.session() as session:
            ids = list(
                (await session.scalars(select(Router.id).where(Router.enabled.is_(True)))).all()
            )
        sem = asyncio.Semaphore(self.settings.router_concurrency)

        async def guarded(rid: int) -> None:
            async with sem:
                try:
                    await self.poll_router(rid)
                except Exception:
                    log.exception("router poll crashed", extra={"router_id": rid})

        await asyncio.gather(*(guarded(r) for r in ids))
        await self.run_escalations()
        await self.cleanup_if_due()
        elapsed = time.perf_counter() - started
        CYCLE_SECONDS.set(elapsed)
        await self.heartbeat(elapsed, len(ids))

    async def heartbeat(self, cycle_seconds: float, routers: int) -> None:
        """Lets the dashboard and /readyz see that the poller is alive."""
        value = {
            "at": utcnow().isoformat(),
            "cycle_seconds": round(cycle_seconds, 3),
            "routers": routers,
            "simulator": self.fleet is not None,
        }
        async with self.db.session() as session:
            row = await session.get(AppSetting, "poller_heartbeat")
            if row is None:
                session.add(AppSetting(key="poller_heartbeat", value=value))
            else:
                row.value = value
            await session.commit()

    async def run_escalations(self) -> None:
        async with self.db.session() as session:
            changes = await engine.escalate(
                session,
                utcnow(),
                self.settings.escalate_after_minutes,
                self.settings.escalation_max_level,
            )
            await self._notify(session, changes)
            await session.commit()

    async def cleanup_if_due(self, *, force: bool = False) -> None:
        if not force and time.monotonic() - self._last_cleanup < 3600:
            return
        self._last_cleanup = time.monotonic()
        cutoff = utcnow() - timedelta(days=self.settings.sample_retention_days)
        async with self.db.session() as session:
            for model in (InterfaceSample, ClientSample, RouterHealthSample, SessionEvent):
                await session.execute(delete(model).where(model.ts < cutoff))
            await session.commit()
        log.info("old samples removed", extra={"before": cutoff.isoformat()})

    async def run_forever(self) -> None:
        interval = self.settings.poll_interval_seconds
        log.info("poller started", extra={"interval": interval, "simulator": bool(self.fleet)})
        while not self._stop.is_set():
            t0 = time.monotonic()
            try:
                await self.run_cycle()
            except Exception:
                log.exception("poll cycle failed")
            elapsed = time.monotonic() - t0
            if elapsed > interval:
                log.warning("cycle slower than interval", extra={"seconds": round(elapsed, 2)})
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=max(1.0, interval - elapsed))

    def stop(self) -> None:
        self._stop.set()
