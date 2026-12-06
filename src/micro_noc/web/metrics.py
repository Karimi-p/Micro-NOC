"""Prometheus metrics for the API process: fleet state from the database plus HTTP stats."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

from fastapi import APIRouter, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from sqlalchemy import select

from micro_noc.config import get_settings
from micro_noc.db import get_database
from micro_noc.models import Interface, Router, RouterStatus
from micro_noc.security import constant_time_equals
from micro_noc.timeutil import as_utc, utcnow
from micro_noc.web import queries

registry = CollectorRegistry()
HTTP_REQUESTS = Counter(
    "micronoc_http_requests_total",
    "HTTP requests",
    ["method", "route", "status"],
    registry=registry,
)
HTTP_SECONDS = Histogram(
    "micronoc_http_request_seconds", "HTTP request latency", ["route"], registry=registry
)
ROUTER_UP = Gauge(
    "micronoc_router_up",
    "1 if the router answered its last poll",
    ["router", "site"],
    registry=registry,
)
ROUTER_CPU = Gauge("micronoc_router_cpu_percent", "Router CPU load", ["router"], registry=registry)
ROUTER_TEMP = Gauge(
    "micronoc_router_temperature_celsius", "Router temperature", ["router"], registry=registry
)
CLIENTS = Gauge("micronoc_clients", "Clients by status", ["status"], registry=registry)
INCIDENTS = Gauge(
    "micronoc_incidents_active", "Open or acknowledged incidents", ["severity"], registry=registry
)
IFACE_UTIL = Gauge(
    "micronoc_interface_utilisation_percent",
    "Utilisation of interfaces with a configured capacity",
    ["router", "interface"],
    registry=registry,
)
POLLER_AGE = Gauge(
    "micronoc_poller_heartbeat_age_seconds",
    "Seconds since the poller finished a cycle",
    registry=registry,
)

router = APIRouter()


async def refresh() -> None:
    async with get_database().session() as session:
        s = await queries.summary(session)
        for st, n in s.clients_by_status.items():
            CLIENTS.labels(st).set(n)
        for sv, n in s.incidents_by_severity.items():
            INCIDENTS.labels(sv).set(n)
        if s.poller_seen_at:
            POLLER_AGE.set((utcnow() - as_utc(s.poller_seen_at)).total_seconds())
        names: dict[int, str] = {}
        ROUTER_UP.clear()
        for r in (await session.scalars(select(Router).where(Router.enabled.is_(True)))).all():
            names[r.id] = r.name
            ROUTER_UP.labels(r.name, r.site).set(1 if r.status == RouterStatus.up else 0)
            if r.cpu_pct is not None:
                ROUTER_CPU.labels(r.name).set(r.cpu_pct)
            if r.temperature_c is not None:
                ROUTER_TEMP.labels(r.name).set(r.temperature_c)
        IFACE_UTIL.clear()
        for i in (
            await session.scalars(select(Interface).where(Interface.capacity_bps.is_not(None)))
        ).all():
            if i.util_pct is not None and i.router_id in names:
                IFACE_UTIL.labels(names[i.router_id], i.name).set(i.util_pct)


@router.get("/metrics", include_in_schema=False)
async def metrics(request: Request) -> Response:
    token = get_settings().metrics_token
    if token and not constant_time_equals(
        request.headers.get("authorization", ""), f"Bearer {token}"
    ):
        return Response("unauthorized", status_code=401)
    await refresh()
    return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)


async def http_metrics_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    start = time.perf_counter()
    response = await call_next(request)
    route = request.scope.get("route")
    path = getattr(route, "path", "unmatched")
    if not path.startswith("/static"):
        HTTP_REQUESTS.labels(request.method, path, str(response.status_code)).inc()
        HTTP_SECONDS.labels(path).observe(time.perf_counter() - start)
    return response
