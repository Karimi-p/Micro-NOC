"""Pydantic models for the REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class RouterOut(ORM):
    id: int
    name: str
    site: str
    host: str
    port: int
    use_ssl: bool
    verify_tls: bool
    username: str
    enabled: bool
    is_simulated: bool
    ping_clients: bool
    status: str
    identity: str
    model: str
    version: str
    uptime_seconds: int | None
    cpu_pct: float | None
    memory_pct: float | None
    temperature_c: float | None
    last_poll_at: datetime | None
    last_success_at: datetime | None
    last_error: str
    poll_duration_ms: float | None


class RouterCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    site: str = Field("", max_length=64)
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(8729, ge=1, le=65535)
    use_ssl: bool = True
    verify_tls: bool = False
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    enabled: bool = True
    ping_clients: bool = True


class RouterUpdate(BaseModel):
    site: str | None = Field(None, max_length=64)
    host: str | None = Field(None, min_length=1, max_length=255)
    port: int | None = Field(None, ge=1, le=65535)
    use_ssl: bool | None = None
    verify_tls: bool | None = None
    username: str | None = Field(None, min_length=1, max_length=64)
    password: str | None = Field(None, min_length=1, max_length=256)
    enabled: bool | None = None
    ping_clients: bool | None = None


class InterfaceOut(ORM):
    id: int
    router_id: int
    name: str
    type: str
    comment: str
    running: bool
    disabled: bool
    capacity_bps: int | None
    monitored: bool
    rx_bps: float | None
    tx_bps: float | None
    util_pct: float | None
    last_sample_at: datetime | None


class InterfaceUpdate(BaseModel):
    capacity_bps: int | None = Field(None, ge=0)
    monitored: bool | None = None


class ClientOut(ORM):
    id: int
    router_id: int
    key: str
    kind: str
    name: str
    comment: str
    ip: str | None
    mac: str | None
    status: str
    present: bool
    last_seen_at: datetime | None
    session_uptime_seconds: int | None
    rtt_ms: float | None
    jitter_ms: float | None
    loss_pct: float | None
    max_limit_down_bps: int | None
    max_limit_up_bps: int | None
    rate_down_bps: float | None
    rate_up_bps: float | None
    monitored: bool


class IncidentEventOut(ORM):
    ts: datetime
    kind: str
    message: str
    actor: str | None


class IncidentOut(ORM):
    id: int
    rule: str
    severity: str
    status: str
    router_id: int | None
    subject_type: str
    subject_id: int | None
    subject_label: str
    summary: str
    details: dict[str, Any]
    opened_at: datetime
    last_seen_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by: str | None
    resolved_at: datetime | None
    resolved_by: str | None
    reopen_count: int
    escalation_level: int


class IncidentDetailOut(IncidentOut):
    events: list[IncidentEventOut]


class IncidentAction(BaseModel):
    note: str = Field("", max_length=1000)


class SeriesOut(BaseModel):
    t: list[int]
    series: dict[str, list[Any]]


class SummaryOut(BaseModel):
    routers_total: int
    routers_up: int
    routers_down: int
    clients_total: int
    clients_by_status: dict[str, int]
    incidents_open: int
    incidents_acknowledged: int
    incidents_by_severity: dict[str, int]
    simulated: bool
    poller_seen_at: datetime | None
