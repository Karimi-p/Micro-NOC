"""Database models (SQLAlchemy 2, typed)."""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# BIGINT ids on Postgres, INTEGER on SQLite (SQLite only autoincrements INTEGER PRIMARY KEY).
BigId = BigInteger().with_variant(Integer, "sqlite")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), dict[str, Any]: JSON}


class Role(enum.StrEnum):
    admin = "admin"
    engineer = "engineer"
    viewer = "viewer"


class Severity(enum.StrEnum):
    info = "info"
    warning = "warning"
    critical = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "warning": 1, "critical": 2}[self.value]


class IncidentStatus(enum.StrEnum):
    open = "open"
    acknowledged = "acknowledged"
    resolved = "resolved"


class ClientStatus(enum.StrEnum):
    online = "online"
    degraded = "degraded"
    offline = "offline"
    unknown = "unknown"


class RouterStatus(enum.StrEnum):
    up = "up"
    down = "down"
    unknown = "unknown"


def _enum(e: type[enum.Enum], name: str) -> Enum:
    return Enum(e, name=name, native_enum=False, length=20, validate_strings=True)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    full_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[Role] = mapped_column(_enum(Role, "role"), default=Role.viewer)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]

    tokens: Mapped[list[ApiToken]] = relationship(back_populates="user", cascade="all, delete")


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    prefix: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_used_at: Mapped[datetime | None]
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)

    user: Mapped[User] = relationship(back_populates="tokens")


class Router(Base):
    __tablename__ = "routers"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    site: Mapped[str] = mapped_column(String(64), default="")
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=8729)
    use_ssl: Mapped[bool] = mapped_column(Boolean, default=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=False)
    username: Mapped[str] = mapped_column(String(64))
    password_enc: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    ping_clients: Mapped[bool] = mapped_column(Boolean, default=True)

    status: Mapped[RouterStatus] = mapped_column(
        _enum(RouterStatus, "router_status"), default=RouterStatus.unknown
    )
    identity: Mapped[str] = mapped_column(String(128), default="")
    model: Mapped[str] = mapped_column(String(128), default="")
    version: Mapped[str] = mapped_column(String(64), default="")
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger)
    cpu_pct: Mapped[float | None] = mapped_column(Float)
    memory_pct: Mapped[float | None] = mapped_column(Float)
    temperature_c: Mapped[float | None] = mapped_column(Float)
    last_poll_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_error: Mapped[str] = mapped_column(Text, default="")
    poll_duration_ms: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    interfaces: Mapped[list[Interface]] = relationship(
        back_populates="router", cascade="all, delete-orphan"
    )
    clients: Mapped[list[Client]] = relationship(
        back_populates="router", cascade="all, delete-orphan"
    )


class Interface(Base):
    __tablename__ = "interfaces"
    __table_args__ = (UniqueConstraint("router_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    router_id: Mapped[int] = mapped_column(ForeignKey("routers.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    type: Mapped[str] = mapped_column(String(32), default="")
    comment: Mapped[str] = mapped_column(String(255), default="")
    running: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # Capacity used for utilisation. Set by an engineer (e.g. the contracted uplink rate).
    capacity_bps: Mapped[int | None] = mapped_column(BigInteger)
    monitored: Mapped[bool] = mapped_column(Boolean, default=True)
    last_rx_bytes: Mapped[int | None] = mapped_column(BigInteger)
    last_tx_bytes: Mapped[int | None] = mapped_column(BigInteger)
    last_sample_at: Mapped[datetime | None]
    rx_bps: Mapped[float | None] = mapped_column(Float)
    tx_bps: Mapped[float | None] = mapped_column(Float)
    util_pct: Mapped[float | None] = mapped_column(Float)

    router: Mapped[Router] = relationship(back_populates="interfaces")


class InterfaceSample(Base):
    __tablename__ = "interface_samples"
    __table_args__ = (Index("ix_interface_samples_iface_ts", "interface_id", "ts"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    interface_id: Mapped[int] = mapped_column(ForeignKey("interfaces.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(index=True)
    rx_bps: Mapped[float] = mapped_column(Float)
    tx_bps: Mapped[float] = mapped_column(Float)
    util_pct: Mapped[float | None] = mapped_column(Float)


class RouterHealthSample(Base):
    __tablename__ = "router_health_samples"
    __table_args__ = (Index("ix_router_health_router_ts", "router_id", "ts"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    router_id: Mapped[int] = mapped_column(ForeignKey("routers.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(index=True)
    cpu_pct: Mapped[float | None] = mapped_column(Float)
    memory_pct: Mapped[float | None] = mapped_column(Float)
    temperature_c: Mapped[float | None] = mapped_column(Float)
    active_clients: Mapped[int] = mapped_column(Integer, default=0)


class Client(Base):
    """A subscriber as seen by a router: PPPoE/hotspot session, DHCP lease or simple queue."""

    __tablename__ = "clients"
    __table_args__ = (UniqueConstraint("router_id", "key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    router_id: Mapped[int] = mapped_column(ForeignKey("routers.id", ondelete="CASCADE"), index=True)
    # Stable identity on the router: "pppoe:<user>", "hotspot:<user>", "dhcp:<mac>"
    key: Mapped[str] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(128), index=True)
    comment: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str | None] = mapped_column(String(45), index=True)
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    queue_name: Mapped[str | None] = mapped_column(String(128))
    max_limit_down_bps: Mapped[int | None] = mapped_column(BigInteger)
    max_limit_up_bps: Mapped[int | None] = mapped_column(BigInteger)
    rate_down_bps: Mapped[float | None] = mapped_column(Float)
    rate_up_bps: Mapped[float | None] = mapped_column(Float)

    status: Mapped[ClientStatus] = mapped_column(
        _enum(ClientStatus, "client_status"), default=ClientStatus.unknown, index=True
    )
    present: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime | None]
    session_uptime_seconds: Mapped[int | None] = mapped_column(BigInteger)
    rtt_ms: Mapped[float | None] = mapped_column(Float)
    jitter_ms: Mapped[float | None] = mapped_column(Float)
    loss_pct: Mapped[float | None] = mapped_column(Float)
    last_ping_at: Mapped[datetime | None]
    # Rule state: consecutive bad checks so one noisy sample does not page anyone.
    ping_fail_streak: Mapped[int] = mapped_column(Integer, default=0)
    slow_streak: Mapped[int] = mapped_column(Integer, default=0)
    monitored: Mapped[bool] = mapped_column(Boolean, default=True)

    router: Mapped[Router] = relationship(back_populates="clients")


class ClientSample(Base):
    __tablename__ = "client_samples"
    __table_args__ = (Index("ix_client_samples_client_ts", "client_id", "ts"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(index=True)
    rtt_ms: Mapped[float | None] = mapped_column(Float)
    jitter_ms: Mapped[float | None] = mapped_column(Float)
    loss_pct: Mapped[float | None] = mapped_column(Float)
    rate_down_bps: Mapped[float | None] = mapped_column(Float)
    rate_up_bps: Mapped[float | None] = mapped_column(Float)


class SessionEvent(Base):
    """Session up/down transitions; feeds the flapping rule and the client timeline."""

    __tablename__ = "session_events"
    __table_args__ = (Index("ix_session_events_client_ts", "client_id", "ts"),)

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(index=True)
    event: Mapped[str] = mapped_column(String(8))  # "up" | "down"


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_dedup_status", "dedup_key", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    rule: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    status: Mapped[IncidentStatus] = mapped_column(
        _enum(IncidentStatus, "incident_status"), default=IncidentStatus.open, index=True
    )
    dedup_key: Mapped[str] = mapped_column(String(255))
    router_id: Mapped[int | None] = mapped_column(
        ForeignKey("routers.id", ondelete="CASCADE"), index=True
    )
    subject_type: Mapped[str] = mapped_column(String(16))  # router | interface | client
    subject_id: Mapped[int | None] = mapped_column(Integer)
    subject_label: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    opened_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    acknowledged_at: Mapped[datetime | None]
    acknowledged_by: Mapped[str | None] = mapped_column(String(64))
    resolved_at: Mapped[datetime | None]
    resolved_by: Mapped[str | None] = mapped_column(String(64))
    clean_cycles: Mapped[int] = mapped_column(Integer, default=0)
    reopen_count: Mapped[int] = mapped_column(Integer, default=0)
    escalation_level: Mapped[int] = mapped_column(Integer, default=0)
    last_notified_at: Mapped[datetime | None]

    router: Mapped[Router | None] = relationship()
    events: Mapped[list[IncidentEvent]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="IncidentEvent.ts"
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(BigId, primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    ts: Mapped[datetime] = mapped_column(default=utcnow)
    kind: Mapped[str] = mapped_column(String(24))
    message: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str | None] = mapped_column(String(64))

    incident: Mapped[Incident] = relationship(back_populates="events")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
