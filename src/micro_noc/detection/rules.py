"""Detection rules. Pure functions: state in, findings out. No database access here."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from micro_noc.collectors.base import PingResult
from micro_noc.config import Thresholds
from micro_noc.models import Severity

CLIENT_OFFLINE = "client_offline"
CLIENTS_OFFLINE_MASS = "clients_offline_mass"
CLIENT_SLOW = "client_slow"
CLIENTS_SLOW_MASS = "clients_slow_mass"
CONGESTION = "congestion"
ROUTER_DOWN = "router_down"
ROUTER_CPU = "router_cpu"
ROUTER_MEMORY = "router_memory"
ROUTER_TEMPERATURE = "router_temperature"
SESSION_FLAPPING = "session_flapping"

RULE_LABELS = {
    CLIENT_OFFLINE: "Client offline",
    CLIENTS_OFFLINE_MASS: "Many clients offline",
    CLIENT_SLOW: "Client slow",
    CLIENTS_SLOW_MASS: "Many clients slow",
    CONGESTION: "Interface congestion",
    ROUTER_DOWN: "Router unreachable",
    ROUTER_CPU: "High CPU",
    ROUTER_MEMORY: "High memory",
    ROUTER_TEMPERATURE: "High temperature",
    SESSION_FLAPPING: "Session flapping",
}

CLIENT_RULES = frozenset(
    {CLIENT_OFFLINE, CLIENTS_OFFLINE_MASS, CLIENT_SLOW, CLIENTS_SLOW_MASS, SESSION_FLAPPING}
)
ROUTER_RULES = frozenset({ROUTER_CPU, ROUTER_MEMORY, ROUTER_TEMPERATURE})


@dataclass(slots=True)
class Finding:
    rule: str
    severity: Severity
    dedup_key: str
    router_id: int | None
    subject_type: str
    subject_id: int | None
    subject_label: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


# --- clients ---------------------------------------------------------------


@dataclass(slots=True)
class ClientView:
    id: int
    router_id: int
    label: str
    present: bool
    last_seen_at: datetime | None
    ping_fail_streak: int
    slow_streak: int
    rtt_ms: float | None = None
    jitter_ms: float | None = None
    loss_pct: float | None = None
    monitored: bool = True


def is_slow_sample(ping: PingResult, th: Thresholds) -> bool:
    """A reply that came back, but too late, too jittery or with too much loss."""
    if ping.received == 0:
        return False
    return (
        (ping.rtt_avg_ms is not None and ping.rtt_avg_ms > th.slow_latency_ms)
        or (ping.jitter_ms is not None and ping.jitter_ms > th.slow_jitter_ms)
        or ping.loss_pct > th.slow_loss_pct
    )


def update_streaks(
    fail_streak: int, slow_streak: int, ping: PingResult | None, th: Thresholds
) -> tuple[int, int]:
    """Advance the consecutive-failure counters after one ping check."""
    if ping is None:
        return fail_streak, slow_streak
    if ping.received == 0:
        return fail_streak + 1, 0
    return 0, (slow_streak + 1 if is_slow_sample(ping, th) else 0)


def client_is_offline(c: ClientView, th: Thresholds, now: datetime) -> bool:
    if c.last_seen_at is None:
        return False  # never seen: we cannot say it went offline
    missing_for = (now - c.last_seen_at).total_seconds()
    if not c.present and missing_for >= th.offline_grace_seconds:
        return True
    return c.ping_fail_streak >= th.offline_ping_failures


def client_findings(c: ClientView, th: Thresholds, now: datetime) -> list[Finding]:
    if not c.monitored:
        return []
    if client_is_offline(c, th, now):
        reason = (
            "session missing from router"
            if not c.present
            else f"no ping reply for {c.ping_fail_streak} checks"
        )
        return [
            Finding(
                rule=CLIENT_OFFLINE,
                severity=Severity.warning,
                dedup_key=f"{CLIENT_OFFLINE}:client:{c.id}",
                router_id=c.router_id,
                subject_type="client",
                subject_id=c.id,
                subject_label=c.label,
                summary=f"{c.label} is offline: {reason}",
                details={
                    "reason": reason,
                    "last_seen_at": c.last_seen_at.isoformat() if c.last_seen_at else None,
                },
            )
        ]
    if c.slow_streak >= th.slow_consecutive:
        parts = []
        if c.rtt_ms is not None and c.rtt_ms > th.slow_latency_ms:
            parts.append(f"latency {c.rtt_ms:.0f} ms")
        if c.jitter_ms is not None and c.jitter_ms > th.slow_jitter_ms:
            parts.append(f"jitter {c.jitter_ms:.0f} ms")
        if c.loss_pct is not None and c.loss_pct > th.slow_loss_pct:
            parts.append(f"loss {c.loss_pct:.0f}%")
        return [
            Finding(
                rule=CLIENT_SLOW,
                severity=Severity.warning,
                dedup_key=f"{CLIENT_SLOW}:client:{c.id}",
                router_id=c.router_id,
                subject_type="client",
                subject_id=c.id,
                subject_label=c.label,
                summary=f"{c.label} is slow: {', '.join(parts) or 'degraded replies'}",
                details={"rtt_ms": c.rtt_ms, "jitter_ms": c.jitter_ms, "loss_pct": c.loss_pct},
            )
        ]
    return []


def collapse_mass(
    findings: list[Finding],
    *,
    router_id: int,
    router_label: str,
    total_clients: int,
    min_count: int = 8,
    min_share: float = 0.25,
) -> list[Finding]:
    """Replace many per-client findings on one router with a single incident.

    When a sector radio dies, 40 separate pages help nobody; when an uplink is full, every
    client behind it gets slow. Above the limit, per-client offline findings fold into one
    critical ``clients_offline_mass`` finding, and slow ones into one ``clients_slow_mass``.
    """
    out = list(findings)
    for rule, mass_rule, severity, word in (
        (CLIENT_OFFLINE, CLIENTS_OFFLINE_MASS, Severity.critical, "offline"),
        (CLIENT_SLOW, CLIENTS_SLOW_MASS, Severity.warning, "slow"),
    ):
        hit = [f for f in out if f.rule == rule]
        if len(hit) < min_count or len(hit) < total_clients * min_share:
            continue
        names = sorted(f.subject_label for f in hit)
        out = [f for f in out if f.rule != rule]
        out.append(
            Finding(
                rule=mass_rule,
                severity=severity,
                dedup_key=f"{mass_rule}:router:{router_id}",
                router_id=router_id,
                subject_type="router",
                subject_id=router_id,
                subject_label=router_label,
                summary=f"{len(hit)} of {total_clients} clients {word} on {router_label}",
                details={"count": len(hit), "clients": names[:50]},
            )
        )
    return out


def fold_slow_into_congestion(findings: list[Finding]) -> list[Finding]:
    """A full uplink makes the clients behind it slow; page once, for the cause.

    When a router has a congestion finding, its per-client slow findings are dropped and
    listed on the congestion finding instead.
    """
    congestion = [f for f in findings if f.rule == CONGESTION]
    if not congestion:
        return findings
    slow = sorted(
        f.subject_label
        for f in findings
        if f.rule in (CLIENT_SLOW, CLIENTS_SLOW_MASS) and f.subject_type == "client"
    )
    kept = [f for f in findings if f.rule not in (CLIENT_SLOW, CLIENTS_SLOW_MASS)]
    if slow:
        for f in congestion:
            f.details = {**f.details, "slow_clients": slow[:50]}
    return kept


def flapping_finding(
    *,
    client_id: int,
    router_id: int,
    label: str,
    down_events: Sequence[datetime],
    th: Thresholds,
    now: datetime,
) -> Finding | None:
    window_start = now - timedelta(minutes=th.flap_window_minutes)
    drops = [t for t in down_events if t >= window_start]
    if len(drops) < th.flap_count:
        return None
    return Finding(
        rule=SESSION_FLAPPING,
        severity=Severity.warning,
        dedup_key=f"{SESSION_FLAPPING}:client:{client_id}",
        router_id=router_id,
        subject_type="client",
        subject_id=client_id,
        subject_label=label,
        summary=(f"{label} reconnected {len(drops)} times in {th.flap_window_minutes:g} minutes"),
        details={"drops": len(drops), "window_minutes": th.flap_window_minutes},
    )


# --- interfaces ------------------------------------------------------------


def sustained_over(
    samples: Sequence[tuple[datetime, float | None]],
    threshold: float,
    minutes: float,
    *,
    tolerance: float = 0.9,
) -> tuple[bool, float]:
    """Whether the newest samples have stayed at/above ``threshold`` for ``minutes``.

    Returns ``(breached, seconds_over)``. The trailing run of breaching samples must span at
    least ``tolerance * minutes`` (polls are never perfectly spaced). A missing value breaks
    the run, so a gap in data never creates an alert.
    """
    ordered = sorted(samples, key=lambda s: s[0])
    if not ordered:
        return False, 0.0
    run_start: datetime | None = None
    for ts, value in reversed(ordered):
        if value is None or value < threshold:
            break
        run_start = ts
    if run_start is None:
        return False, 0.0
    span = (ordered[-1][0] - run_start).total_seconds()
    return span >= minutes * 60 * tolerance, span


def congestion_finding(
    *,
    interface_id: int,
    router_id: int,
    label: str,
    capacity_bps: int | None,
    samples: Sequence[tuple[datetime, float | None]],
    th: Thresholds,
) -> Finding | None:
    if not capacity_bps:
        return None
    breached, span = sustained_over(samples, th.congestion_util_pct, th.congestion_minutes)
    if not breached:
        return None
    latest = samples[-1][1] if samples else None
    sev = Severity.critical if latest is not None and latest >= 98 else Severity.warning
    return Finding(
        rule=CONGESTION,
        severity=sev,
        dedup_key=f"{CONGESTION}:interface:{interface_id}",
        router_id=router_id,
        subject_type="interface",
        subject_id=interface_id,
        subject_label=label,
        summary=(
            f"{label} above {th.congestion_util_pct:g}% for {span / 60:.0f} min (now {latest:.0f}%)"
            if latest is not None
            else f"{label} congested"
        ),
        details={"util_pct": latest, "capacity_bps": capacity_bps, "seconds_over": span},
    )


# --- routers ---------------------------------------------------------------


def router_down_finding(
    *, router_id: int, label: str, failures: int, error: str, min_failures: int = 2
) -> Finding | None:
    if failures < min_failures:
        return None
    return Finding(
        rule=ROUTER_DOWN,
        severity=Severity.critical,
        dedup_key=f"{ROUTER_DOWN}:router:{router_id}",
        router_id=router_id,
        subject_type="router",
        subject_id=router_id,
        subject_label=label,
        summary=f"{label} is not answering the API ({failures} failed polls)",
        details={"error": error, "failures": failures},
    )


@dataclass(slots=True)
class HealthSample:
    ts: datetime
    cpu_pct: float | None
    memory_pct: float | None
    temperature_c: float | None


def router_health_findings(
    *, router_id: int, label: str, samples: Sequence[HealthSample], th: Thresholds
) -> list[Finding]:
    """CPU, memory and temperature must stay above threshold for N consecutive polls."""
    recent = sorted(samples, key=lambda s: s.ts)[-th.health_consecutive :]
    if len(recent) < th.health_consecutive:
        return []
    out: list[Finding] = []

    def all_over(values: list[float | None], limit: float) -> bool:
        return all(v is not None and v >= limit for v in values)

    cpu = [s.cpu_pct for s in recent]
    if all_over(cpu, th.cpu_pct):
        out.append(
            Finding(
                ROUTER_CPU,
                Severity.warning,
                f"{ROUTER_CPU}:router:{router_id}",
                router_id,
                "router",
                router_id,
                label,
                f"{label} CPU at {cpu[-1]:.0f}%",
                {"cpu_pct": cpu[-1]},
            )
        )
    mem = [s.memory_pct for s in recent]
    if all_over(mem, th.memory_pct):
        out.append(
            Finding(
                ROUTER_MEMORY,
                Severity.warning,
                f"{ROUTER_MEMORY}:router:{router_id}",
                router_id,
                "router",
                router_id,
                label,
                f"{label} memory at {mem[-1]:.0f}%",
                {"memory_pct": mem[-1]},
            )
        )
    temp = [s.temperature_c for s in recent]
    if all_over(temp, th.temperature_c):
        last = temp[-1]
        assert last is not None
        sev = Severity.critical if last >= th.temperature_c + 10 else Severity.warning
        out.append(
            Finding(
                ROUTER_TEMPERATURE,
                sev,
                f"{ROUTER_TEMPERATURE}:router:{router_id}",
                router_id,
                "router",
                router_id,
                label,
                f"{label} temperature at {last:.0f} °C",
                {"temperature_c": last},
            )
        )
    return out
