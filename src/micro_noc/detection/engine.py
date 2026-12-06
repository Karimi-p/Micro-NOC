"""Incident lifecycle: open, acknowledge, resolve, with de-duplication and re-open.

One condition maps to one incident through its ``dedup_key`` (for example
``client_offline:client:42``). While the condition persists the same incident is updated.
After ``clear_after_cycles`` clean polls it auto-resolves. If it comes back within
``reopen_window_minutes`` the old incident is re-opened instead of paging again with a new one.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.config import Thresholds
from micro_noc.detection.rules import Finding
from micro_noc.models import Incident, IncidentEvent, IncidentStatus, Severity
from micro_noc.timeutil import as_utc

ACTIVE = (IncidentStatus.open, IncidentStatus.acknowledged)


@dataclass(slots=True)
class Change:
    incident: Incident
    kind: str  # opened | reopened | severity_raised | resolved | escalated


def _event(
    session: AsyncSession,
    incident: Incident,
    kind: str,
    message: str,
    ts: datetime,
    actor: str | None = None,
) -> None:
    # Assigning the many-to-one side does not load the collection, which keeps this async-safe.
    session.add(IncidentEvent(incident=incident, ts=ts, kind=kind, message=message, actor=actor))


async def reconcile(
    session: AsyncSession,
    *,
    router_id: int | None,
    findings: Iterable[Finding],
    evaluated_rules: Iterable[str],
    th: Thresholds,
    now: datetime,
) -> list[Change]:
    """Apply one poll's findings for one router. Only rules in ``evaluated_rules`` may resolve.

    If a router could not be polled, its client rules were not evaluated, so those incidents
    stay as they are instead of resolving by mistake.
    """
    rules = set(evaluated_rules)
    findings = list(findings)
    if not rules and not findings:
        return []
    rules |= {f.rule for f in findings}

    stmt = (
        select(Incident)
        .where(Incident.status.in_(ACTIVE), Incident.rule.in_(rules))
        .execution_options(populate_existing=True)
    )
    stmt = stmt.where(
        Incident.router_id == router_id if router_id is not None else Incident.router_id.is_(None)
    )
    active = {i.dedup_key: i for i in (await session.scalars(stmt)).all()}

    changes: list[Change] = []
    seen: set[str] = set()
    for f in findings:
        if f.dedup_key in seen:
            continue
        seen.add(f.dedup_key)
        inc = active.get(f.dedup_key)
        if inc is not None:
            inc.last_seen_at = now
            inc.clean_cycles = 0
            inc.summary = f.summary
            inc.details = f.details
            inc.subject_label = f.subject_label
            if f.severity.rank > Severity(inc.severity).rank:
                inc.severity = f.severity
                _event(session, inc, "severity_raised", f"Severity raised to {f.severity}", now)
                changes.append(Change(inc, "severity_raised"))
            continue

        reopened = await _find_reopenable(session, f.dedup_key, th, now)
        if reopened is not None:
            reopened.status = IncidentStatus.open
            reopened.resolved_at = None
            reopened.reopen_count += 1
            reopened.last_seen_at = now
            reopened.clean_cycles = 0
            reopened.summary = f.summary
            reopened.details = f.details
            reopened.severity = f.severity
            reopened.acknowledged_at = None
            reopened.acknowledged_by = None
            _event(session, reopened, "reopened", "Condition returned shortly after resolving", now)
            changes.append(Change(reopened, "reopened"))
            continue

        inc = Incident(
            rule=f.rule,
            severity=f.severity,
            status=IncidentStatus.open,
            dedup_key=f.dedup_key,
            router_id=f.router_id,
            subject_type=f.subject_type,
            subject_id=f.subject_id,
            subject_label=f.subject_label,
            summary=f.summary,
            details=f.details,
            opened_at=now,
            last_seen_at=now,
        )
        _event(session, inc, "opened", f.summary, now)
        session.add(inc)
        changes.append(Change(inc, "opened"))

    for key, inc in active.items():
        if key in seen or inc.rule not in rules:
            continue
        inc.clean_cycles += 1
        if inc.clean_cycles >= th.clear_after_cycles:
            inc.status = IncidentStatus.resolved
            inc.resolved_at = now
            inc.resolved_by = None
            _event(session, inc, "resolved", "Condition cleared", now)
            changes.append(Change(inc, "resolved"))

    await session.flush()
    return changes


async def _find_reopenable(
    session: AsyncSession, dedup_key: str, th: Thresholds, now: datetime
) -> Incident | None:
    if th.reopen_window_minutes <= 0:
        return None
    since = now - timedelta(minutes=th.reopen_window_minutes)
    stmt = (
        select(Incident)
        .where(
            Incident.dedup_key == dedup_key,
            Incident.status == IncidentStatus.resolved,
            Incident.resolved_by.is_(None),  # auto-resolved only; a human's resolve is final
            Incident.resolved_at >= since,
        )
        .order_by(Incident.resolved_at.desc())
        .limit(1)
    )
    return (await session.scalars(stmt)).first()


async def acknowledge(
    session: AsyncSession, inc: Incident, actor: str, now: datetime, note: str = ""
) -> bool:
    if inc.status != IncidentStatus.open:
        return False
    inc.status = IncidentStatus.acknowledged
    inc.acknowledged_at = now
    inc.acknowledged_by = actor
    _event(session, inc, "acknowledged", note or "Acknowledged", now, actor)
    await session.flush()
    return True


async def resolve(
    session: AsyncSession, inc: Incident, actor: str, now: datetime, note: str = ""
) -> bool:
    if inc.status == IncidentStatus.resolved:
        return False
    inc.status = IncidentStatus.resolved
    inc.resolved_at = now
    inc.resolved_by = actor
    _event(session, inc, "resolved", note or "Resolved manually", now, actor)
    await session.flush()
    return True


async def add_note(
    session: AsyncSession, inc: Incident, actor: str, now: datetime, note: str
) -> None:
    _event(session, inc, "note", note, now, actor)
    await session.flush()


def escalation_due(inc: Incident, now: datetime, after_minutes: float, max_level: int) -> bool:
    """Open (un-acknowledged) incidents step up one level every ``after_minutes``."""
    if inc.status != IncidentStatus.open or inc.escalation_level >= max_level:
        return False
    due_at = as_utc(inc.opened_at) + timedelta(minutes=after_minutes * (inc.escalation_level + 1))
    return now >= due_at


async def escalate(
    session: AsyncSession, now: datetime, after_minutes: float, max_level: int
) -> list[Change]:
    if after_minutes <= 0 or max_level <= 0:
        return []
    stmt = select(Incident).where(Incident.status == IncidentStatus.open)
    changes = []
    for inc in (await session.scalars(stmt)).all():
        if escalation_due(inc, now, after_minutes, max_level):
            inc.escalation_level += 1
            _event(
                session,
                inc,
                "escalated",
                f"Not acknowledged; escalated to level {inc.escalation_level}",
                now,
            )
            changes.append(Change(inc, "escalated"))
    await session.flush()
    return changes
