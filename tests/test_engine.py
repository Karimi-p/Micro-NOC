from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from micro_noc.config import Thresholds
from micro_noc.detection import engine, rules
from micro_noc.models import Incident, IncidentEvent, IncidentStatus, Router, Severity


def finding(
    rule: str = rules.CLIENT_OFFLINE,
    subject: int = 1,
    sev=Severity.warning,
    summary: str = "c1 offline",
) -> rules.Finding:
    return rules.Finding(
        rule, sev, f"{rule}:client:{subject}", 1, "client", subject, f"c{subject}", summary
    )


ALL = {rules.CLIENT_OFFLINE, rules.CLIENT_SLOW, rules.ROUTER_DOWN}


async def _router(session) -> None:
    session.add(Router(id=1, name="r1", host="10.0.0.1", username="ro"))
    await session.flush()


async def run(session, findings, now, th=None, rules_=ALL):
    return await engine.reconcile(
        session,
        router_id=1,
        findings=findings,
        evaluated_rules=rules_,
        th=th or Thresholds(),
        now=now,
    )


async def events(session, inc_id: int) -> list[str]:
    rows = await session.scalars(
        select(IncidentEvent.kind)
        .where(IncidentEvent.incident_id == inc_id)
        .order_by(IncidentEvent.id)
    )
    return list(rows.all())


async def test_open_dedup_and_autoresolve(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        ch = await run(s, [finding()], t0)
        assert [c.kind for c in ch] == ["opened"]
        inc = ch[0].incident
        # Same condition next poll: same incident, no new change
        ch = await run(s, [finding(summary="still offline")], t0 + timedelta(seconds=30))
        assert ch == []
        assert inc.summary == "still offline"
        assert (await s.scalar(select(Incident.id).where(Incident.id != inc.id))) is None
        # First clean poll: not yet resolved (needs 2)
        assert await run(s, [], t0 + timedelta(seconds=60)) == []
        assert inc.status == IncidentStatus.open
        assert inc.clean_cycles == 1
        ch = await run(s, [], t0 + timedelta(seconds=90))
        assert [c.kind for c in ch] == ["resolved"]
        assert inc.status == IncidentStatus.resolved
        assert inc.resolved_by is None
        assert await events(s, inc.id) == ["opened", "resolved"]


async def test_flicker_resets_clean_counter(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        await run(s, [], t0 + timedelta(seconds=30))
        await run(s, [finding()], t0 + timedelta(seconds=60))
        assert ch.incident.clean_cycles == 0
        await run(s, [], t0 + timedelta(seconds=90))
        assert ch.incident.status == IncidentStatus.open


async def test_severity_raise(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding(rules.CLIENT_SLOW)], t0)
        out = await run(
            s, [finding(rules.CLIENT_SLOW, sev=Severity.critical)], t0 + timedelta(seconds=30)
        )
        assert [c.kind for c in out] == ["severity_raised"]
        assert ch.incident.severity == Severity.critical
        # Dropping back down does not lower it or notify
        assert await run(s, [finding(rules.CLIENT_SLOW)], t0 + timedelta(seconds=60)) == []


async def test_reopen_within_window(db, t0) -> None:
    th = Thresholds(clear_after_cycles=1, reopen_window_minutes=10)
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0, th)
        await run(s, [], t0 + timedelta(minutes=1), th)
        assert ch.incident.status == IncidentStatus.resolved
        out = await run(s, [finding()], t0 + timedelta(minutes=5), th)
        assert [c.kind for c in out] == ["reopened"]
        assert out[0].incident.id == ch.incident.id
        assert ch.incident.reopen_count == 1
        assert ch.incident.resolved_at is None
        # After the window a fresh incident is opened instead
        await run(s, [], t0 + timedelta(minutes=6), th)
        out = await run(s, [finding()], t0 + timedelta(minutes=30), th)
        assert [c.kind for c in out] == ["opened"]
        assert out[0].incident.id != ch.incident.id


async def test_manual_resolve_is_never_reopened(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        assert await engine.resolve(s, ch.incident, "peter", t0 + timedelta(minutes=1), "fixed")
        assert not await engine.resolve(s, ch.incident, "peter", t0)
        out = await run(s, [finding()], t0 + timedelta(minutes=2))
        assert [c.kind for c in out] == ["opened"]
        assert out[0].incident.id != ch.incident.id


async def test_unevaluated_rules_do_not_resolve(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        # Router unreachable: only router_down was evaluated, client incidents stay open
        for i in range(5):
            await run(s, [], t0 + timedelta(seconds=30 * (i + 1)), rules_={rules.ROUTER_DOWN})
        assert ch.incident.status == IncidentStatus.open


async def test_acknowledge_flow(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        inc = ch.incident
        assert await engine.acknowledge(s, inc, "peter", t0, "on it")
        assert not await engine.acknowledge(s, inc, "peter", t0)
        assert inc.status == IncidentStatus.acknowledged
        assert inc.acknowledged_by == "peter"
        # Still active and deduplicated while acknowledged
        assert await run(s, [finding()], t0 + timedelta(seconds=30)) == []
        await engine.add_note(s, inc, "peter", t0, "called the client")
        assert await events(s, inc.id) == ["opened", "acknowledged", "note"]


async def test_escalation_steps(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        inc = ch.incident
        assert await engine.escalate(s, t0 + timedelta(minutes=29), 30, 2) == []
        out = await engine.escalate(s, t0 + timedelta(minutes=30), 30, 2)
        assert [c.kind for c in out] == ["escalated"]
        assert inc.escalation_level == 1
        assert await engine.escalate(s, t0 + timedelta(minutes=45), 30, 2) == []
        await engine.escalate(s, t0 + timedelta(minutes=60), 30, 2)
        assert inc.escalation_level == 2
        assert await engine.escalate(s, t0 + timedelta(hours=5), 30, 2) == []  # max level
        assert await engine.escalate(s, t0 + timedelta(hours=5), 0, 2) == []  # disabled


async def test_acknowledged_incidents_do_not_escalate(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        (ch,) = await run(s, [finding()], t0)
        await engine.acknowledge(s, ch.incident, "peter", t0)
        assert await engine.escalate(s, t0 + timedelta(hours=2), 30, 2) == []


async def test_duplicate_findings_in_one_poll(db, t0) -> None:
    async with db.session() as s:
        await _router(s)
        out = await run(s, [finding(), finding()], t0)
        assert len(out) == 1
