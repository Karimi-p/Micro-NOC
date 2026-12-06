from __future__ import annotations

import json
from datetime import UTC, datetime, time
from zoneinfo import ZoneInfo

import httpx
import pytest
from sqlalchemy import select

from micro_noc.alerts.base import AlertMessage, NotifierError
from micro_noc.alerts.dispatcher import Dispatcher, build_notifiers, in_quiet_hours
from micro_noc.alerts.email import EmailNotifier
from micro_noc.alerts.telegram import TelegramNotifier
from micro_noc.alerts.webhook import WebhookNotifier, sign
from micro_noc.config import Settings
from micro_noc.detection.engine import Change
from micro_noc.models import Incident, IncidentEvent, IncidentStatus, Severity

EAT = ZoneInfo("Africa/Nairobi")
QUIET = (time(22, 0), time(6, 0))


def at_eat(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 6, h, m, tzinfo=EAT).astimezone(UTC)


@pytest.mark.parametrize(
    ("hour", "quiet"),
    [(21, False), (22, True), (23, True), (2, True), (5, True), (6, False), (12, False)],
)
def test_quiet_hours_wrap_midnight(hour, quiet) -> None:
    assert in_quiet_hours(at_eat(hour, 30 if hour == 5 else 0), QUIET, EAT) is quiet


def test_quiet_hours_same_day_window_and_none() -> None:
    assert in_quiet_hours(at_eat(13), (time(12), time(14)), EAT)
    assert not in_quiet_hours(at_eat(15), (time(12), time(14)), EAT)
    assert not in_quiet_hours(at_eat(13), None, EAT)
    assert not in_quiet_hours(at_eat(13), (time(12), time(12)), EAT)


class FakeNotifier:
    def __init__(
        self, name: str, min_level: int = 0, min_severity=Severity.warning, fail: bool = False
    ) -> None:
        self.name = name
        self.min_level = min_level
        self.min_severity = min_severity
        self.fail = fail
        self.sent: list[AlertMessage] = []

    async def send(self, msg: AlertMessage) -> None:
        if self.fail:
            raise NotifierError(f"{self.name}: boom")
        self.sent.append(msg)


def msg(**kw) -> AlertMessage:
    base = {
        "kind": "opened",
        "incident_id": 9,
        "rule": "client_offline",
        "rule_label": "Client offline",
        "severity": Severity.warning,
        "status": "open",
        "router": "likii-pop",
        "subject": "otieno",
        "summary": "otieno is offline",
        "opened_at": datetime(2026, 12, 6, 9, tzinfo=UTC),
        "escalation_level": 0,
        "url": "http://noc/incidents/9",
    }
    base.update(kw)
    return AlertMessage(**base)


def test_targets_by_severity_level_and_quiet_hours() -> None:
    tg = FakeNotifier("telegram")
    mail = FakeNotifier("email", min_level=1)
    crit_only = FakeNotifier("sms", min_severity=Severity.critical)
    d = Dispatcher([tg, mail, crit_only], quiet_window=QUIET, tz=EAT)
    noon = at_eat(12)
    assert [n.name for n in d.targets(msg(), noon)] == ["telegram"]
    assert [n.name for n in d.targets(msg(escalation_level=1), noon)] == ["telegram", "email"]
    assert len(d.targets(msg(severity=Severity.critical), noon)) == 2
    assert len(d.targets(msg(severity=Severity.info), noon)) == 0
    # Night: warnings are held, critical still pages
    assert d.targets(msg(), at_eat(23)) == []
    assert [n.name for n in d.targets(msg(severity=Severity.critical), at_eat(23))] == [
        "telegram",
        "sms",
    ]


def test_message_text() -> None:
    text = msg().as_text()
    assert text.startswith("[WARNING] New incident: Client offline on likii-pop")
    assert "http://noc/incidents/9" in text
    assert msg(kind="escalated").title.startswith("Escalated")
    assert msg().as_dict()["event"] == "opened"


async def _incident(db, **kw) -> Incident:
    async with db.session() as s:
        inc = Incident(
            rule="client_offline",
            severity=Severity.warning,
            dedup_key="k",
            router_id=1,
            subject_type="client",
            subject_id=1,
            subject_label="c1",
            summary="c1 offline",
            details={},
            **kw,
        )
        s.add(inc)
        await s.commit()
        return inc


async def test_dispatch_records_delivery_and_failures(db) -> None:
    inc = await _incident(db)
    ok, bad = FakeNotifier("telegram"), FakeNotifier("webhook", fail=True)
    d = Dispatcher([ok, bad], public_url="https://noc.example/")
    now = at_eat(12)
    async with db.session() as s:
        inc = await s.get(Incident, inc.id)
        sent = await d.dispatch(s, [Change(inc, "opened")], {1: "likii-pop"}, now)
        await s.commit()
        assert sent == 1
        assert ok.sent[0].url == f"https://noc.example/incidents/{inc.id}"
        assert ok.sent[0].router == "likii-pop"
        kinds = (await s.scalars(select(IncidentEvent.kind))).all()
        assert sorted(kinds) == ["notified", "notify_failed"]
        assert inc.last_notified_at is not None


async def test_resolve_is_silent_if_nobody_was_told(db) -> None:
    inc = await _incident(db, status=IncidentStatus.resolved)
    n = FakeNotifier("telegram")
    async with db.session() as s:
        inc = await s.get(Incident, inc.id)
        assert await Dispatcher([n]).dispatch(s, [Change(inc, "resolved")], {}, at_eat(12)) == 0
    assert n.sent == []


async def test_quiet_hours_hold_is_recorded(db) -> None:
    inc = await _incident(db)
    n = FakeNotifier("telegram")
    d = Dispatcher([n], quiet_window=QUIET, tz=EAT)
    async with db.session() as s:
        inc = await s.get(Incident, inc.id)
        await d.dispatch(s, [Change(inc, "opened")], {}, at_eat(23))
        await s.commit()
        assert (await s.scalars(select(IncidentEvent.message))).all() == ["Held back: quiet hours"]


async def test_telegram_sends_html_and_hides_token() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    tg = TelegramNotifier("123:SECRET", "-100200", client=client)
    await tg.send(msg(summary="<b>x</b> & y"))
    body = json.loads(seen[0].content)
    assert seen[0].url.path == "/bot123:SECRET/sendMessage"
    assert body["chat_id"] == "-100200"
    assert body["parse_mode"] == "HTML"
    assert "&lt;b&gt;x&lt;/b&gt; &amp; y" in body["text"]

    fail = TelegramNotifier(
        "123:SECRET",
        "1",
        client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(401, text="Unauthorized"))
        ),
    )
    with pytest.raises(NotifierError) as exc:
        await fail.send(msg())
    assert "SECRET" not in str(exc.value)


async def test_webhook_signature() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    wh = WebhookNotifier(
        "https://hooks.example/noc",
        secret="s3",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await wh.send(msg())
    req = seen[0]
    assert req.headers["X-MicroNOC-Signature"] == sign(req.content, "s3")
    assert json.loads(req.content)["incident_id"] == 9

    bad = WebhookNotifier(
        "https://hooks.example/noc",
        client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))),
    )
    with pytest.raises(NotifierError):
        await bad.send(msg())


def test_email_build() -> None:
    n = EmailNotifier(
        host="smtp.example",
        port=587,
        sender="noc@example.com",
        recipients=["a@example.com", "b@example.com"],
    )
    em = n.build(msg(severity=Severity.critical))
    assert em["Subject"] == "[Micro-NOC critical] New incident: Client offline on likii-pop"
    assert em["To"] == "a@example.com, b@example.com"
    assert "otieno is offline" in em.get_content()


def test_build_notifiers_from_settings() -> None:
    s = Settings(
        telegram_bot_token="t",
        telegram_chat_id="1",
        smtp_host="smtp",
        smtp_to="a@b.c",
        smtp_from="noc@b.c",
        webhook_url="https://x",
    )
    assert [n.name for n in build_notifiers(s)] == ["telegram", "email", "webhook"]
    assert build_notifiers(Settings()) == []
