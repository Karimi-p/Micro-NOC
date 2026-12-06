"""Routes incident changes to notifiers, honouring severity, escalation level and quiet hours."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from datetime import datetime, time
from zoneinfo import ZoneInfo

from sqlalchemy.ext.asyncio import AsyncSession

from micro_noc.alerts.base import AlertMessage, Notifier, NotifierError
from micro_noc.alerts.email import EmailNotifier
from micro_noc.alerts.telegram import TelegramNotifier
from micro_noc.alerts.webhook import WebhookNotifier
from micro_noc.config import Settings
from micro_noc.detection.engine import Change
from micro_noc.detection.rules import RULE_LABELS
from micro_noc.models import Incident, IncidentEvent, Severity
from micro_noc.timeutil import as_utc

log = logging.getLogger(__name__)


def in_quiet_hours(now: datetime, window: tuple[time, time] | None, tz: ZoneInfo) -> bool:
    """True when ``now`` falls inside the local quiet window. Windows may wrap midnight."""
    if window is None:
        return False
    start, end = window
    local = now.astimezone(tz).time()
    if start == end:
        return False
    if start < end:
        return start <= local < end
    return local >= start or local < end


def build_notifiers(settings: Settings) -> list[Notifier]:
    notifiers: list[Notifier] = []
    if settings.telegram_bot_token and settings.telegram_chat_id:
        notifiers.append(
            TelegramNotifier(
                settings.telegram_bot_token,
                settings.telegram_chat_id,
                min_level=settings.telegram_min_level,
                min_severity=Severity(settings.telegram_min_severity),
            )
        )
    if settings.smtp_host and settings.smtp_to and settings.smtp_from:
        notifiers.append(
            EmailNotifier(
                host=settings.smtp_host,
                port=settings.smtp_port,
                sender=settings.smtp_from,
                recipients=[a.strip() for a in settings.smtp_to.split(",") if a.strip()],
                username=settings.smtp_username,
                password=settings.smtp_password,
                starttls=settings.smtp_starttls,
                min_level=settings.smtp_min_level,
                min_severity=Severity(settings.smtp_min_severity),
            )
        )
    if settings.webhook_url:
        notifiers.append(
            WebhookNotifier(
                settings.webhook_url,
                secret=settings.webhook_secret,
                min_level=settings.webhook_min_level,
                min_severity=Severity(settings.webhook_min_severity),
            )
        )
    return notifiers


class Dispatcher:
    def __init__(
        self,
        notifiers: Sequence[Notifier],
        *,
        quiet_window: tuple[time, time] | None = None,
        tz: ZoneInfo | None = None,
        public_url: str = "http://localhost:8000",
    ) -> None:
        self.notifiers = list(notifiers)
        self.quiet_window = quiet_window
        self.tz = tz or ZoneInfo("UTC")
        self.public_url = public_url.rstrip("/")

    @classmethod
    def from_settings(cls, settings: Settings) -> Dispatcher:
        return cls(
            build_notifiers(settings),
            quiet_window=settings.quiet_window,
            tz=settings.tz,
            public_url=settings.public_url,
        )

    def message(self, change: Change, router_name: str | None) -> AlertMessage:
        inc = change.incident
        return AlertMessage(
            kind=change.kind,
            incident_id=inc.id,
            rule=inc.rule,
            rule_label=RULE_LABELS.get(inc.rule, inc.rule),
            severity=Severity(inc.severity),
            status=str(inc.status),
            router=router_name,
            subject=inc.subject_label,
            summary=inc.summary,
            opened_at=as_utc(inc.opened_at),
            escalation_level=inc.escalation_level,
            url=f"{self.public_url}/incidents/{inc.id}",
        )

    def targets(self, msg: AlertMessage, now: datetime) -> list[Notifier]:
        """Pick notifiers for a message. Returns [] when it should be held back."""
        if in_quiet_hours(now, self.quiet_window, self.tz) and msg.severity != Severity.critical:
            return []
        out = []
        for n in self.notifiers:
            if msg.severity.rank < n.min_severity.rank:
                continue
            if n.min_level > msg.escalation_level:
                continue
            out.append(n)
        return out

    async def dispatch(
        self,
        session: AsyncSession,
        changes: Sequence[Change],
        router_names: Mapping[int, str],
        now: datetime,
    ) -> int:
        """Send notifications for incident changes. Returns how many messages were sent."""
        sent = 0
        for change in changes:
            inc = change.incident
            # Don't announce a resolve for something nobody was told about.
            if change.kind == "resolved" and inc.last_notified_at is None:
                continue
            msg = self.message(change, router_names.get(inc.router_id or -1))
            targets = self.targets(msg, now)
            if not targets:
                if self.notifiers and in_quiet_hours(now, self.quiet_window, self.tz):
                    _note(session, inc, "notify_held", "Held back: quiet hours", now)
                continue
            results = await asyncio.gather(*(n.send(msg) for n in targets), return_exceptions=True)
            delivered = []
            for n, res in zip(targets, results, strict=True):
                if isinstance(res, BaseException):
                    reason = str(res) if isinstance(res, NotifierError) else repr(res)
                    log.warning(
                        "notification failed",
                        extra={"notifier": n.name, "incident": inc.id, "error": reason},
                    )
                    _note(session, inc, "notify_failed", f"{n.name}: {reason}", now)
                else:
                    delivered.append(n.name)
            if delivered:
                sent += len(delivered)
                inc.last_notified_at = now
                _note(session, inc, "notified", f"Sent via {', '.join(delivered)}", now)
        await session.flush()
        return sent


def _note(session: AsyncSession, inc: Incident, kind: str, message: str, now: datetime) -> None:
    session.add(IncidentEvent(incident=inc, ts=now, kind=kind, message=message))
