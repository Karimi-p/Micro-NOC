"""Notifier interface and the message passed to every notifier."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from micro_noc.models import Severity

KIND_TITLES = {
    "opened": "New incident",
    "reopened": "Incident re-opened",
    "severity_raised": "Incident got worse",
    "escalated": "Escalated: not acknowledged",
    "resolved": "Resolved",
    "test": "Test alert",
}


@dataclass(slots=True)
class AlertMessage:
    kind: str
    incident_id: int
    rule: str
    rule_label: str
    severity: Severity
    status: str
    router: str | None
    subject: str
    summary: str
    opened_at: datetime
    escalation_level: int
    url: str

    @property
    def title(self) -> str:
        return KIND_TITLES.get(self.kind, self.kind)

    def as_text(self) -> str:
        where = f" on {self.router}" if self.router else ""
        lines = [
            f"[{self.severity.upper()}] {self.title}: {self.rule_label}{where}",
            self.summary,
            f"Incident #{self.incident_id}, opened {self.opened_at:%Y-%m-%d %H:%M} UTC",
            self.url,
        ]
        return "\n".join(lines)

    def as_dict(self) -> dict[str, Any]:
        return {
            "event": self.kind,
            "incident_id": self.incident_id,
            "rule": self.rule,
            "rule_label": self.rule_label,
            "severity": str(self.severity),
            "status": self.status,
            "router": self.router,
            "subject": self.subject,
            "summary": self.summary,
            "opened_at": self.opened_at.isoformat(),
            "escalation_level": self.escalation_level,
            "url": self.url,
            "text": self.as_text(),
        }


class Notifier(Protocol):
    name: str
    min_level: int
    min_severity: Severity

    async def send(self, msg: AlertMessage) -> None: ...


class NotifierError(Exception):
    pass
