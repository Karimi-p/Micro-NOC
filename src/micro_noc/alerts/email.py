"""SMTP email notifier."""

from __future__ import annotations

from email.message import EmailMessage

import aiosmtplib

from micro_noc.alerts.base import AlertMessage, NotifierError
from micro_noc.models import Severity


class EmailNotifier:
    name = "email"

    def __init__(
        self,
        *,
        host: str,
        port: int,
        sender: str,
        recipients: list[str],
        username: str = "",
        password: str = "",
        starttls: bool = True,
        min_level: int = 1,
        min_severity: Severity = Severity.warning,
    ) -> None:
        self.host = host
        self.port = port
        self.sender = sender
        self.recipients = recipients
        self.username = username
        self.password = password
        self.starttls = starttls
        self.min_level = min_level
        self.min_severity = min_severity

    def build(self, msg: AlertMessage) -> EmailMessage:
        email = EmailMessage()
        where = f" on {msg.router}" if msg.router else ""
        email["Subject"] = f"[Micro-NOC {msg.severity}] {msg.title}: {msg.rule_label}{where}"
        email["From"] = self.sender
        email["To"] = ", ".join(self.recipients)
        email.set_content(msg.as_text())
        return email

    async def send(self, msg: AlertMessage) -> None:
        try:
            await aiosmtplib.send(
                self.build(msg),
                hostname=self.host,
                port=self.port,
                username=self.username or None,
                password=self.password or None,
                start_tls=self.starttls,
                timeout=15,
            )
        except (aiosmtplib.SMTPException, OSError) as exc:
            raise NotifierError(f"email: {exc}") from exc
