"""Telegram bot notifier (Bot API sendMessage)."""

from __future__ import annotations

import html

import httpx

from micro_noc.alerts.base import AlertMessage, NotifierError
from micro_noc.models import Severity

_ICON = {"critical": "\U0001f534", "warning": "\U0001f7e0", "info": "\U0001f535"}


class TelegramNotifier:
    name = "telegram"

    def __init__(
        self,
        token: str,
        chat_id: str,
        *,
        min_level: int = 0,
        min_severity: Severity = Severity.warning,
        client: httpx.AsyncClient | None = None,
        api_base: str = "https://api.telegram.org",
    ) -> None:
        self._url = f"{api_base}/bot{token}/sendMessage"
        self.chat_id = chat_id
        self.min_level = min_level
        self.min_severity = min_severity
        self._client = client

    @staticmethod
    def render(msg: AlertMessage) -> str:
        icon = "✅" if msg.kind == "resolved" else _ICON.get(str(msg.severity), "")
        where = f" on <b>{html.escape(msg.router)}</b>" if msg.router else ""
        return (
            f"{icon} <b>{html.escape(msg.title)}</b>: {html.escape(msg.rule_label)}{where}\n"
            f"{html.escape(msg.summary)}\n"
            f'<a href="{html.escape(msg.url)}">Incident #{msg.incident_id}</a>'
        )

    async def send(self, msg: AlertMessage) -> None:
        payload = {
            "chat_id": self.chat_id,
            "text": self.render(msg),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        client = self._client or httpx.AsyncClient(timeout=10)
        try:
            resp = await client.post(self._url, json=payload)
        except httpx.HTTPError as exc:
            raise NotifierError(f"telegram: {exc.__class__.__name__}") from exc
        finally:
            if self._client is None:
                await client.aclose()
        if resp.status_code != 200:
            # Never log the URL: it contains the bot token.
            raise NotifierError(f"telegram: HTTP {resp.status_code}: {resp.text[:200]}")
