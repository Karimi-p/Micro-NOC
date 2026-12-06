"""Generic JSON webhook. WhatsApp gateways, Slack bridges or n8n can consume it.

When a secret is set, the body is signed: ``X-MicroNOC-Signature: sha256=<hex hmac>``.
"""

from __future__ import annotations

import hashlib
import hmac
import json

import httpx

from micro_noc.alerts.base import AlertMessage, NotifierError
from micro_noc.models import Severity


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class WebhookNotifier:
    name = "webhook"

    def __init__(
        self,
        url: str,
        *,
        secret: str = "",
        min_level: int = 0,
        min_severity: Severity = Severity.warning,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.url = url
        self.secret = secret
        self.min_level = min_level
        self.min_severity = min_severity
        self._client = client

    async def send(self, msg: AlertMessage) -> None:
        body = json.dumps(msg.as_dict(), separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "micro-noc"}
        if self.secret:
            headers["X-MicroNOC-Signature"] = sign(body, self.secret)
        client = self._client or httpx.AsyncClient(timeout=10)
        try:
            resp = await client.post(self.url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise NotifierError(f"webhook: {exc.__class__.__name__}") from exc
        finally:
            if self._client is None:
                await client.aclose()
        if resp.status_code >= 300:
            raise NotifierError(f"webhook: HTTP {resp.status_code}")
