"""Application settings, loaded from environment variables (prefix ``MICRONOC_``)."""

from __future__ import annotations

from datetime import time
from functools import lru_cache
from typing import Literal
from zoneinfo import ZoneInfo

from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Thresholds(BaseModel):
    """Detection thresholds. Defaults come from env and can be overridden from the admin page."""

    # Client offline: missing from the router's active lists / failing ping
    offline_grace_seconds: int = Field(90, ge=0, description="How long a client may be missing")
    offline_ping_failures: int = Field(3, ge=1, description="Consecutive 100% loss checks")

    # Client slow
    slow_latency_ms: float = Field(150.0, gt=0)
    slow_jitter_ms: float = Field(40.0, gt=0)
    slow_loss_pct: float = Field(5.0, ge=0, le=100)
    slow_consecutive: int = Field(3, ge=1, description="Consecutive bad checks before alerting")

    # Interface congestion
    congestion_util_pct: float = Field(85.0, gt=0, le=100)
    congestion_minutes: float = Field(5.0, gt=0)

    # Router health
    cpu_pct: float = Field(85.0, gt=0, le=100)
    memory_pct: float = Field(90.0, gt=0, le=100)
    temperature_c: float = Field(70.0, gt=0)
    health_consecutive: int = Field(3, ge=1)

    # Flapping sessions
    flap_count: int = Field(4, ge=2, description="Session drops inside the window")
    flap_window_minutes: float = Field(15.0, gt=0)

    # Incident lifecycle
    clear_after_cycles: int = Field(2, ge=1, description="Clean polls before auto-resolve")
    reopen_window_minutes: float = Field(10.0, ge=0)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MICRONOC_",
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
    )

    env: Literal["dev", "prod", "test"] = "dev"
    database_url: str = "postgresql+asyncpg://micronoc:micronoc@localhost:5432/micronoc"

    # Security
    secret_key: str = Field(
        "change-me-in-production", description="Signs session cookies and CSRF tokens"
    )
    encryption_keys: str = Field(
        "", description="Comma-separated Fernet keys; first one encrypts, all decrypt"
    )
    session_max_age_hours: int = 12
    cookie_secure: bool = False
    metrics_token: str = Field("", description="If set, /metrics requires this bearer token")

    # Logging
    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "json"

    # Poller
    simulator: bool = False
    simulator_seed: int = 42
    poll_interval_seconds: float = 30.0
    router_concurrency: int = 8
    router_timeout_seconds: float = 10.0
    ping_enabled: bool = True
    ping_concurrency: int = 64
    ping_count: int = 4
    ping_interval_seconds: float = 0.2
    ping_timeout_seconds: float = 1.0
    ping_privileged: bool = False
    sample_retention_days: int = 14
    poller_metrics_port: int = 9108

    # Thresholds (defaults; admin overrides stored in the database win)
    thresholds: Thresholds = Field(default_factory=Thresholds)

    # Alerts
    timezone: str = "Africa/Nairobi"
    quiet_hours: str = Field("", description="e.g. 22:00-06:00; only critical alerts go out")
    escalate_after_minutes: float = 30.0
    escalation_max_level: int = 2
    public_url: str = "http://localhost:8000"

    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_min_level: int = 0
    telegram_min_severity: Literal["info", "warning", "critical"] = "warning"

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_min_level: int = 1
    smtp_min_severity: Literal["info", "warning", "critical"] = "warning"

    webhook_url: str = ""
    webhook_secret: str = ""
    webhook_min_level: int = 0
    webhook_min_severity: Literal["info", "warning", "critical"] = "warning"

    @field_validator("quiet_hours")
    @classmethod
    def _validate_quiet_hours(cls, v: str) -> str:
        if v:
            parse_quiet_hours(v)
        return v

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    @property
    def quiet_window(self) -> tuple[time, time] | None:
        return parse_quiet_hours(self.quiet_hours) if self.quiet_hours else None

    @property
    def encryption_key_list(self) -> list[str]:
        return [k.strip() for k in self.encryption_keys.split(",") if k.strip()]


def parse_quiet_hours(value: str) -> tuple[time, time]:
    """Parse ``HH:MM-HH:MM``. The window may wrap past midnight."""
    try:
        start_s, end_s = value.split("-", 1)
        start = time.fromisoformat(start_s.strip())
        end = time.fromisoformat(end_s.strip())
    except ValueError as exc:
        raise ValueError(f"quiet hours must look like 22:00-06:00, got {value!r}") from exc
    return start, end


@lru_cache
def get_settings() -> Settings:
    return Settings()
