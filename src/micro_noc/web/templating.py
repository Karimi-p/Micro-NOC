"""Jinja2 environment and display filters."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi.templating import Jinja2Templates

from micro_noc import __version__
from micro_noc.detection.rates import format_bps
from micro_noc.detection.rules import RULE_LABELS
from micro_noc.timeutil import as_utc, utcnow

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"


def ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = int((utcnow() - as_utc(dt)).total_seconds())
    if seconds < 0:
        return "just now"
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h {seconds % 3600 // 60}m ago"
    return f"{seconds // 86400}d ago"


def duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "–"
    s = int(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def since(dt: datetime | None, until: datetime | None = None) -> str:
    if dt is None:
        return "–"
    end = as_utc(until) if until else utcnow()
    return duration((end - as_utc(dt)).total_seconds())


def num(value: float | None, digits: int = 0, suffix: str = "") -> str:
    if value is None:
        return "–"
    return f"{value:.{digits}f}{suffix}"


def localtime(dt: datetime | None, fmt: str = "%d %b %H:%M") -> str:
    if dt is None:
        return "–"
    from micro_noc.config import get_settings

    return as_utc(dt).astimezone(get_settings().tz).strftime(fmt)


def make_templates() -> Jinja2Templates:
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    env = templates.env
    env.filters.update(
        bps=format_bps, ago=ago, duration=duration, since=since, num=num, localtime=localtime
    )
    globals_: dict[str, Any] = {"rule_labels": RULE_LABELS, "version": __version__}
    env.globals.update(globals_)
    return templates
