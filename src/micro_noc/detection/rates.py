"""Counter-to-rate maths for interface byte counters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

COUNTER_32 = 2**32
COUNTER_64 = 2**64


@dataclass(frozen=True, slots=True)
class Rate:
    rx_bps: float
    tx_bps: float


def counter_delta(
    prev: int, curr: int, *, max_rate_bytes: float | None = None, seconds: float | None = None
) -> int | None:
    """Bytes transferred between two counter readings.

    Handles wrap of 32-bit and 64-bit counters. A drop that is not explainable by a wrap
    (router reboot, ``/interface reset-counters``) returns ``None`` so the sample is skipped
    instead of producing a huge fake spike.
    """
    if curr >= prev:
        return curr - prev
    for width in (COUNTER_32, COUNTER_64):
        # Only a counter that was in the upper half of its range can plausibly have wrapped;
        # anything else is a reset.
        if not width // 2 <= prev < width:
            continue
        wrapped = width - prev + curr
        too_fast = (
            max_rate_bytes is not None
            and seconds is not None
            and wrapped > max_rate_bytes * seconds
        )
        return None if too_fast else wrapped
    return None


def compute_rate(
    prev_rx: int | None,
    prev_tx: int | None,
    prev_ts: datetime | None,
    rx: int,
    tx: int,
    ts: datetime,
    *,
    capacity_bps: int | None = None,
) -> Rate | None:
    """Bits per second between two samples, or ``None`` if it cannot be computed."""
    if prev_rx is None or prev_tx is None or prev_ts is None:
        return None
    seconds = (ts - prev_ts).total_seconds()
    if seconds <= 0:
        return None
    # Allow up to 10x the configured capacity before rejecting a wrap as implausible.
    max_bytes = capacity_bps * 10 / 8 if capacity_bps else None
    d_rx = counter_delta(prev_rx, rx, max_rate_bytes=max_bytes, seconds=seconds)
    d_tx = counter_delta(prev_tx, tx, max_rate_bytes=max_bytes, seconds=seconds)
    if d_rx is None or d_tx is None:
        return None
    return Rate(rx_bps=d_rx * 8 / seconds, tx_bps=d_tx * 8 / seconds)


def utilisation_pct(rate: Rate, capacity_bps: int | None) -> float | None:
    """Utilisation of the busier direction as a percentage of capacity (full duplex)."""
    if not capacity_bps or capacity_bps <= 0:
        return None
    return round(100.0 * max(rate.rx_bps, rate.tx_bps) / capacity_bps, 2)


def format_bps(bps: float | None) -> str:
    if bps is None:
        return "–"
    for unit, div in (("Gb/s", 1e9), ("Mb/s", 1e6), ("kb/s", 1e3)):
        if abs(bps) >= div:
            return f"{bps / div:.1f} {unit}"
    return f"{bps:.0f} b/s"
