from __future__ import annotations

from datetime import timedelta

import pytest

from micro_noc.detection.rates import (
    COUNTER_32,
    COUNTER_64,
    Rate,
    compute_rate,
    counter_delta,
    format_bps,
    utilisation_pct,
)


def test_counter_delta_simple() -> None:
    assert counter_delta(1_000, 6_000) == 5_000
    assert counter_delta(5, 5) == 0


def test_counter_delta_32bit_wrap() -> None:
    prev = COUNTER_32 - 1_000
    assert counter_delta(prev, 500) == 1_500


def test_counter_delta_64bit_wrap() -> None:
    prev = COUNTER_64 - 10
    assert counter_delta(prev, 90) == 100


def test_counter_reset_is_not_a_wrap() -> None:
    # A router reboot drops counters from a low value back to zero: skip the sample.
    assert counter_delta(123_456_789, 1_000) is None
    assert counter_delta(COUNTER_32 + 5_000_000, 1_000) is None


def test_implausible_wrap_rejected_with_speed_hint() -> None:
    prev = COUNTER_32 - 1_000_000_000  # 1 GB before the top
    # 100 Mbit/s link for 10 s can move 125 MB, not 1 GB.
    assert counter_delta(prev, 10, max_rate_bytes=12_500_000, seconds=10) is None
    assert counter_delta(COUNTER_32 - 1_000, 10, max_rate_bytes=12_500_000, seconds=10) == 1_010


def test_compute_rate_bits_per_second(t0) -> None:
    rate = compute_rate(0, 0, t0, 12_500_000, 1_250_000, t0 + timedelta(seconds=10))
    assert rate == Rate(rx_bps=10_000_000.0, tx_bps=1_000_000.0)


def test_compute_rate_needs_history(t0) -> None:
    assert compute_rate(None, None, None, 10, 10, t0) is None
    assert compute_rate(0, 0, t0, 10, 10, t0) is None  # zero interval
    assert compute_rate(0, 0, t0, 10, 10, t0 - timedelta(seconds=5)) is None  # clock went back


def test_compute_rate_skips_reset(t0) -> None:
    assert compute_rate(10_000, 10_000, t0, 5, 5, t0 + timedelta(seconds=30)) is None


def test_compute_rate_through_wrap_with_capacity(t0) -> None:
    prev = COUNTER_32 - 1_250_000
    rate = compute_rate(
        prev, 0, t0, 1_250_000, 0, t0 + timedelta(seconds=1), capacity_bps=100_000_000
    )
    assert rate is not None
    assert rate.rx_bps == pytest.approx(20_000_000)


def test_utilisation_uses_busier_direction() -> None:
    assert utilisation_pct(Rate(80e6, 20e6), 100_000_000) == 80.0
    assert utilisation_pct(Rate(10e6, 95e6), 100_000_000) == 95.0
    assert utilisation_pct(Rate(1, 1), None) is None
    assert utilisation_pct(Rate(1, 1), 0) is None


@pytest.mark.parametrize(
    ("bps", "text"),
    [
        (None, "–"),
        (512, "512 b/s"),
        (1_500, "1.5 kb/s"),
        (12_340_000, "12.3 Mb/s"),
        (2_500_000_000, "2.5 Gb/s"),
    ],
)
def test_format_bps(bps, text) -> None:
    assert format_bps(bps) == text
