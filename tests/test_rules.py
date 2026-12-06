from __future__ import annotations

from datetime import timedelta

from micro_noc.collectors.base import PingResult
from micro_noc.config import Thresholds
from micro_noc.detection import rules
from micro_noc.detection.rules import ClientView, HealthSample
from micro_noc.models import Severity


def ping(received: int = 4, rtt: float | None = 10.0, jitter: float | None = 2.0) -> PingResult:
    return PingResult(
        "10.0.0.2", 4, received, rtt if received else None, jitter if received > 1 else None
    )


def view(t0, **kw) -> ClientView:
    base = {
        "id": 1,
        "router_id": 7,
        "label": "wanjiku.m1",
        "present": True,
        "last_seen_at": t0,
        "ping_fail_streak": 0,
        "slow_streak": 0,
    }
    base.update(kw)
    return ClientView(**base)


# --- ping maths ------------------------------------------------------------


def test_loss_pct() -> None:
    assert ping(4).loss_pct == 0
    assert ping(3).loss_pct == 25
    assert ping(0).loss_pct == 100
    assert PingResult("x", 0, 0, None, None).loss_pct == 100


def test_slow_sample(th: Thresholds) -> None:
    assert not rules.is_slow_sample(ping(), th)
    assert rules.is_slow_sample(ping(rtt=th.slow_latency_ms + 1), th)
    assert rules.is_slow_sample(ping(jitter=th.slow_jitter_ms + 1), th)
    assert rules.is_slow_sample(ping(received=3), th)  # 25% loss
    assert not rules.is_slow_sample(ping(received=0), th)  # that is offline, not slow


def test_update_streaks(th: Thresholds) -> None:
    assert rules.update_streaks(0, 0, ping(received=0), th) == (1, 0)
    assert rules.update_streaks(2, 0, ping(received=0), th) == (3, 0)
    assert rules.update_streaks(3, 0, ping(), th) == (0, 0)
    assert rules.update_streaks(0, 1, ping(rtt=500), th) == (0, 2)
    assert rules.update_streaks(0, 2, ping(), th) == (0, 0)
    assert rules.update_streaks(2, 1, None, th) == (2, 1)  # not pinged: unchanged


# --- offline ---------------------------------------------------------------


def test_offline_after_grace_period(th, t0) -> None:
    c = view(t0, present=False, last_seen_at=t0)
    assert not rules.client_is_offline(c, th, t0 + timedelta(seconds=th.offline_grace_seconds - 1))
    assert rules.client_is_offline(c, th, t0 + timedelta(seconds=th.offline_grace_seconds))


def test_offline_by_ping_failures(th, t0) -> None:
    c = view(t0, ping_fail_streak=th.offline_ping_failures)
    found = rules.client_findings(c, th, t0)
    assert [f.rule for f in found] == [rules.CLIENT_OFFLINE]
    assert "no ping reply" in found[0].summary
    assert found[0].dedup_key == "client_offline:client:1"


def test_never_seen_client_is_not_offline(th, t0) -> None:
    c = view(t0, present=False, last_seen_at=None, ping_fail_streak=10)
    assert rules.client_findings(c, th, t0 + timedelta(hours=1)) == []


def test_unmonitored_client_is_ignored(th, t0) -> None:
    c = view(t0, present=False, monitored=False)
    assert rules.client_findings(c, th, t0 + timedelta(hours=1)) == []


def test_missing_reason_in_summary(th, t0) -> None:
    c = view(t0, present=False)
    (f,) = rules.client_findings(c, th, t0 + timedelta(minutes=5))
    assert "session missing" in f.summary
    assert f.severity == Severity.warning


# --- slow ------------------------------------------------------------------


def test_slow_needs_consecutive_checks(th, t0) -> None:
    c = view(t0, slow_streak=th.slow_consecutive - 1, rtt_ms=400)
    assert rules.client_findings(c, th, t0) == []
    c.slow_streak = th.slow_consecutive
    (f,) = rules.client_findings(c, th, t0)
    assert f.rule == rules.CLIENT_SLOW
    assert "latency 400 ms" in f.summary


def test_slow_summary_lists_every_breach(th, t0) -> None:
    c = view(t0, slow_streak=5, rtt_ms=300, jitter_ms=90, loss_pct=50)
    (f,) = rules.client_findings(c, th, t0)
    assert f.summary.endswith("latency 300 ms, jitter 90 ms, loss 50%")


def test_offline_wins_over_slow(th, t0) -> None:
    c = view(t0, slow_streak=5, ping_fail_streak=5, rtt_ms=300)
    assert [f.rule for f in rules.client_findings(c, th, t0)] == [rules.CLIENT_OFFLINE]


# --- mass collapse ---------------------------------------------------------


def _offline(i: int) -> rules.Finding:
    return rules.Finding(
        rules.CLIENT_OFFLINE,
        Severity.warning,
        f"client_offline:client:{i}",
        7,
        "client",
        i,
        f"c{i:02d}",
        "offline",
    )


def _slow(i: int) -> rules.Finding:
    return rules.Finding(
        rules.CLIENT_SLOW,
        Severity.warning,
        f"client_slow:client:{i}",
        7,
        "client",
        i,
        f"s{i:02d}",
        "slow",
    )


def test_mass_offline_collapses_into_one_critical() -> None:
    findings = [_offline(i) for i in range(12)]
    out = rules.collapse_mass(findings, router_id=7, router_label="likii-pop", total_clients=40)
    assert len(out) == 1
    assert out[0].rule == rules.CLIENTS_OFFLINE_MASS
    assert out[0].severity == Severity.critical
    assert out[0].details["count"] == 12
    assert out[0].summary == "12 of 40 clients offline on likii-pop"


def test_few_offline_stay_separate() -> None:
    findings = [_offline(i) for i in range(5)]
    out = rules.collapse_mass(findings, router_id=7, router_label="r", total_clients=10)
    assert out == findings
    # Enough clients, but under 25% of a big router
    findings = [_offline(i) for i in range(9)]
    out = rules.collapse_mass(findings, router_id=7, router_label="r", total_clients=100)
    assert len(out) == 9


def test_mass_slow_keeps_other_findings() -> None:
    findings = [_slow(i) for i in range(10)] + [_offline(99)]
    out = rules.collapse_mass(findings, router_id=7, router_label="r", total_clients=20)
    assert {f.rule for f in out} == {rules.CLIENT_OFFLINE, rules.CLIENTS_SLOW_MASS}


# --- flapping --------------------------------------------------------------


def test_flapping_counts_drops_in_window(th, t0) -> None:
    drops = [t0 - timedelta(minutes=m) for m in (1, 3, 5, 7)]
    f = rules.flapping_finding(
        client_id=3, router_id=7, label="otieno", down_events=drops, th=th, now=t0
    )
    assert f is not None
    assert f.rule == rules.SESSION_FLAPPING
    assert "4 times" in f.summary


def test_old_drops_do_not_count(th, t0) -> None:
    drops = [t0 - timedelta(minutes=m) for m in (1, 3, 40, 50)]
    assert (
        rules.flapping_finding(
            client_id=3, router_id=7, label="x", down_events=drops, th=th, now=t0
        )
        is None
    )


# --- congestion ------------------------------------------------------------


def series(t0, values, step=30):
    n = len(values)
    return [(t0 - timedelta(seconds=step * (n - 1 - i)), v) for i, v in enumerate(values)]


def test_sustained_over_requires_full_window(t0) -> None:
    # 5 minutes at 30 s spacing = 11 samples spanning 300 s
    ok, span = rules.sustained_over(series(t0, [90.0] * 11), 85, 5)
    assert ok
    assert span == 300
    ok, _ = rules.sustained_over(series(t0, [90.0] * 8), 85, 5)  # only 210 s
    assert not ok


def test_one_dip_restarts_the_run(t0) -> None:
    vals = [90.0] * 6 + [60.0] + [90.0] * 6
    ok, span = rules.sustained_over(series(t0, vals), 85, 5)
    assert not ok
    assert span == 150


def test_missing_value_breaks_the_run(t0) -> None:
    vals = [90.0] * 6 + [None] + [90.0] * 4
    assert not rules.sustained_over(series(t0, vals), 85, 5)[0]


def test_sustained_over_handles_unsorted_and_empty(t0) -> None:
    assert rules.sustained_over([], 85, 5) == (False, 0.0)
    data = list(reversed(series(t0, [95.0] * 11)))
    assert rules.sustained_over(data, 85, 5)[0]
    assert rules.sustained_over(series(t0, [50.0, 95.0]), 85, 5) == (False, 0.0)


def test_congestion_finding_severity(th, t0) -> None:
    warn = rules.congestion_finding(
        interface_id=4,
        router_id=7,
        label="likii ether1",
        capacity_bps=100_000_000,
        samples=series(t0, [90.0] * 11),
        th=th,
    )
    assert warn is not None
    assert warn.severity == Severity.warning
    assert "above 85% for 5 min (now 90%)" in warn.summary
    crit = rules.congestion_finding(
        interface_id=4,
        router_id=7,
        label="x",
        capacity_bps=100_000_000,
        samples=series(t0, [99.0] * 11),
        th=th,
    )
    assert crit is not None
    assert crit.severity == Severity.critical


def test_no_capacity_no_congestion(th, t0) -> None:
    assert (
        rules.congestion_finding(
            interface_id=4,
            router_id=7,
            label="x",
            capacity_bps=None,
            samples=series(t0, [99.0] * 20),
            th=th,
        )
        is None
    )


def test_custom_congestion_threshold(t0) -> None:
    th = Thresholds(congestion_util_pct=70, congestion_minutes=2)
    f = rules.congestion_finding(
        interface_id=1,
        router_id=1,
        label="x",
        capacity_bps=1,
        samples=series(t0, [75.0] * 5),
        th=th,
    )
    assert f is not None


# --- routers ---------------------------------------------------------------


def test_router_down_needs_two_failures() -> None:
    assert rules.router_down_finding(router_id=1, label="r", failures=1, error="timeout") is None
    f = rules.router_down_finding(router_id=1, label="r", failures=2, error="timeout")
    assert f is not None
    assert f.severity == Severity.critical
    assert f.details["error"] == "timeout"


def hs(t0, i, cpu=10.0, mem=30.0, temp=45.0) -> HealthSample:
    return HealthSample(t0 + timedelta(seconds=30 * i), cpu, mem, temp)


def test_cpu_must_stay_high(th, t0) -> None:
    samples = [hs(t0, 0, cpu=95), hs(t0, 1, cpu=40), hs(t0, 2, cpu=95), hs(t0, 3, cpu=96)]
    assert rules.router_health_findings(router_id=1, label="r", samples=samples, th=th) == []
    samples.append(hs(t0, 4, cpu=97))
    (f,) = rules.router_health_findings(router_id=1, label="r", samples=samples, th=th)
    assert f.rule == rules.ROUTER_CPU
    assert f.summary == "r CPU at 97%"


def test_memory_and_temperature(th, t0) -> None:
    samples = [hs(t0, i, mem=95, temp=th.temperature_c + 12) for i in range(3)]
    found = {
        f.rule: f
        for f in rules.router_health_findings(router_id=1, label="r", samples=samples, th=th)
    }
    assert set(found) == {rules.ROUTER_MEMORY, rules.ROUTER_TEMPERATURE}
    assert found[rules.ROUTER_TEMPERATURE].severity == Severity.critical


def test_missing_temperature_never_alerts(th, t0) -> None:
    samples = [hs(t0, i, temp=None) for i in range(5)]  # type: ignore[arg-type]
    assert rules.router_health_findings(router_id=1, label="r", samples=samples, th=th) == []


def test_not_enough_health_samples(th, t0) -> None:
    samples = [hs(t0, 0, cpu=99)]
    assert rules.router_health_findings(router_id=1, label="r", samples=samples, th=th) == []


def test_slow_clients_fold_into_congestion(th, t0) -> None:
    cong = rules.congestion_finding(
        interface_id=4,
        router_id=7,
        label="likii ether1",
        capacity_bps=100_000_000,
        samples=series(t0, [95.0] * 11),
        th=th,
    )
    assert cong is not None
    out = rules.fold_slow_into_congestion([cong, _slow(1), _slow(2), _offline(3)])
    assert [f.rule for f in out] == [rules.CONGESTION, rules.CLIENT_OFFLINE]
    assert out[0].details["slow_clients"] == ["s01", "s02"]
    # Without congestion, nothing changes
    plain = [_slow(1), _offline(3)]
    assert rules.fold_slow_into_congestion(plain) == plain
