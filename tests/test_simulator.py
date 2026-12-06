from __future__ import annotations

from datetime import timedelta

import pytest

from micro_noc.collectors.base import CollectorError
from micro_noc.collectors.simulator import SimulatedFleet, diurnal_activity


def test_fleet_shape(t0) -> None:
    fleet = SimulatedFleet(seed=1, start=t0)
    assert len(fleet.routers) == 5
    total = sum(len(r.clients) for r in fleet.routers.values())
    assert 180 <= total <= 220
    ips = [c.ip for r in fleet.routers.values() for c in r.clients]
    assert len(ips) == len(set(ips))


def test_counters_only_grow_and_rates_make_sense(t0) -> None:
    fleet = SimulatedFleet(seed=2, start=t0)
    first = fleet.snapshot("nyk-town-pop", t0)
    later = fleet.snapshot("nyk-town-pop", t0 + timedelta(seconds=30))
    a = {i.name: i for i in first.interfaces}
    for i in later.interfaces:
        assert i.rx_bytes >= a[i.name].rx_bytes
    uplink = later.interfaces[0]
    bps = (uplink.rx_bytes - a[uplink.name].rx_bytes) * 8 / 30
    assert 0 < bps <= fleet.routers["nyk-town-pop"].uplink_bps


def test_router_outage_raises(t0) -> None:
    fleet = SimulatedFleet(seed=3, start=t0)
    fleet.routers["likii-pop"].down_until = t0 + timedelta(minutes=2)
    with pytest.raises(CollectorError):
        fleet.snapshot("likii-pop", t0 + timedelta(seconds=10))
    assert fleet.snapshot("likii-pop", t0 + timedelta(minutes=3)).resource.identity == "likii-pop"


async def test_offline_client_fails_ping(t0) -> None:
    fleet = SimulatedFleet(seed=4, start=t0)
    c = fleet.routers["timau-pop"].clients[0]
    c.offline_until = None
    ok = await fleet.ping_many([c.ip, "192.0.2.250"])
    assert ok["192.0.2.250"].received == 0
    c.offline_from = None
    c.offline_until = c.session_started + timedelta(days=365)
    res = await fleet.ping_many([c.ip])
    assert res[c.ip].received == 0


def test_diurnal_curve_peaks_in_the_evening(t0) -> None:
    from micro_noc.collectors.simulator import EAT

    day = t0.astimezone(EAT).replace(minute=0)
    evening = diurnal_activity(day.replace(hour=21))
    night = diurnal_activity(day.replace(hour=4))
    assert evening > 0.5 > 0.2 > night


def test_history_for_backfill(t0) -> None:
    fleet = SimulatedFleet(seed=5, start=t0)
    rows = fleet.history("likii-pop", hours=1, step_seconds=300, now=t0)
    assert len(rows) == 12 * 4
    assert all(r[2] >= 0 for r in rows)
