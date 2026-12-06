from __future__ import annotations

import pytest

from micro_noc.collectors import routeros as ros


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("45s", 45),
        ("1m5s", 65),
        ("2h3m4s", 7384),
        ("1w2d3h4m5s", 604800 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5),
        ("3d04:05:06", 3 * 86400 + 4 * 3600 + 5 * 60 + 6),
        ("00:00:09", 9),
        (120, 120),
        ("", None),
        (None, None),
        ("garbage", None),
    ],
)
def test_parse_uptime(text, seconds) -> None:
    assert ros.parse_uptime(text) == seconds


def test_parse_pair_and_suffixes() -> None:
    assert ros.parse_pair("5M/10M") == (5_000_000, 10_000_000)
    assert ros.parse_pair("512k/1.5M") == (512_000, 1_500_000)
    assert ros.parse_pair("2500000/20000000") == (2_500_000, 20_000_000)
    assert ros.parse_pair("0/0") == (None, None)  # unlimited
    assert ros.parse_pair("bogus") == (None, None)
    assert ros.parse_pair(None) == (None, None)
    assert ros.parse_bps("1G") == 1_000_000_000
    assert ros.parse_bps("x1") is None
    assert ros.parse_bps("") is None


def test_temperature_v6_and_v7() -> None:
    assert ros.parse_temperature([{"voltage": "24.1", "temperature": "41"}]) == 41.0
    assert ros.parse_temperature([{"cpu-temperature": "55"}]) == 55.0
    v7 = [
        {"name": "fan1-speed", "value": "4000", "type": "RPM"},
        {"name": "board-temperature1", "value": "38", "type": "C"},
        {"name": "cpu-temperature", "value": "52", "type": "C"},
    ]
    assert ros.parse_temperature(v7) == 52.0
    assert ros.parse_temperature([{"name": "board-temperature1", "value": "38"}]) == 38.0
    assert ros.parse_temperature([]) is None


def test_parse_resource_memory_percent() -> None:
    res = ros.parse_resource(
        {
            "cpu-load": 12,
            "free-memory": 750_000_000,
            "total-memory": 1_000_000_000,
            "uptime": "1d2h",
            "board-name": "RB4011iGS+",
            "version": "7.16.2 (stable)",
        },
        48.0,
        "likii-pop",
    )
    assert res.cpu_pct == 12
    assert res.memory_pct == 25.0
    assert res.uptime_seconds == 93600
    assert res.temperature_c == 48.0
    assert res.identity == "likii-pop"


def test_parse_interfaces() -> None:
    rows = [
        {
            "name": "ether1",
            "type": "ether",
            "running": True,
            "disabled": False,
            "rx-byte": 1000,
            "tx-byte": 2000,
            "comment": "Uplink",
        },
        {"name": "wlan1", "type": "wlan", "running": "false", "disabled": "true"},
        {"type": "ether"},  # nameless rows are dropped
    ]
    out = ros.parse_interfaces(rows)
    assert [i.name for i in out] == ["ether1", "wlan1"]
    assert out[0].rx_bytes == 1000
    assert out[0].running
    assert not out[1].running
    assert out[1].disabled
    assert out[1].rx_bytes == 0


def test_parse_ppp_active_detects_mac_caller_id() -> None:
    rows = [
        {
            "name": "wanjiku",
            "address": "10.20.0.5",
            "caller-id": "aa:bb:cc:dd:ee:ff",
            "uptime": "1h",
            "service": "pppoe",
        },
        {"name": "l2tp-user", "address": "10.20.0.6", "caller-id": "41.90.1.2"},
    ]
    out = ros.parse_ppp_active(rows)
    assert out[0].mac == "AA:BB:CC:DD:EE:FF"
    assert out[0].uptime_seconds == 3600
    assert out[1].mac is None


def test_parse_hotspot_leases_queues_arp() -> None:
    hs = ros.parse_hotspot_active(
        [{"user": "", "mac-address": "aa:bb:cc:00:00:01", "address": "10.9.0.2", "uptime": "5m"}]
    )
    assert hs[0].name == "aa:bb:cc:00:00:01"
    assert hs[0].kind == "hotspot"
    leases = ros.parse_leases(
        [
            {
                "address": "10.1.1.2",
                "mac-address": "aa:bb:cc:00:00:02",
                "host-name": "shop",
                "status": "bound",
                "dynamic": "false",
            },
            {"address": "10.1.1.3"},  # no MAC: dropped
        ]
    )
    assert len(leases) == 1
    assert not leases[0].dynamic
    q = ros.parse_queues(
        [{"name": "q1", "target": "10.1.1.2/32", "max-limit": "5M/10M", "rate": "1000/2000"}]
    )
    assert q[0].max_limit_down_bps == 10_000_000
    assert q[0].rate_down_bps == 2000
    arp = ros.parse_arp(
        [
            {"address": "10.1.1.2", "mac-address": "aa:bb:cc:00:00:02", "interface": "bridge"},
            {"address": "10.1.1.9", "interface": "bridge"},
        ]
    )
    assert arp[0].complete
    assert not arp[1].complete


async def test_unreachable_router_raises_collector_error() -> None:
    from micro_noc.collectors.base import CollectorError

    collector = ros.RouterOSCollector("127.0.0.1", "u", "p", port=1, use_ssl=False, timeout=1)
    with pytest.raises(CollectorError):
        await collector.collect()


def test_ssl_context_modes() -> None:
    import ssl

    assert ros.RouterOSCollector("h", "u", "p", use_ssl=False)._ssl_context() is None
    loose = ros.RouterOSCollector("h", "u", "p", verify_tls=False)._ssl_context()
    assert loose is not None
    assert loose.verify_mode == ssl.CERT_NONE
    strict = ros.RouterOSCollector("h", "u", "p", verify_tls=True)._ssl_context()
    assert strict is not None
    assert strict.verify_mode == ssl.CERT_REQUIRED
