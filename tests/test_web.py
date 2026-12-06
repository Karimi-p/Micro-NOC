from __future__ import annotations

import re
from collections.abc import AsyncIterator

import httpx
import pytest
from sqlalchemy import select

from micro_noc.collectors.simulator import SimulatedFleet
from micro_noc.models import ApiToken, Incident, IncidentStatus, Role, Router, Severity, User
from micro_noc.poller.bootstrap import ensure_simulated_routers
from micro_noc.security import SecretBox, generate_api_token, hash_password
from micro_noc.web.app import create_app
from micro_noc.web.auth import login_throttle

PASSWORD = "a-long-password-1"


@pytest.fixture
async def app_client(db) -> AsyncIterator[httpx.AsyncClient]:
    async with db.session() as s:
        for name, role in (("admin", Role.admin), ("eng", Role.engineer), ("view", Role.viewer)):
            s.add(User(username=name, role=role, password_hash=hash_password(PASSWORD)))
        await s.commit()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://noc.test") as client:
        yield client
    login_throttle._fails.clear()


async def token_for(db, username: str) -> str:
    async with db.session() as s:
        user = (await s.scalars(select(User).where(User.username == username))).one()
        token, prefix, digest = generate_api_token()
        s.add(ApiToken(user_id=user.id, name="t", prefix=prefix, token_hash=digest))
        await s.commit()
    return token


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "no csrf token in page"
    return m.group(1)


async def login(client: httpx.AsyncClient, username: str = "admin") -> str:
    page = await client.get("/login")
    csrf = csrf_from(page.text)
    resp = await client.post(
        "/login", data={"username": username, "password": PASSWORD, "csrf_token": csrf, "next": "/"}
    )
    assert resp.status_code == 303, resp.text
    home = await client.get("/")
    return csrf_from(home.text)


async def seed_fleet(db) -> None:
    async with db.session() as s:
        await ensure_simulated_routers(s, SimulatedFleet(seed=1), history_hours=0.2)
        r = (await s.scalars(select(Router))).first()
        assert r is not None
        s.add(
            Incident(
                rule="client_offline",
                severity=Severity.warning,
                dedup_key="k1",
                router_id=r.id,
                subject_type="client",
                subject_id=None,
                subject_label="wanjiku",
                summary="wanjiku is offline",
                details={},
            )
        )
        await s.commit()


async def test_health_endpoints(app_client) -> None:
    assert (await app_client.get("/healthz")).json()["status"] == "ok"
    assert (await app_client.get("/readyz")).status_code == 200


async def test_pages_require_login(app_client) -> None:
    resp = await app_client.get("/incidents")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login?next=/incidents"
    htmx = await app_client.get("/", headers={"HX-Request": "true"})
    assert htmx.headers.get("HX-Redirect") == "/login"


async def test_login_rejects_bad_password_and_csrf(app_client) -> None:
    page = await app_client.get("/login")
    csrf = csrf_from(page.text)
    bad = await app_client.post(
        "/login", data={"username": "admin", "password": "nope", "csrf_token": csrf}
    )
    assert bad.status_code == 401
    assert "Wrong username or password" in bad.text
    no_csrf = await app_client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert no_csrf.status_code == 403


async def test_login_throttle(app_client) -> None:
    csrf = csrf_from((await app_client.get("/login")).text)
    for _ in range(8):
        await app_client.post(
            "/login", data={"username": "eng", "password": "x", "csrf_token": csrf}
        )
    blocked = await app_client.post(
        "/login", data={"username": "eng", "password": PASSWORD, "csrf_token": csrf}
    )
    assert blocked.status_code == 429


async def test_open_redirect_blocked(app_client) -> None:
    csrf = csrf_from((await app_client.get("/login")).text)
    resp = await app_client.post(
        "/login",
        data={
            "username": "admin",
            "password": PASSWORD,
            "csrf_token": csrf,
            "next": "//evil.example",
        },
    )
    assert resp.headers["location"] == "/"


async def test_dashboard_pages_render(app_client, db) -> None:
    await seed_fleet(db)
    await login(app_client)
    home = await app_client.get("/")
    assert home.status_code == 200
    assert "Every client, by router" in home.text
    assert "Simulator" in home.text  # clearly labelled
    assert "wanjiku is offline" in home.text
    async with db.session() as s:
        r = (await s.scalars(select(Router))).first()
        assert r is not None
        iface_id = r.id
        inc = (await s.scalars(select(Incident))).one()
    for url in (
        "/routers",
        f"/routers/{r.id}",
        "/clients",
        "/clients?q=wan&status=offline",
        "/incidents",
        "/incidents?status=resolved&severity=critical",
        f"/incidents/{inc.id}",
        "/admin",
        f"/interfaces/{iface_id}",
    ):
        resp = await app_client.get(url)
        assert resp.status_code == 200, url
    partial = await app_client.get(
        "/clients?q=a", headers={"HX-Request": "true", "HX-Target": "client-rows"}
    )
    assert partial.status_code == 200
    assert "<html" not in partial.text
    assert (await app_client.get("/routers/9999")).status_code == 404


async def test_security_headers(app_client) -> None:
    resp = await app_client.get("/login")
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert resp.headers["x-frame-options"] == "DENY"


async def test_viewer_cannot_open_admin_or_ack(app_client, db) -> None:
    await seed_fleet(db)
    csrf = await login(app_client, "view")
    assert (await app_client.get("/admin")).status_code == 403
    async with db.session() as s:
        inc = (await s.scalars(select(Incident))).one()
    resp = await app_client.post(f"/incidents/{inc.id}/ack", data={"csrf_token": csrf})
    assert resp.status_code == 403


async def test_engineer_acknowledges_from_dashboard(app_client, db) -> None:
    await seed_fleet(db)
    csrf = await login(app_client, "eng")
    async with db.session() as s:
        inc = (await s.scalars(select(Incident))).one()
    resp = await app_client.post(
        f"/incidents/{inc.id}/ack", data={"csrf_token": csrf, "note": "calling her"}
    )
    assert resp.status_code == 303
    resp = await app_client.post(
        f"/incidents/{inc.id}/note", data={"csrf_token": csrf, "note": "fibre cut"}
    )
    assert resp.status_code == 303
    resp = await app_client.post(
        f"/incidents/{inc.id}/resolve", data={"csrf_token": csrf}, headers={"HX-Request": "true"}
    )
    assert resp.status_code == 204
    detail = await app_client.get(f"/incidents/{inc.id}")
    assert "calling her" in detail.text
    assert "fibre cut" in detail.text
    async with db.session() as s:
        inc = await s.get(Incident, inc.id)
        assert inc is not None
        assert inc.status == IncidentStatus.resolved
        assert inc.resolved_by == "eng"


async def test_admin_adds_router_with_encrypted_password(app_client, db) -> None:
    csrf = await login(app_client)
    resp = await app_client.post(
        "/routers",
        data={
            "csrf_token": csrf,
            "name": "nyk-lab",
            "host": "10.9.9.1",
            "username": "micronoc",
            "password": "router-secret",
            "port": "8729",
            "use_ssl": "true",
        },
    )
    assert resp.status_code == 303
    async with db.session() as s:
        r = (await s.scalars(select(Router).where(Router.name == "nyk-lab"))).one()
        assert "router-secret" not in r.password_enc
        from micro_noc.config import get_settings

        assert (
            SecretBox(get_settings().encryption_key_list).decrypt(r.password_enc) == "router-secret"
        )
        rid = r.id
    dup = await app_client.post(
        "/routers",
        data={"csrf_token": csrf, "name": "nyk-lab", "host": "x", "username": "u", "password": "p"},
    )
    assert dup.status_code == 409
    test = await app_client.post(f"/routers/{rid}/test", data={"csrf_token": csrf})
    assert "Connection failed" in test.text
    assert (
        await app_client.post(f"/routers/{rid}/toggle", data={"csrf_token": csrf})
    ).status_code == 303
    assert (
        await app_client.post(f"/routers/{rid}/delete", data={"csrf_token": csrf})
    ).status_code == 303


async def test_admin_users_tokens_thresholds(app_client, db) -> None:
    csrf = await login(app_client)
    resp = await app_client.post(
        "/admin/users",
        data={
            "csrf_token": csrf,
            "username": "wairimu",
            "password": "0123456789ab",
            "role": "engineer",
        },
    )
    assert resp.status_code == 303
    resp = await app_client.post(
        "/admin/tokens", data={"csrf_token": csrf, "name": "grafana", "owner_id": "1"}
    )
    assert "mnoc_" in resp.text
    resp = await app_client.post(
        "/admin/thresholds", data={"csrf_token": csrf, "slow_latency_ms": "200"}
    )
    assert resp.status_code == 303
    bad = await app_client.post("/admin/thresholds", data={"csrf_token": csrf, "cpu_pct": "500"})
    assert bad.status_code == 400
    api = await app_client.get("/api/v1/settings/thresholds")
    assert api.json()["slow_latency_ms"] == 200
    # Cannot lock yourself out
    async with db.session() as s:
        me = (await s.scalars(select(User).where(User.username == "admin"))).one()
    resp = await app_client.post(
        f"/admin/users/{me.id}", data={"csrf_token": csrf, "role": "viewer"}
    )
    assert resp.status_code == 400


async def test_capacity_update_from_dashboard(app_client, db) -> None:
    await seed_fleet(db)
    csrf = await login(app_client, "eng")
    resp = await app_client.post(
        "/interfaces/1", data={"csrf_token": csrf, "capacity_mbps": "250", "monitored": "true"}
    )
    assert resp.status_code == 303
    api = await app_client.get("/api/v1/routers/1/interfaces")
    caps = {i["id"]: i["capacity_bps"] for i in api.json()}
    assert caps[1] == 250_000_000
    bad = await app_client.post("/interfaces/1", data={"csrf_token": csrf, "capacity_mbps": "lots"})
    assert bad.status_code == 400


# --- REST API --------------------------------------------------------------


async def test_api_requires_token(app_client) -> None:
    assert (await app_client.get("/api/v1/routers")).status_code == 401
    resp = await app_client.get("/api/v1/routers", headers={"Authorization": "Bearer mnoc_bogus"})
    assert resp.status_code == 401


async def test_api_read_and_incident_actions(app_client, db) -> None:
    await seed_fleet(db)
    viewer = {"Authorization": f"Bearer {await token_for(db, 'view')}"}
    eng = {"Authorization": f"Bearer {await token_for(db, 'eng')}"}
    summary = (await app_client.get("/api/v1/summary", headers=viewer)).json()
    assert summary["routers_total"] == 5
    assert summary["simulated"] is True
    assert summary["incidents_open"] == 1
    routers = (await app_client.get("/api/v1/routers", headers=viewer)).json()
    assert "password_enc" not in routers[0]
    rid = routers[0]["id"]
    ifaces = (await app_client.get(f"/api/v1/routers/{rid}/interfaces", headers=viewer)).json()
    series = (
        await app_client.get(f"/api/v1/interfaces/{ifaces[0]['id']}/series?hours=1", headers=viewer)
    ).json()
    assert len(series["t"]) == len(series["series"]["rx_bps"])
    health = (await app_client.get(f"/api/v1/routers/{rid}/health", headers=viewer)).json()
    assert "cpu_pct" in health["series"]
    assert (
        await app_client.get("/api/v1/clients?status=offline", headers=viewer)
    ).status_code == 200
    assert (await app_client.get("/api/v1/clients?status=bogus", headers=viewer)).status_code == 422

    incs = (await app_client.get("/api/v1/incidents", headers=viewer)).json()
    iid = incs[0]["id"]
    assert (
        await app_client.post(f"/api/v1/incidents/{iid}/ack", headers=viewer)
    ).status_code == 403
    acked = await app_client.post(
        f"/api/v1/incidents/{iid}/ack", headers=eng, json={"note": "looking"}
    )
    assert acked.status_code == 200
    assert acked.json()["status"] == "acknowledged"
    assert [e["kind"] for e in acked.json()["events"]] == ["acknowledged"]
    again = await app_client.post(f"/api/v1/incidents/{iid}/ack", headers=eng)
    assert again.status_code == 409
    done = await app_client.post(f"/api/v1/incidents/{iid}/resolve", headers=eng)
    assert done.json()["status"] == "resolved"
    assert (await app_client.get("/api/v1/incidents/999", headers=viewer)).status_code == 404


async def test_api_router_crud_admin_only(app_client, db) -> None:
    admin = {"Authorization": f"Bearer {await token_for(db, 'admin')}"}
    eng = {"Authorization": f"Bearer {await token_for(db, 'eng')}"}
    body = {"name": "timau-lab", "host": "10.1.1.1", "username": "ro", "password": "pw"}
    assert (await app_client.post("/api/v1/routers", headers=eng, json=body)).status_code == 403
    created = await app_client.post("/api/v1/routers", headers=admin, json=body)
    assert created.status_code == 201
    rid = created.json()["id"]
    assert (await app_client.post("/api/v1/routers", headers=admin, json=body)).status_code == 409
    upd = await app_client.patch(
        f"/api/v1/routers/{rid}", headers=admin, json={"site": "Timau", "password": "new"}
    )
    assert upd.json()["site"] == "Timau"
    assert (await app_client.delete(f"/api/v1/routers/{rid}", headers=admin)).status_code == 204
    bad = await app_client.put("/api/v1/settings/thresholds", headers=eng, json={})
    assert bad.status_code == 403
    ok = await app_client.put("/api/v1/settings/thresholds", headers=admin, json={"cpu_pct": 75})
    assert ok.json()["cpu_pct"] == 75


async def test_session_api_mutation_needs_csrf_header(app_client, db) -> None:
    await seed_fleet(db)
    csrf = await login(app_client, "eng")
    incs = (await app_client.get("/api/v1/incidents")).json()
    iid = incs[0]["id"]
    assert (await app_client.post(f"/api/v1/incidents/{iid}/ack")).status_code == 403
    ok = await app_client.post(f"/api/v1/incidents/{iid}/ack", headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200


async def test_metrics(app_client, db) -> None:
    await seed_fleet(db)
    text = (await app_client.get("/metrics")).text
    assert "micronoc_router_up" in text
    assert 'micronoc_incidents_active{severity="warning"} 1.0' in text
    assert "micronoc_http_requests_total" in text


async def test_metrics_token(app_client, monkeypatch) -> None:
    from micro_noc.config import get_settings

    monkeypatch.setenv("MICRONOC_METRICS_TOKEN", "scrape-me")
    get_settings.cache_clear()
    assert (await app_client.get("/metrics")).status_code == 401
    ok = await app_client.get("/metrics", headers={"Authorization": "Bearer scrape-me"})
    assert ok.status_code == 200


async def test_logout(app_client) -> None:
    csrf = await login(app_client)
    resp = await app_client.post("/logout", data={"csrf_token": csrf})
    assert resp.status_code == 303
    assert (await app_client.get("/")).status_code == 303
