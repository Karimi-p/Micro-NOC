# Micro-NOC

Micro-NOC monitors MikroTik networks, flags offline or slow clients, and detects interface congestion. Built with FastAPI and PostgreSQL, it helps network teams fix issues before customers notice.

It is made for small ISPs and WISPs running RouterOS: a few core and POP routers, a few hundred PPPoE, hotspot and DHCP subscribers, and a NOC team that wants one screen and a Telegram message when something breaks.

![Overview](docs/screenshots/overview-desktop.png)

## What it does

- **Polls MikroTik routers** over the RouterOS API (API-SSL on 8729 by default) with a read-only account: interfaces and byte counters, PPPoE and hotspot sessions, DHCP leases, simple queues, ARP, CPU, memory, uptime and temperature.
- **Pings every connected client** (latency, jitter, loss) with a concurrency limit, so 500 clients don't flood the poller.
- **Detects problems** with thresholds you can change from the Settings page:
  - client offline: was connected, now missing for longer than a grace period, or no ping reply for N checks
  - client slow: latency, jitter or loss over threshold for N checks in a row
  - interface congestion: utilisation over X% of the configured capacity for N minutes
  - router health: CPU, memory or temperature over threshold for N polls; router not answering the API
  - flapping sessions: N drops inside a time window (including reconnects that happen between two polls)
- **Keeps the noise down.** One incident per problem (de-duplicated), auto-resolve after clean polls, re-open instead of re-page if the problem comes back within minutes. Many offline clients on one router become a single critical "many clients offline" incident. Clients that are slow because their uplink is full are folded into the congestion incident.
- **Incident lifecycle**: open, acknowledged, resolved, with a timeline, notes and who did what.
- **Alerts** to Telegram, email (SMTP) and a signed JSON webhook (for WhatsApp gateways, n8n and the like). Quiet hours let only critical alerts through at night. Incidents nobody acknowledges escalate a level every N minutes, and each channel chooses the level it joins at. For example, Telegram to the NOC group immediately and email to the NOC lead after 30 minutes.
- **Dashboard**: overview with every client on one screen, routers, client search, incidents and interface graphs. Server-rendered (Jinja2 + HTMX + uPlot), all assets self-hosted, dark, works on a phone.
- **REST API** with bearer tokens, OpenAPI docs at `/api/docs`.
- **Prometheus** `/metrics` on the API (fleet state) and on the poller (poll timings, errors, alerts sent).
- **Simulator mode**: a built-in fake fleet of five routers and about 200 subscribers around Nanyuki, with a daily traffic curve and random faults, so you can try everything without hardware. Simulated routers are labelled everywhere in the UI.

## Architecture

```mermaid
flowchart LR
    subgraph Network
        R1[MikroTik router<br/>API-SSL 8729]
        R2[MikroTik router]
        C[(Subscribers<br/>PPPoE / hotspot / DHCP)]
    end

    subgraph Micro-NOC
        P[Poller<br/>asyncio]
        D[Detection rules<br/>pure functions]
        E[Incident engine<br/>dedup, resolve, re-open, escalate]
        N[Notifiers]
        A[API + dashboard<br/>FastAPI, Jinja2, HTMX]
        DB[(PostgreSQL)]
    end

    R1 -- RouterOS API, read-only --> P
    R2 -- RouterOS API, read-only --> P
    P -- ICMP --> C
    P --> D --> E --> DB
    E --> N
    N --> TG[Telegram]
    N --> EM[Email]
    N --> WH[Webhook<br/>WhatsApp gateway, n8n]
    A <--> DB
    U[NOC engineers] --> A
    PR[Prometheus] --> A
    PR --> P
```

Two processes share one database:

| Process | Does | Port |
| --- | --- | --- |
| `api` | Dashboard, REST API, `/metrics`, `/healthz`, `/readyz`. Runs database migrations on start. | 8000 |
| `poller` | Polls routers on an interval, pings clients, runs the rules, writes incidents, sends alerts. | 9108 (metrics) |

Code layout:

```
src/micro_noc/
  collectors/   routeros.py (librouteros), ping.py (icmplib), simulator.py
  detection/    rates.py (counter maths), rules.py (pure rules), engine.py (incident lifecycle)
  alerts/       telegram.py, email.py, webhook.py, dispatcher.py (quiet hours, escalation)
  poller/       service.py (the loop), ingest.py (snapshot -> rows + findings)
  web/          app.py, api.py (REST), pages.py (dashboard), auth.py, metrics.py, templates/, static/
```

## Quick start (simulator, no hardware)

You need Docker with Compose.

```bash
git clone https://github.com/Karimi-p/Micro-NOC.git && cd Micro-NOC
cp .env.example .env
```

Edit `.env`:

```bash
POSTGRES_PASSWORD=<something long>
MICRONOC_SECRET_KEY=<python -c "import secrets; print(secrets.token_urlsafe(48))">
MICRONOC_ENCRYPTION_KEYS=<python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
MICRONOC_SIMULATOR=true
MICRONOC_POLL_INTERVAL_SECONDS=10
```

Start it and create the first admin:

```bash
docker compose up -d --build
docker compose exec api micro-noc create-user peter --role admin
```

Open http://localhost:8000 and sign in. Within a minute or two the simulated Likii uplink is congested, Timau overheats, a few Nanyuki town subscribers drop off, and the incidents show up.

## Using it with real routers

### 1. Create a read-only RouterOS user

Micro-NOC only runs `print` commands. Give it a user in a group that can read and use the API, nothing else (policies you don't list are off):

```routeros
/user group add name=micronoc policy=read,api
/user add name=micronoc group=micronoc password="<long random password>" address=<Micro-NOC server IP>/32
```

The `address=` limit means the account only works from the monitoring server.

### 2. Turn on API-SSL and restrict it

```routeros
# A self-signed certificate is enough; Micro-NOC encrypts with it either way.
/certificate add name=api-ssl common-name=<router name> key-usage=digital-signature,key-encipherment,tls-server days-valid=3650
/certificate sign api-ssl
/ip service set api-ssl certificate=api-ssl address=<Micro-NOC server IP>/32 disabled=no
# Plain API (8728) sends the password in clear text; keep it off.
/ip service set api disabled=yes
```

Make sure the firewall input chain allows TCP 8729 from the Micro-NOC server, and ICMP from it to the subscriber pools.

### 3. Add the router

As an admin, go to **Routers**, fill in the form and press **Add router**, then **Test connection** on its page. Or use the API:

```bash
curl -X POST http://localhost:8000/api/v1/routers \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"nyk-town-pop","site":"Nanyuki town","host":"10.10.0.2","username":"micronoc","password":"..."}'
```

### 4. Set interface capacities

Congestion alerts need to know what "full" means. On the router page, set each uplink and radio interface's capacity in Mbit/s. Use the contracted transit rate or the real radio throughput, not the port speed.

## Configuration

Everything is set through environment variables with the `MICRONOC_` prefix; see [.env.example](.env.example) for the full, commented list. Thresholds have defaults in the environment and can be changed by an admin under **Settings**. Those changes are stored in the database and the poller picks them up on its next cycle.

| Rule | Default |
| --- | --- |
| Client offline | missing 90 s, or 3 failed ping checks in a row |
| Client slow | latency > 150 ms, jitter > 40 ms or loss > 5%, 3 checks in a row |
| Congestion | > 85% of capacity for 5 minutes (critical at 98%) |
| Router health | CPU > 85%, memory > 90%, temperature > 70 °C, 3 polls in a row |
| Router unreachable | 2 failed polls |
| Flapping | 4 drops in 15 minutes |
| Lifecycle | resolve after 2 clean polls, re-open within 10 minutes |

### Alerts

| Channel | Settings | Default level |
| --- | --- | --- |
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | 0 (immediately) |
| Email | `SMTP_HOST`, `SMTP_FROM`, `SMTP_TO`, ... | 1 (after first escalation) |
| Webhook | `WEBHOOK_URL`, `WEBHOOK_SECRET` | 0 |

The webhook receives JSON like `{"event": "opened", "incident_id": 12, "severity": "critical", "router": "likii-pop", "summary": "...", "url": "...", "text": "..."}`. When a secret is set, the header `X-MicroNOC-Signature: sha256=<hmac of the body>` lets the receiver verify it came from Micro-NOC. Use `text` as a ready-made message for a WhatsApp gateway.

### Roles

| Role | Can |
| --- | --- |
| viewer | see everything |
| engineer | plus acknowledge, resolve and annotate incidents, set interface capacities |
| admin | plus manage routers, people, API tokens and thresholds |

API tokens act with the role of the person they belong to. Create them under **Settings** or with `micro-noc create-token <user>`.

## Screenshots

| | |
| --- | --- |
| ![Incidents](docs/screenshots/incidents-desktop.png) | ![Router](docs/screenshots/router-desktop.png) |
| ![Interface traffic](docs/screenshots/interface-desktop.png) | ![Client](docs/screenshots/client-desktop.png) |
| ![Incident](docs/screenshots/incident-desktop.png) | ![Settings](docs/screenshots/settings-desktop.png) |

On a phone:

<p>
<img src="docs/screenshots/overview-mobile.png" width="220" alt="Overview on a phone">
<img src="docs/screenshots/incidents-mobile.png" width="220" alt="Incidents on a phone">
<img src="docs/screenshots/routers-mobile.png" width="220" alt="Routers on a phone">
</p>

## Security notes

- **Use a read-only RouterOS user** limited to the monitoring server's address (see above). Micro-NOC never writes to routers, so it never needs `write` or `policy`.
- **Use API-SSL (8729)** and disable the plain API service. The plain API sends credentials unencrypted. Turn on **Verify the router's certificate** if your routers have certificates from a CA the server trusts.
- **Router passwords are encrypted at rest** with Fernet (AES-128-CBC + HMAC-SHA256) using `MICRONOC_ENCRYPTION_KEYS`. Keep that key out of the database backups' reach; without it the stored passwords are useless. Rotate by adding a new key in front and running `micro-noc rotate-keys`.
- **User passwords** are hashed with Argon2id. **API tokens** are stored only as SHA-256 hashes and shown once.
- **Sessions** are signed cookies (`HttpOnly`, `SameSite=Lax`; set `MICRONOC_COOKIE_SECURE=true` behind HTTPS). Every form and HTMX request carries a CSRF token. Changing a password signs that user out everywhere.
- **Login throttling**: 8 failed attempts per address and username in 15 minutes blocks further tries.
- **Headers**: strict Content-Security-Policy (no inline scripts, no third-party assets), `X-Frame-Options: DENY`, `nosniff`.
- **Put it behind HTTPS.** Run a reverse proxy (Caddy, nginx, Traefik) in front of port 8000, and don't expose it or `/metrics` to the internet without need. `MICRONOC_METRICS_TOKEN` protects `/metrics` with a bearer token.
- The poller pings without root: Compose sets `net.ipv4.ping_group_range` for its container. Both containers run as a non-root user.
- The app refuses to start with `MICRONOC_ENV=prod` and the default secret key.

## Development

Requires Python 3.12+ and PostgreSQL (tests use SQLite, so PostgreSQL is only needed to run the app).

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export MICRONOC_DATABASE_URL=postgresql+asyncpg://micronoc:micronoc@localhost:5432/micronoc
export MICRONOC_ENCRYPTION_KEYS=$(micro-noc generate-key) MICRONOC_SIMULATOR=true MICRONOC_LOG_FORMAT=console
micro-noc migrate
micro-noc create-user admin --role admin
python -m micro_noc.poller &                                  # poller with the simulated fleet
uvicorn micro_noc.web.app:create_app --factory --reload       # dashboard on :8000
```

Checks (the same ones CI runs):

```bash
ruff check src tests alembic && ruff format --check src tests alembic
mypy
pytest --cov=micro_noc
```

Screenshots of the running app at 1440 px and 390 px:

```bash
pip install playwright && playwright install chromium
python scripts/screenshots.py --password '<admin password>' --out docs/screenshots
```

Database changes go through Alembic: edit `models.py`, then `alembic revision --autogenerate -m "..."`.

## Licence

MIT. See [LICENSE](LICENSE).
