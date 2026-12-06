"""Entry point: ``python -m micro_noc.poller``."""

from __future__ import annotations

import asyncio
import logging
import signal

from prometheus_client import start_http_server

from micro_noc.collectors.simulator import SimulatedFleet
from micro_noc.config import get_settings
from micro_noc.db import get_database
from micro_noc.logging_setup import configure_logging
from micro_noc.poller.bootstrap import ensure_simulated_routers
from micro_noc.poller.service import Poller

log = logging.getLogger("micro_noc.poller")


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    db = get_database()
    fleet: SimulatedFleet | None = None
    if settings.simulator:
        fleet = SimulatedFleet(seed=settings.simulator_seed)
        async with db.session() as session:
            await ensure_simulated_routers(session, fleet)
            await session.commit()
        log.warning("SIMULATOR MODE: routers and clients are synthetic")
    if settings.poller_metrics_port:
        start_http_server(settings.poller_metrics_port)
    poller = Poller(settings, db, fleet=fleet)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, poller.stop)
    try:
        await poller.run_forever()
    finally:
        await db.dispose()
        log.info("poller stopped")


if __name__ == "__main__":
    asyncio.run(main())
