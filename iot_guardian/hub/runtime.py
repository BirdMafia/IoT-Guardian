"""Wiring: build a hub from a data folder and run it with Uvicorn."""

import asyncio
from dataclasses import dataclass
import logging
from pathlib import Path
import threading
import time

from .alerts import AlertEngine, start_ticker
from .app import create_app
from .db import Store
from .notify import Notifier, load_vapid

log = logging.getLogger("iot_guardian.hub")


@dataclass
class Hub:
    store: Store
    engine: AlertEngine
    notifier: Notifier
    app: object
    stop_ticker: threading.Event
    ca_fingerprint: str = None

    def close(self):
        self.stop_ticker.set()
        self.notifier.stop()


def build_hub(data_dir, clock=time.time, sender=None, tick_interval=15, force_secure_cookies=False,
              ca_fingerprint=None, sensor_url=None):
    data = Path(data_dir)
    data.mkdir(parents=True, exist_ok=True)
    store = Store(data / "hub.db")
    vapid_private, vapid_public = load_vapid(data)
    notifier = Notifier(store, vapid_private, sender=sender).start()
    engine = AlertEngine(store, notifier)
    app = create_app(store, engine, notifier, clock=clock, vapid_public=vapid_public,
                     force_secure_cookies=force_secure_cookies, ca_fingerprint=ca_fingerprint,
                     sensor_url=sensor_url)
    stop = start_ticker(engine, tick_interval, clock)
    return Hub(store, engine, notifier, app, stop, ca_fingerprint)


def uvicorn_server(app, host, port, cert=None, key=None):
    import uvicorn

    config = uvicorn.Config(app, host=host, port=port, ssl_certfile=cert, ssl_keyfile=key, log_level="warning",
                            server_header=False, proxy_headers=False, access_log=False,
                            timeout_keep_alive=5, limit_concurrency=200)
    return uvicorn.Server(config)


def serve(app, listeners):
    """Run one app on several listeners, e.g. loopback HTTP for a local proxy plus LAN HTTPS for sensors."""
    servers = [uvicorn_server(app, *listener) for listener in listeners]

    async def main():
        await asyncio.gather(*(server.serve() for server in servers))

    asyncio.run(main())


class ThreadedServer:
    """Run the app on 127.0.0.1 with a free port in a background thread (tests, demo, `try`)."""

    def __init__(self, app, cert=None, key=None):
        self.server = uvicorn_server(app, "127.0.0.1", 0, cert, key)
        self.server.config.lifespan = "off"
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.scheme = "https" if cert else "http"

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("Hub did not start")
            time.sleep(0.02)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.url = f"{self.scheme}://127.0.0.1:{port}"
        return self.url

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=10)
