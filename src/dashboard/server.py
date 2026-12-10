"""Task 4.5: FastAPI server for the detector (System Architecture, Module 5; Design Spec §7.3).

    GET /api/v1/alerts?since=<ISO time>   alerts after that time, from a ring buffer of the last 1,000
    GET /api/v1/telemetry                 telemetry of the last closed window
    GET /api/v1/health
    WS  /ws/events                        {"type": "alert", "data": <§7.3 payload>} on every event, and
                                          {"type": "telemetry", "data": {...}} once per second
    /                                     the dashboard (src/dashboard/static, task 5.1)

The detector runs in the same process (one Uvicorn worker): its capture and processing threads hand
events to the event loop with call_soon_threadsafe. A slow WebSocket client loses its oldest messages
instead of slowing the detector.

Usage (repo root):
    python -m src.dashboard.server --iface eth0 --protect 10.10.0.0/24     # live (Linux, capture caps)
    python -m src.dashboard.server --pcap capture.pcap --protect 10.10.0.10/32
"""
import argparse
import asyncio
import ipaddress
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles

from src.engine.detector import MODELS, Detector, load_model, protected, run

RING = 1_000
CLIENT_QUEUE = 1_000
TELEMETRY_S = 1.0
STATIC = os.path.join(os.path.dirname(__file__), "static")


class Hub:
    """Alert ring buffer plus fan-out to WebSocket clients. publish() is safe from any thread."""

    def __init__(self):
        self.alerts = deque(maxlen=RING)
        self.clients = set()
        self.loop = None

    def alert(self, event):
        self.alerts.append(event)
        self.publish({"type": "alert", "data": event})

    def publish(self, msg):
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self._fanout, msg)

    def _fanout(self, msg):
        for q in self.clients:
            if q.full():
                q.get_nowait()                           # drop the client's oldest message
            q.put_nowait(msg)


def hosts_watched(prefixes):
    """Addresses the prefixes cover, each counted once. IPv4 networks wider than /31 lose their network and
    broadcast addresses; IPv6 counts every address."""
    nets = [ipaddress.ip_network(p, strict=False) for p in prefixes]
    n = 0
    for v in (4, 6):
        for net in ipaddress.collapse_addresses(x for x in nets if x.version == v):
            n += net.num_addresses - (2 if v == 4 and net.prefixlen < 31 else 0)
    return n


def create_app(det: Detector, start, protected_prefixes=()):
    """det: the Detector; start(): runs capture + processing (blocking), called in a daemon thread;
    protected_prefixes: shown by the dashboard before any alert arrives."""
    hub, t_start, watched = Hub(), time.time(), hosts_watched(protected_prefixes)
    det.on_event = hub.alert

    @asynccontextmanager
    async def lifespan(app):
        hub.loop = asyncio.get_running_loop()
        threading.Thread(target=start, daemon=True).start()

        async def telemetry():
            while True:
                await asyncio.sleep(TELEMETRY_S)
                hub.publish({"type": "telemetry", "data": det.telemetry})
        task = asyncio.create_task(telemetry())
        yield
        task.cancel()

    app = FastAPI(title="Unidirectional IDS", lifespan=lifespan)
    app.state.hub = hub

    @app.get("/api/v1/alerts")
    def alerts(since: str = ""):
        return [a for a in list(hub.alerts) if a["timestamp_iso"] > since]      # same ISO format: string order = time order

    @app.get("/api/v1/telemetry")
    def telemetry():
        return det.telemetry

    @app.get("/api/v1/health")
    def health():
        return {"status": "error" if det.error else "ok", "error": det.error, "packets": det.packets,
                "dropped": det.dropped_total, "backlog": det.queue.qsize() if det.queue else 0,
                "uptime_s": round(time.time() - t_start, 1), "alerts": len(hub.alerts),
                "clients": len(hub.clients), "last_window": det.telemetry.get("window_start_iso"),
                "thresholds": det.thresholds, "protected": list(protected_prefixes), "hosts_watched": watched}

    @app.websocket("/ws/events")
    async def events(ws: WebSocket):
        await ws.accept()
        q = asyncio.Queue(CLIENT_QUEUE)
        hub.clients.add(q)
        try:
            while True:
                await ws.send_json(await q.get())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            hub.clients.discard(q)

    app.mount("/", StaticFiles(directory=STATIC, html=True), name="dashboard")
    return app


def main():
    import uvicorn
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--iface")
    g.add_argument("--pcap")
    ap.add_argument("--protect", required=True, help="comma-separated protected prefixes")
    ap.add_argument("--view", default="roqedge", choices=("roq", "roqedge"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--model", default="mean", choices=MODELS,
                    help="mean of XGBoost and FRE (deployed, default); the others are for benchmarking")
    a = ap.parse_args()
    prefixes = a.protect.split(",")
    det = Detector(load_model(a.model, a.view), protected(prefixes), lambda e: None)
    app = create_app(det, lambda: run(det, a.iface, a.pcap, prefixes), prefixes)
    uvicorn.run(app, host=a.host, port=a.port, workers=1)


if __name__ == "__main__":
    main()
