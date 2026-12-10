import json
import socket
import threading
import time
import urllib.request

import dpkt
import uvicorn
from websockets.sync.client import connect

from src.dashboard.server import create_app
from src.engine.detector import Detector, protected, run
from tests.test_detector import Stub, traffic


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_alerts_reach_websocket_and_rest(tmp_path):
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf in traffic():
            w.writepkt(buf, ts)
    go = threading.Event()
    det = Detector(Stub(), protected(["10.10.0.0/24"]), None)
    app = create_app(det, lambda: (go.wait(10), run(det, pcap=str(path))), ["10.10.0.0/24"])
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    get = lambda p: json.load(urllib.request.urlopen(base + p, timeout=5))
    try:
        h = get("/api/v1/health")
        assert h["status"] == "ok" and h["protected"] == ["10.10.0.0/24"] and h["hosts_watched"] == 254
        with connect(f"ws://127.0.0.1:{port}/ws/events", open_timeout=5) as ws:
            for _ in range(100):                     # the hub registers the client after the handshake
                if app.state.hub.clients:
                    break
                time.sleep(0.02)
            go.set()
            msgs = []
            while not any(m["type"] == "alert" and m["data"]["system_state"] == "LEGITIMATE" for m in msgs):
                msgs.append(json.loads(ws.recv(timeout=10)))
        alerts = [m["data"] for m in msgs if m["type"] == "alert"]
        assert [a["system_state"] for a in alerts][:2] == ["WARNING", "INCIDENT"]
        rest = get("/api/v1/alerts")
        assert [a["event_id"] for a in rest] == [a["event_id"] for a in alerts]
        assert get("/api/v1/alerts?since=" + alerts[1]["timestamp_iso"])[0]["event_id"] == alerts[2]["event_id"]
        assert "drop_rate" in get("/api/v1/telemetry")
        for path in ("/", "/app.js", "/app.css", "/normal.json", "/vendor/chart.umd.min.js", "/fonts/ibm-plex-sans-latin-400-normal.woff2"):     # task 5.1 dashboard assets
            assert urllib.request.urlopen(base + path, timeout=5).status == 200
    finally:
        server.should_exit = True


def test_hosts_watched_counts_each_address_once():
    from src.dashboard.server import hosts_watched
    assert hosts_watched(["10.10.0.0/24"]) == 254
    assert hosts_watched(["10.10.0.0/24", "192.168.1.0/24"]) == 508
    assert hosts_watched(["10.10.0.10/32"]) == 1
    assert hosts_watched(["10.10.0.0/24", "10.10.0.5/32"]) == 254          # overlap counted once
    assert hosts_watched(["10.10.0.0/255.255.255.0"]) == 254               # netmask notation
    assert hosts_watched(["10.10.0.0/31"]) == 2
    assert hosts_watched(["2001:db8::/64"]) == 2 ** 64
