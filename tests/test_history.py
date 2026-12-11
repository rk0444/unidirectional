import csv
import io
import json

import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

import uvicorn

from src.dashboard.history import History
from src.dashboard.server import create_app
from src.engine.detector import Detector, protected
from tests.test_detector import Stub
from tests.test_server import free_port


def ev(sec, dst="10.10.0.10", state="INCIDENT", eid=None):
    return {"event_id": eid or f"EVT-20261211-{sec:05d}", "window_start_iso": f"2026-12-11T10:00:{sec:02d}Z",
            "timestamp_iso": f"2026-12-11T10:00:{sec + 1:02d}Z", "dst_ip": dst, "threat_class": "PORTSCAN",
            "system_state": state, "severity": "HIGH", "p_attack": 0.9, "aggregated_score": 0.8,
            "class_probability": 0.95, "suspects": [{"src_ip": "10.10.0.31"}]}


def test_history_survives_reopen_and_stores_each_window_once(tmp_path):
    db = tmp_path / "a.db"
    h = History(db)
    for e in (ev(1), ev(2), ev(2, dst="10.10.0.11"), ev(1, eid="EVT-again")):   # last: same window replayed
        h.add(e)
    h.close()
    h = History(db)
    assert [(e["window_start_iso"][-3:-1], e["dst_ip"]) for e in h.since()] == [("01", "10.10.0.10"), ("02", "10.10.0.10"), ("02", "10.10.0.11")]
    assert [e["event_id"] for e in h.since("2026-12-11T10:00:02Z")] == ["EVT-20261211-00002", "EVT-20261211-00002"]
    assert [e["window_start_iso"][-3:-1] for e in h.latest(2)] == ["02", "02"]      # newest, oldest first
    h.close()


class Client:
    def __init__(self, base):
        self.base = base

    def get(self, path):
        try:
            r = urllib.request.urlopen(self.base + path, timeout=5)
            return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), ""


@contextmanager
def serve(app):
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        yield Client(f"http://127.0.0.1:{port}")
    finally:
        server.should_exit = True


def app_with(history=None):
    det = Detector(Stub(), protected(["10.10.0.0/24"]), None)
    return det, create_app(det, lambda: None, ["10.10.0.0/24"], history=history)


def test_restart_refills_alerts_from_history(tmp_path):
    h = History(tmp_path / "a.db")
    h.add(ev(1)); h.add(ev(2))
    _, app = app_with(h)
    with serve(app) as c:
        assert [a["event_id"] for a in json.loads(c.get("/api/v1/alerts")[2])] == ["EVT-20261211-00001", "EVT-20261211-00002"]
    h.close()


def test_export_jsonl_and_csv(tmp_path):
    h = History(tmp_path / "a.db")
    det, app = app_with(h)
    with serve(app) as c:
        det.on_event(ev(1)); det.on_event(ev(2, state="WARNING"))                 # live events reach the store
        status, headers, text = c.get("/api/v1/alerts/export?format=jsonl")
        assert status == 200 and "attachment" in headers["content-disposition"]
        rows = [json.loads(line) for line in text.splitlines()]
        assert [e["system_state"] for e in rows] == ["INCIDENT", "WARNING"]
        rows = list(csv.DictReader(io.StringIO(c.get("/api/v1/alerts/export?format=csv&since=2026-12-11T10:00:02Z")[2])))
        assert len(rows) == 1 and rows[0]["system_state"] == "WARNING" and rows[0]["top_suspect"] == "10.10.0.31"
        assert c.get("/api/v1/alerts/export?format=xml")[0] == 422
    h.close()


def test_export_without_history_uses_memory():
    det, app = app_with()
    with serve(app) as c:
        det.on_event(ev(1))
        assert json.loads(c.get("/api/v1/alerts/export")[2])["event_id"] == "EVT-20261211-00001"


def test_history_failure_does_not_stop_alerts(tmp_path):
    h = History(tmp_path / "a.db")
    det, app = app_with(h)
    h.close()                                           # every write now raises sqlite3.ProgrammingError
    det.on_event(ev(1))
    assert [a["event_id"] for a in app.state.hub.alerts] == ["EVT-20261211-00001"]
