"""Summarise a demo log (ws_client.py output): python testbed/demo/report.py demo-events.jsonl"""
import json
import sys
from datetime import datetime

import numpy as np

msgs = [json.loads(line) for line in open(sys.argv[1])]
alerts = [m for m in msgs if m["type"] == "alert"]
tele = [m["data"] for m in msgs if m["type"] == "telemetry" and m["data"]]
t = lambda iso: datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
print(f"messages {len(msgs)}: {len(alerts)} alerts, {len(tele)} telemetry")
# Dashboard delay (Design Spec §6.1): receive time - window end (timestamp_iso is the window end).
d = np.array([m["recv_time"] - t(m["data"]["timestamp_iso"]) for m in alerts])
if len(d):
    print(f"alert delay after window close: p50 {np.median(d):.2f} s, p95 {np.percentile(d, 95):.2f} s, max {d.max():.2f} s")
t0 = t(alerts[0]["data"]["window_start_iso"]) if alerts else 0
run = None
for m in alerts + [None]:
    a = m and m["data"]
    if a and a["system_state"] == "INCIDENT":
        run = run or {"start": t(a["window_start_iso"]), "classes": {}, "n": 0}
        run["n"] += 1
        run["classes"][a["threat_class"]] = run["classes"].get(a["threat_class"], 0) + 1
    elif run:
        print(f"INCIDENT from +{run['start'] - t0:.0f} s for {run['n']} windows: {run['classes']}")
        run = None
print("states:", {s: sum(a["data"]["system_state"] == s for a in alerts) for s in ("WARNING", "INCIDENT", "LEGITIMATE")},
      "degraded windows:", sum(a["data"]["degraded_window"] for a in alerts))
if tele:
    for k in ("cpu_pct_of_core", "rss_mb", "pkt_cost_us_mean", "window_inference_ms", "drop_rate"):
        v = np.array([x[k] for x in tele], float)
        print(f"telemetry {k}: median {np.median(v):.2f}, max {v.max():.2f}")
