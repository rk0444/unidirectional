"""Task 5.2 throughput probe: log the detector's /health and /telemetry once a second.

    python probe.py http://detector:8000 OUT.jsonl
Stops when packets have been seen and the count has not moved for IDLE seconds (all rounds done).
"""
import json
import sys
import time
import urllib.request

IDLE = 30
base, out = sys.argv[1], sys.argv[2]
get = lambda p: json.load(urllib.request.urlopen(base + p, timeout=2))
for _ in range(180):                              # the detector loads its models first
    try:
        get("/api/v1/health")
        break
    except Exception:
        time.sleep(1)
else:
    sys.exit("detector never answered")
last_n, last_move = 0, time.time()
with open(out, "w") as f:
    while not (last_n and time.time() - last_move > IDLE):
        t = time.time()
        try:
            h, tel = get("/api/v1/health"), get("/api/v1/telemetry")
        except Exception as e:                    # a busy detector may answer late: log and keep going
            f.write(json.dumps({"t": t, "error": repr(e)}) + "\n")
            time.sleep(1)
            continue
        f.write(json.dumps({"t": t, "health": h, "telemetry": tel}) + "\n")
        f.flush()
        if h["packets"] + h["dropped"] != last_n:
            last_n, last_move = h["packets"] + h["dropped"], t
        time.sleep(max(0.0, 1 - (time.time() - t)))
