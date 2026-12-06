"""Log every /ws/events message with its receive time: python ws_client.py URL OUT.jsonl SECONDS"""
import json
import sys
import time

from websockets.sync.client import connect

url, out, dur = sys.argv[1], sys.argv[2], float(sys.argv[3])
for _ in range(180):                                 # the detector loads its models first
    try:
        ws = connect(url, open_timeout=2)
        break
    except Exception:
        time.sleep(1)
else:
    sys.exit("detector never answered")
end = time.time() + dur
with open(out, "w") as f:
    while time.time() < end:
        try:
            m = json.loads(ws.recv(timeout=1))
        except TimeoutError:
            continue
        m["recv_time"] = time.time()
        f.write(json.dumps(m) + "\n")
        f.flush()
