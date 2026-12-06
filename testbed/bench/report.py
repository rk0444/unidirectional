"""Task 5.2: summarise a throughput run (probe log + replay log) per tcpreplay round.

    python testbed/bench/report.py data/raw/bench/probe.jsonl data/raw/bench/replay.log

Per round: packets sent (tcpreplay), packets the detector processed and dropped (queue + kernel),
drop share, peak queue backlog, seconds the detector needed after the send ended to empty its queue,
and CPU (% of the capped core) while sending. Sustained = drops < 0.1% and the queue empties within
LAG_OK seconds of the end of the send.
"""
import json
import re
import sys

import numpy as np

DROP_OK, LAG_OK = 0.001, 2.0


def rounds(log):
    out, cur = [], None
    for line in open(log, encoding="utf-8", errors="replace"):
        if m := re.search(r"ROUND rate=(\d+) loops=(\d+) start=([\d.]+)", line):
            cur = {"rate": int(m[1]), "start": float(m[3])}
            out.append(cur)
        elif cur and (m := re.search(r"Actual: (\d+) packets .* in ([\d.]+) seconds", line)):
            cur["sent"], cur["send_s"] = int(m[1]), float(m[2])
        elif cur and (m := re.search(r"Rated: .*?([\d.]+) pps", line)):
            cur["sent_pps"] = float(m[1])
        elif cur and (m := re.search(r"END ([\d.]+)", line)):
            cur["end"] = float(m[1])
    return [r for r in out if "end" in r and "sent" in r]


def summarise(samples, rs):
    rows = []
    for i, r in enumerate(rs):
        nxt = rs[i + 1]["start"] if i + 1 < len(rs) else float("inf")
        before = [s for s in samples if s["t"] <= r["start"]]
        during = [s for s in samples if r["start"] < s["t"] < nxt]
        if not before or not during:
            continue
        b, e = before[-1]["health"], during[-1]["health"]
        got, lost = e["packets"] - b["packets"], e["dropped"] - b["dropped"]
        sending = [s for s in during if s["t"] <= r["end"]]
        empty = [s["t"] for s in during if s["t"] > r["end"] and s["health"]["backlog"] == 0]
        cpu = [s["telemetry"].get("cpu_pct_of_core", 0) for s in sending if s["telemetry"]]
        drop = lost / (got + lost) if got + lost else 0.0
        lag = round(empty[0] - r["end"], 1) if empty else None
        rows.append({"rate": r["rate"], "sent": r["sent"], "sent_pps": round(r.get("sent_pps", 0)),
                     "processed": got, "dropped": lost, "drop_pct": round(100 * drop, 3),
                     "unseen": r["sent"] - got - lost,
                     "backlog_max": max(s["health"]["backlog"] for s in during),
                     "lag_s": lag, "cpu_median": round(float(np.median(cpu)), 0) if cpu else None,
                     "cpu_max": round(max(cpu), 0) if cpu else None,
                     "rss_max_mb": max(s["telemetry"].get("rss_mb", 0) for s in during if s["telemetry"]) if during else None,
                     "sustained": drop < DROP_OK and lag is not None and lag <= LAG_OK})
    return rows


def main(probe, log):
    samples = [s for s in map(json.loads, open(probe, encoding="utf-8")) if "health" in s]
    rows = summarise(samples, rounds(log))
    cols = list(rows[0]) if rows else []
    print("| " + " | ".join(cols) + " |\n|" + " ---: |" * len(cols))
    for r in rows:
        print("| " + " | ".join(str(r[c]) for c in cols) + " |")
    print("RESULT " + json.dumps(rows))


if __name__ == "__main__":
    main(*sys.argv[1:3])
