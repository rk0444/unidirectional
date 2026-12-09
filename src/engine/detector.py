"""Task 4.4: live pipeline (Design Spec §2, §5.5, §7.3).

    capture thread --(bounded queue, 65,536; drops counted)--> processing thread:
        parse -> resegment -> WindowAggregator -> batched inference per closed second -> BufferBank -> events

The capture side is libpcap (pcapy-ng, Linux; header-only snaplen, BPF filter on the protected prefixes) or,
for tests and offline demos, a PCAP file read through the same queue. Parsing, resegmentation and
windowing are the code that built the training windows (src/datasets/build_windows.py), so live features
match training. The decision model is the mean of XGBoost and FRE, run from its exported arrays
(src/models/edge.py; same probabilities as src/models/ensemble.py, without scikit-learn or pandas).
--model runs one model alone instead, for the per-model live benchmark (task 5.2).

An event (§7.3 payload) is emitted for every destination window in WARNING or INCIDENT, and once when a
destination returns to LEGITIMATE. A window is flagged degraded when more than 1% of the packets that
reached the sensor during it were dropped.

Usage (repo root):
    python -m src.engine.detector --iface eth0 --protect 10.10.0.0/24          # live, Linux, root
    python -m src.engine.detector --pcap capture.pcap --protect 192.168.10.0/24 # offline replay
"""
import argparse
import ipaddress
import json
import queue
import threading
import time
import traceback
from collections import Counter, defaultdict
from datetime import datetime, timezone

import numpy as np
import psutil

from src.capture.parser import parse
from src.capture.pcap_reader import iter_pcap
from src.datasets.build_windows import resegment
from src.engine.decision_buffer import INCIDENT, LEGIT, THETA_I, THETA_W, WARNING, BufferBank
from src.features.window_features import FEATURES, WINDOW_S, WindowAggregator
from src.labels.window_labels import CLASSES

QUEUE_MAX = 65_536
DEGRADED = 0.01            # drop share above which a window is flagged degraded
GRACE_S = 0.2              # live: close a window this long after its end if no later packet came
SNAPLEN = 160              # Ethernet + max IP and TCP headers: the parser reads headers only
# Dashboard evidence panel (Methodology §6): volume, entropy, dispersion, slow-HTTP and burst signs, flag mix
EVIDENCE = ["pkt_count", "h_5tuple_norm", "distinct_src_ports", "distinct_dst_ports", "small_psh_ratio", "subbin_cv",
            "iat_std_ms", "cnt_syn", "cnt_ack", "cnt_fin", "cnt_rst", "cnt_psh"]
PROTO = {6: "TCP", 17: "UDP", 1: "ICMP"}
# Suspects: each source's own share of the signature of the predicted class (Design Spec §7.3).
RANK_BY = {"PORTSCAN": "dst_ports", "SLOW_HTTP": "connections", "BRUTE_FORCE": "connections",
           "VOLUMETRIC_DOS": "packets", "ROQ": "packets"}
STOP = object()


def protected(prefixes):
    """is_protected(dst) for a list of CIDR prefixes, cached per address."""
    nets = [ipaddress.ip_network(p, strict=False) for p in prefixes]
    cache = {}

    def is_protected(dst):
        r = cache.get(dst)
        if r is None:
            r = any(ipaddress.ip_address(dst) in n for n in nets)
            if len(cache) < 65_536:                  # bounded: spoofed sources cannot grow it
                cache[dst] = r
        return r
    return is_protected


def bpf(prefixes):
    return "ip and (" + " or ".join(f"dst net {p}" for p in prefixes) + ")"


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def severity(state, s, s_fuzzy, theta_w):
    if state == INCIDENT:
        return "CRITICAL" if s >= 0.90 else "HIGH"
    if state == WARNING:
        return "MEDIUM" if s > theta_w else "LOW"          # LOW: raised by the fuzzy score alone
    return "INFO"


class Detector:
    """Single-threaded core: feed packets (and, live, clock ticks); events go to on_event(dict)."""

    def __init__(self, model, is_protected, on_event, **buffer_params):
        self.model, self.on_event = model, on_event
        self.agg = WindowAggregator(is_protected)
        self.bank = BufferBank(**buffer_params)
        self.theta_w = self.bank.params.get("theta_w", THETA_W)
        self.thresholds = {"theta_w": self.theta_w, "theta_i": self.bank.params.get("theta_i", THETA_I)}
        self.sources = defaultdict(Counter)          # (window, dst) -> (src, dport, proto) -> packets
        self.talkers = defaultdict(dict)             # (window, dst) -> src -> [packets, SYNs, {dports}, {sports}]
        self.prev = {}                               # dst -> last emitted state
        self.n_events = 0
        self.seen = self.dropped = 0                 # packets in the open window / drops reported in it
        self.cost_s = 0.0
        self.telemetry = {}
        self.packets, self.dropped_total, self.error = 0, 0, None     # totals for /api/v1/health
        self.queue = None                            # set by run(): its backlog is in /api/v1/health
        self.proc = psutil.Process()
        self.proc.cpu_percent()

    def packet(self, ts, buf, linktype, dropped=0):
        """dropped: packets lost since the previous call. They are newer than the windows this packet
        closes, so they count against the window it opens or joins."""
        t = time.perf_counter()
        p = parse(ts, buf, linktype)
        if p is not None:
            t_close = time.perf_counter()
            self.close_until(p[0])                   # window work (inference) is not packet cost
            t += time.perf_counter() - t_close
        self.seen += 1
        self.packets += 1
        self.dropped += dropped
        self.dropped_total += dropped
        if p is not None:
            for q in resegment(p):
                self.agg.push(q)                     # never closes a window: close_until already did
                if q[2] in self.agg.states:
                    w = (self.agg.t0, q[2])
                    self.sources[w][(q[1], q[4], q[5])] += 1
                    st = self.talkers[w].get(q[1])
                    if st is None:
                        st = self.talkers[w][q[1]] = [0, 0, set(), set()]
                    st[0] += 1
                    st[1] += q[7][0]                  # SYN
                    st[2].add(q[4])
                    st[3].add(q[3])
        self.cost_s += time.perf_counter() - t

    def close_until(self, now):
        """Close every window that ends at or before now (packet time, or the clock when live)."""
        while self.agg.t0 is not None and now >= self.agg.t0 + WINDOW_S:
            self.window(self.agg.t0, self.agg.flush())
            self.agg.t0 += WINDOW_S

    def window(self, t0, rows):
        t = time.perf_counter()
        wins = {}
        if rows:
            X = np.array([v for _, _, v in rows], np.float64)     # FEATURES order; no pandas at the edge
            P, s_fuzzy, ed = self.model.predict(X)
            wins = {d: (i, P[i]) for i, (_, d, _) in enumerate(rows)}
            out = self.bank.step(t0, {d: (1 - P[i, 0], s_fuzzy[i]) for i, (_, d, _) in enumerate(rows)})
        else:
            out = self.bank.step(t0, {})
        infer_ms = (time.perf_counter() - t) * 1000
        n = self.seen
        drop_rate = self.dropped / (n + self.dropped) if n + self.dropped else 0.0
        telemetry = {"cpu_pct_of_core": self.proc.cpu_percent(), "rss_mb": round(self.proc.memory_info().rss / 2**20, 1),
                     "pkt_cost_us_mean": round(self.cost_s / n * 1e6, 2) if n else 0.0,
                     "window_inference_ms": round(infer_ms, 2), "drop_rate": round(drop_rate, 5)}
        self.seen = self.dropped = 0
        self.cost_s = 0.0
        self.telemetry = {"window_start_iso": iso(t0), **telemetry}     # read by the dashboard server
        for dst, (state, s) in out.items():
            if state == LEGIT and self.prev.get(dst, LEGIT) == LEGIT:
                continue
            self.prev[dst] = state
            i, p = wins.get(dst, (None, np.r_[1.0, np.zeros(len(CLASSES) - 1)]))
            k = 1 + int(np.argmax(p[1:]))
            row = rows[i][2] if i is not None else None
            src = self.sources.get((t0, dst), Counter())
            tot = sum(src.values())
            sf = float(s_fuzzy[i]) if i is not None else 0.0
            self.n_events += 1
            self.on_event({
                "event_id": f"EVT-{datetime.fromtimestamp(t0, timezone.utc):%Y%m%d}-{self.n_events:05d}",
                "window_start_iso": iso(t0), "timestamp_iso": iso(t0 + WINDOW_S), "dst_ip": dst,
                "top_sources": [{"src_ip": a, "dst_port": b, "proto": PROTO.get(c, str(c)), "pkt_share": round(m / tot, 3)}
                                for (a, b, c), m in src.most_common(3)],
                "suspects": suspects(self.talkers.get((t0, dst), {}), CLASSES[k]),
                "threat_class": CLASSES[k], "class_probability": round(float(p[k]), 3),
                "p_attack": round(float(1 - p[0]), 3),
                "decision_buffer_scores": [round(x, 3) for x in self.bank.buffers[dst].p],   # oldest -> newest
                "aggregated_score": round(s, 3), "fuzzy_suspicion": round(sf, 3),
                "ed_resolution_used": bool(ed[i]) if i is not None else False,
                "system_state": state, "severity": severity(state, s, sf, self.theta_w),
                "evidence": {f: (round(row[FEATURES.index(f)], 3) if row else 0) for f in EVIDENCE},
                "degraded_window": drop_rate > DEGRADED,
                "edge_telemetry": telemetry})
        for key in [k for k in self.sources if k[0] <= t0]:
            del self.sources[key]
        for key in [k for k in self.talkers if k[0] <= t0]:
            del self.talkers[key]

    def finish(self):
        """End of a file: close the last open window."""
        if self.agg.t0 is not None:
            self.close_until(self.agg.t0 + WINDOW_S)


def capture_live(iface, prefixes, q, stop, drops):
    import pcapy                                     # Linux runtime image only (requirements-runtime.txt)
    cap = pcapy.open_live(iface, SNAPLEN, 1, 100)
    cap.setfilter(bpf(prefixes))
    lt = cap.datalink()
    kernel, t_stats = 0, time.monotonic()
    while not stop.is_set():
        if time.monotonic() - t_stats >= 0.5:       # packets the kernel dropped before libpcap read them
            t_stats = time.monotonic()
            k = cap.stats()[1]
            drops[0] += k - kernel
            kernel = k
        try:
            hdr, buf = cap.next()
        except pcapy.PcapError:                      # some pcapy-ng versions raise on the read timeout
            continue
        if hdr is None:
            continue
        sec, usec = hdr.getts()
        try:
            q.put_nowait((sec + usec / 1e6, buf, lt))
        except queue.Full:
            drops[0] += 1                            # only this thread writes it
    q.put(STOP)


def capture_file(path, q, stop):
    for _, ts, buf, lt in iter_pcap(path):
        if stop.is_set():
            break
        q.put((ts, buf, lt))                         # a file can wait: block instead of dropping
    q.put(STOP)


def process(det, q, drops, live):
    reported = 0
    while True:
        try:
            item = q.get(timeout=0.1)
        except queue.Empty:
            if live:
                det.close_until(time.time() - GRACE_S)
            continue
        if item is STOP:
            det.finish()
            return
        new, reported = drops[0] - reported, drops[0]
        det.packet(*item, dropped=new)


def run(det, iface=None, pcap=None, prefixes=()):
    """Run capture and processing threads until the file ends (or forever, live)."""
    q, stop, drops = queue.Queue(QUEUE_MAX), threading.Event(), [0]
    det.queue = q
    def capture():
        try:
            capture_file(pcap, q, stop) if pcap else capture_live(iface, prefixes, q, stop, drops)
        except Exception as e:                       # e.g. no capture capability: report it, end processing
            det.error = f"capture failed: {e!r}"
            traceback.print_exc()
            q.put(STOP)
    src = threading.Thread(target=capture, daemon=True)
    def work():
        try:
            process(det, q, drops, pcap is None)
        except Exception as e:                       # e.g. a model error: report it instead of dying silently
            det.error = f"processing failed: {e!r}"
            traceback.print_exc()
            stop.set()
    worker = threading.Thread(target=work, daemon=True)
    src.start()
    worker.start()
    try:
        worker.join()
    except KeyboardInterrupt:
        stop.set()
    return drops[0]


def suspects(talkers, cls, n=3):
    """The n sources that carry most of the predicted class's signature in this window: a port scanner
    touches many ports with few packets, so ranking by packets (top_sources) would miss it."""
    rows = [{"src_ip": ip, "packets": t[0], "dst_ports": len(t[2]), "connections": len(t[3]), "syn": t[1]}
            for ip, t in talkers.items()]
    key = RANK_BY.get(cls, "packets")
    tot = sum(r[key] for r in rows) or 1
    rows.sort(key=lambda r: (r[key], r["packets"]), reverse=True)
    return [{**r, "ranked_by": key, "share": round(r[key] / tot, 3)} for r in rows[:n]]


MODELS = ("mean", "xgb", "fre", "rf", "dt", "mlp")


def load_model(kind="mean", view="roqedge"):
    """The decision model: the deployed mean (default) or one model alone, for the live benchmark."""
    if kind != "mlp":
        from src.models.edge import EdgeModel
        return EdgeModel.load(kind, view)
    # Baseline only: PyTorch and pandas are in the dev image, never the runtime image.
    import pandas as pd
    import torch
    from src.models.mlp import MLP
    torch.set_num_threads(1)                      # one core, as the tree models
    m = MLP.load(f"models/mlp_{view}.pt")

    class Live:                                   # the (P, s_fuzzy, ambiguous) triple Detector expects
        def predict(self, X):
            P = m.predict_proba(pd.DataFrame(np.asarray(X, np.float32), columns=FEATURES))
            return P, np.zeros(len(P)), np.zeros(len(P), bool)
    return Live()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--iface")
    g.add_argument("--pcap")
    ap.add_argument("--protect", required=True, help="comma-separated protected prefixes, e.g. 10.10.0.0/24")
    ap.add_argument("--view", default="roqedge", choices=("roq", "roqedge"),
                    help="model view: roqedge for a TAP/SPAN in front of the hosts (default), roq on the host")
    ap.add_argument("--model", default="mean", choices=MODELS,
                    help="mean of XGBoost and FRE (deployed, default); the others are for benchmarking")
    a = ap.parse_args()
    prefixes = a.protect.split(",")
    det = Detector(load_model(a.model, a.view), protected(prefixes), lambda e: print(json.dumps(e), flush=True))
    run(det, a.iface, a.pcap, prefixes)


if __name__ == "__main__":
    main()
