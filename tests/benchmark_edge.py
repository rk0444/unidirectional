"""Task 5.2: edge benchmark, one model per process (ported from reference/benchmark_edge.py).

Run inside the capped container (repo root mounted read-only at /app/data, /app/models):
    docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m -v ...:/app/models:ro -v ...:/app/data:ro \
        ids-edge python -m tests.benchmark_edge xgb_roqedge data/bench/test_roqedge.npz --pcap data/raw/demo/demo.pcap

<model> is <kind>_<view>: kind dt | rf | xgb | fre | mean (the deployed decision model: XGBoost + FRE),
or mlp (the PyTorch baseline: run it in the dev image, ids-dev, with the same caps).
The windows file is made once on the dev machine:
    python -m tests.benchmark_edge --export roqedge data/bench/test_roqedge.npz

Measures, in this order (so the packet list does not count in the model's RSS):
  1. model size on disk and load time
  2. per-window inference for batches of 1 and 32 destinations (exported models, as live), ms
  3. peak RSS after loading the model and running inference (ru_maxrss), MB
  4. per-packet cost of the live path (Detector.packet: parse, resegment, window update, source count),
     with a no-cost model so window inference is not included, µs; then the peak RSS again

Throughput, CPU % and the RSS of the whole server process come from the live test (testbed/bench/).
"""
import argparse
import json
import os
import time

import numpy as np

from src.features.window_features import FEATURES
from src.labels.window_labels import CLASSES

BATCHES = (1, 32)
N_BATCHES = 300
SNAPLEN = 160                                     # as live capture (src/engine/detector.py)


def pct(a, q):
    return float(np.percentile(a, q))


def peak_rss_mb():
    import resource                               # Linux only: the benchmark runs in the container
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0       # KiB on Linux


def load(name):
    """predict(X) for a model name as the live detector runs it (src/models/edge.py), plus its files."""
    from src.models.edge import EdgeModel
    kind, view = name.split("_", 1)
    if kind == "mlp":                             # baseline, dev image only (PyTorch is not in the runtime image)
        import pandas as pd
        import torch
        from src.models.mlp import MLP
        torch.set_num_threads(1)                  # one core, as the tree models
        m = MLP.load(f"models/mlp_{view}.pt")
        return (lambda X: m.predict_proba(pd.DataFrame(X, columns=FEATURES))), [f"models/mlp_{view}.pt"]
    files = [f"models/edge_{k}_{view}.npz" for k in (("xgb", "fre") if kind == "mean" else (kind,))]
    return EdgeModel.load(kind, view).predict, files


def bench_inference(predict, X, batch):
    lat = []
    for i in range(N_BATCHES + 10):
        j = i * batch % (len(X) - batch)
        t = time.perf_counter()
        predict(np.array(X[j:j + batch]))         # as the detector: a fresh array per window
        if i >= 10:                               # warm-up
            lat.append((time.perf_counter() - t) * 1000)
    return np.array(lat)


class NoModel:
    def predict(self, X):
        n = len(X)
        P = np.zeros((n, len(CLASSES)))
        P[:, 0] = 1
        return P, np.zeros(n), np.zeros(n, bool)


def bench_packets(pcap, prefixes):
    from src.capture.pcap_reader import iter_pcap
    from src.engine.detector import Detector, protected
    pkts = [(ts, buf[:SNAPLEN], lt) for _, ts, buf, lt in iter_pcap(pcap)]
    det = Detector(NoModel(), protected(prefixes), lambda e: None)
    cost = np.empty(len(pkts))
    for i, p in enumerate(pkts):
        t = time.perf_counter()
        det.packet(*p)
        cost[i] = time.perf_counter() - t
    return cost * 1e6


def export(view, out):
    from src.models.train import windows
    df = windows(view)
    X = df.loc[df["split"] == "test", FEATURES].to_numpy(np.float64)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    np.savez_compressed(out, X=X)
    print(f"{len(X):,} test windows -> {out}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("model", nargs="?")
    ap.add_argument("windows")
    ap.add_argument("--export", metavar="VIEW", help="write the test windows of VIEW to the windows file")
    ap.add_argument("--pcap", help="packets for the per-packet benchmark")
    ap.add_argument("--protect", default="10.10.0.0/24")
    a = ap.parse_args()
    if a.export:
        return export(a.export, a.windows)
    if not a.model:
        ap.error("model is required unless --export is given")
    X = np.load(a.windows)["X"]
    t = time.perf_counter()
    predict, files = load(a.model)
    r = {"model": a.model, "size_mb": round(sum(os.path.getsize(f) for f in files) / 2**20, 2),
         "load_s": round(time.perf_counter() - t, 2)}
    for b in BATCHES:
        lat = bench_inference(predict, X, b)
        r[f"infer_b{b}_ms"] = {"p50": round(pct(lat, 50), 2), "p95": round(pct(lat, 95), 2), "p99": round(pct(lat, 99), 2)}
    r["rss_model_mb"] = round(peak_rss_mb(), 1)
    if a.pcap:
        c = bench_packets(a.pcap, a.protect.split(","))
        r["pkt_us"] = {"n": len(c), "mean": round(float(c.mean()), 2), "p50": round(pct(c, 50), 2), "p99": round(pct(c, 99), 2),
                       "pps_1core": round(1e6 / float(c.mean()))}
        r["rss_with_packets_mb"] = round(peak_rss_mb(), 1)
    print(f"--- EDGE BENCHMARK: {a.model} ---")
    for k, v in r.items():
        print(f"{k:>20}: {v}")
    print("RESULT " + json.dumps(r), flush=True)


if __name__ == "__main__":
    main()
