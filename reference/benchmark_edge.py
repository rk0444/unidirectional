# tests/benchmark_edge.py
"""Edge benchmark. Run inside the capped container:
    docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m ids-edge \
        python -m tests.benchmark_edge models/rf_rfe.joblib data/test_windows.npz

Measures, separately:
  1. per-packet processing cost (parse + feature update), microseconds
  2. per-window inference latency for a batch of active destinations, milliseconds
  3. peak resident memory of the whole process (ru_maxrss), MB
"""
import resource
import sys
import time

import joblib
import numpy as np


def pct(a, q):
    return float(np.percentile(a, q))


def bench_inference(model, X, batch=32, warmup=20):
    for i in range(warmup):                       # warm caches / lazy init
        model.predict_proba(X[i * batch % len(X):][:batch])
    lat = []
    for i in range(0, len(X) - batch + 1, batch):
        t0 = time.perf_counter()
        model.predict_proba(X[i:i + batch])
        lat.append((time.perf_counter() - t0) * 1000.0)
    return np.array(lat)


def bench_packets(packets, aggregator_factory):
    agg = aggregator_factory()
    t0 = time.perf_counter()
    for p in packets:
        agg.push(p)
    dt = time.perf_counter() - t0
    return dt / len(packets) * 1e6, len(packets) / dt       # us/packet, packets/s


def peak_rss_mb():
    # Linux reports ru_maxrss in KiB
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


if __name__ == "__main__":
    model_path, data_path = sys.argv[1], sys.argv[2]
    model = joblib.load(model_path)
    X = np.load(data_path)["X"]                   # real held-out window vectors, RFE-selected columns
    lat = bench_inference(model, X)
    print("--- EDGE BENCHMARK ---")
    print(f"Window inference (batch=32): p50 {pct(lat, 50):.2f} ms | p95 {pct(lat, 95):.2f} ms | p99 {pct(lat, 99):.2f} ms")
    print(f"Peak RSS (whole process):    {peak_rss_mb():.1f} MB")
