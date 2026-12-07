# Step-by-Step Implementation Plan: Unidirectional Threat Detection & Monitoring System

## 1. Roadmap

A 10-week plan in five phases. Every target referred to here is defined in the *System Design Specification* §6. The main change from the earlier plan is that building **window-level training data from raw PCAPs**, including labelling, now has its own scheduled time (Phase 2). Without that work the models could not be used on the live pipeline.

```
+-----------------------------------------------------------------------------------+
| PHASE 1: ENVIRONMENT, DATA ACQUISITION & FEATURE EXTRACTOR (Weeks 1-2)           |
|   - Python 3.11 + Docker 1-CPU/512 MB cap; download & verify datasets            |
|   - Header parser + per-destination 1 s WindowAggregator (37 features) + tests   |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| PHASE 2: LABELLED WINDOW DATASETS & BASELINES (Weeks 3-4)                        |
|   - Packet->flow label join, window labelling, RoQ testbed traces                 |
|   - Temporal splits; EDA; DT/RF/XGB baselines; LYCOS flow baseline & ablation     |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| PHASE 3: RFE, TUNING, FRE HYBRID & MLP BASELINE (Weeks 5-6)                       |
|   - RFECV over 37 window features; tuned DT/RF/XGB                                |
|   - FRE (fuzzy + RF + Euclidean prototypes); MLP (PyTorch CPU)                    |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| PHASE 4: DECISION BUFFER & LIVE PIPELINE (Weeks 7-8)                              |
|   - Per-destination M = 5 buffer, state machine, threshold tuning (FPR vs delay)  |
|   - Live capture thread, bounded queue, drop accounting, FastAPI WebSocket API    |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| PHASE 5: DASHBOARD, EDGE BENCHMARKS & REPORT (Weeks 9-10)                         |
|   - Dashboard UI; capped-container benchmarks for all models                     |
|   - Final experiments, report, demo (week 10 keeps 2-3 days of slack)            |
+-----------------------------------------------------------------------------------+
```

### Repository layout
```
ids-unidirectional/
├── data/                  # raw/ (PCAPs, CSVs - not in git), windows/ (parquet), splits/
├── models/                # per RoQ view: dt_<view>.joblib, rf_<view>.joblib, xgb_<view>.joblib, fre_<view>.joblib, mlp_<view>.pt; edge_<kind>_<view>.npz (edge runtime)
├── src/
│   ├── capture/           # pcap_reader.py, live_capture.py, parser.py
│   ├── features/          # window_features.py (WindowAggregator)
│   ├── labels/            # flow_join.py, window_labels.py
│   ├── models/            # train.py, rfe.py, fre.py, mlp.py, evaluate.py
│   ├── engine/            # decision_buffer.py, detector.py (pipeline orchestration)
│   └── dashboard/         # server.py (FastAPI), static/ (html, js, css)
├── testbed/               # docker-compose.yml (internal network), roq_pulse.sh, slowloris.sh
├── tests/                 # test_parser.py, test_features.py, test_buffer.py, benchmark_edge.py
├── docker/                # Dockerfile.runtime, Dockerfile.dev
└── reports/               # figures, result tables
```

---

## 2. Phase-by-Phase Tasks & Deliverables

### Phase 1: Environment, Data Acquisition & Feature Extractor (Weeks 1–2)

**Tasks**
- **1.1** Set up the repository. Pin Python 3.11. Build `Dockerfile.runtime` (tree models only, no PyTorch) and `Dockerfile.dev`. Check that the cap works by running a memory hog and confirming the container is OOM-killed at 512 MB.
- **1.2** Download the CIC-IDS2017 PCAPs, the LYCOS-IDS2017 flows and the Zenodo Slowloris traces. Work through the **verification checklist** (Datasets & Models Spec §6), and record the confirmed counts and citations.
- **1.3** Implement the header parser (`dpkt`). Per packet it outputs ts, 5-tuple, IP length, payload length and flags. Non-IP packets and fragments are handled explicitly; non-first fragments are counted with their ports set to 0.
- **1.4** Implement `WindowAggregator`: per-destination tumbling 1 s windows, 10 sub-bins, the 50-sub-bin context history and the 37 features (reference code in Design Spec Appendix A).
- **1.5** Write unit tests with hand-computed expected values: IAT statistics, size bins, flag counts, normalised entropy (all-identical → 0, all-distinct → 1), window boundaries, sub-bin CV for a synthetic burst, and identical output for the same packets via the PCAP path and the live path.

**Deliverables**
- `src/capture/parser.py`, `src/features/window_features.py`
- `tests/test_features.py`, all passing
- A measured per-packet cost (µs) on the dev machine, logged
- The completed dataset verification checklist

### Phase 2: Labelled Window Datasets & Baselines (Weeks 3–4)

**Tasks**
- **2.1** Packet labelling: join packets to LYCOS flows by 5-tuple (either orientation) and time interval, with a fallback to attacker IPs and time ranges. Spot-check 100 random packets per class by hand in Wireshark.
- **2.2** Window labelling (Design Spec §3.3): label by majority attack fraction ≥ 0.5, mark `MIXED` windows, label quiet in-episode RoQ windows as `ROQ`, and map source labels to the 6 project classes.
- **2.3** Build the isolated RoQ testbed (`testbed/docker-compose.yml`, `internal: true`) with benign web and iperf3 clients, then generate the (T, ON) grid with logged episode times. Record legitimate throughput with and without the attack.
- **2.4** Create window datasets (parquet) for CIC-IDS2017, the Slowloris traces and RoQ. Make the temporal splits (70 / 10 / 20 per day or trace, 60 s purge gaps), the held-out Slowloris environment and the held-out RoQ configuration.
- **2.5** EDA: per-class feature distributions. Confirm or reject the expected signatures (Design Spec §3.2 table). Run the dataset-identity check on benign windows.
- **2.6** Baselines on all 37 features: DT, RF and XGBoost with default parameters and class weights.
- **2.7** LYCOS flow-level baseline plus the **direction ablation** (all flow features vs forward-only).

**Deliverables**
- `src/labels/*.py`, `data/windows/*.parquet`, `data/splits/*.json`
- `testbed/` with generation scripts and an episode log
- An EDA notebook and figures
- Baseline results table (window level and flow level), and the direction-ablation result

### Phase 3: RFE, Tuning, FRE Hybrid & MLP Baseline (Weeks 5–6)

**Tasks**
- **3.1** RFECV with an RF estimator over the 37 window features (37 → 5), scored on macro-F1, using blocked `GroupKFold` on the training split only. Plot macro-F1 against the number of features. Evaluate k ∈ {8, 12, 16, 20}.
- **3.2** Tune DT, RF and XGBoost (`RandomizedSearchCV`, search spaces in Datasets & Models Spec §3) on the selected features. Compare SMOTE with class weights, applying both inside the folds only.
- **3.3** Implement `FREModel`:
  - trapezoid corner points from training percentiles;
  - the 9-rule Mamdani base giving s_fuzzy;
  - an RF on features ‖ memberships ‖ s_fuzzy;
  - the ambiguity test;
  - k-means prototypes (k = 5 per class) on z-scored features;
  - the blended ED probabilities.

  Run the stage ablation: RF → RF + fuzzy → full FRE.
- **3.4** Train the MLP (PyTorch CPU) with the configuration in Datasets & Models Spec §3.5.
- **3.5** Evaluate every model on the test splits: macro-F1, per-class recall (especially `SLOW_HTTP` and `ROQ`), cross-environment Slowloris and held-out RoQ.

**Deliverables**
- Per RoQ sensor view (`roq`, `roqedge`): `models/dt_<view>.joblib`, `models/rf_<view>.joblib`, `models/xgb_<view>.joblib`, `models/fre_<view>.joblib`, `models/mlp_<view>.pt`
- The RFE curve, the selected feature list and the tuned hyperparameters
- A model evaluation report against the window-level targets (macro-F1 ≥ 0.95; recall ≥ 0.90 for `SLOW_HTTP` and `ROQ`), with results reported as measured even if a target is missed

### Phase 4: Decision Buffer & Live Pipeline (Weeks 7–8)

**Tasks**
- **4.1** Implement `DecisionBuffer` (Design Spec Appendix B), one per destination, with idle eviction after 60 s.
- **4.2** Write unit tests:
  - a single spike → at most WARNING;
  - a sustained attack → INCIDENT in the 3rd window;
  - hysteresis clear-down after 3 calm windows;
  - a fuzzy-only warning;
  - warm-up renormalisation.
- **4.3** Tune thresholds on the **validation** split. Sweep θ_W, θ_I and the k-of-M persistence, and plot incident FPR against median detection delay. Choose the operating point that meets FPR ≤ 0.085% with the lowest delay, then report its test-split results: incident FPR, false incidents per host-hour, episode detection rate, delay p50/p95. (Done: the §5.5 defaults were kept because they already meet every validation target; the reason is in Design Spec §6.1.)
- **4.4** Build the live pipeline:
  - a `pcapy-ng` capture thread with a BPF filter;
  - a bounded queue (65,536) with a drop counter;
  - a processing thread;
  - batched inference at each window boundary with the decision model (`src/models/ensemble.py`: mean of XGBoost and FRE, Design Spec §4; since task 5.2 the edge runs it from exported arrays, `src/models/edge.py`);
  - the degraded-window flag when drops exceed 1%.
- **4.5** Write the FastAPI server: `/ws/events` and the REST endpoints, using the alert payload schema from Design Spec §7.3.

**Deliverables**
- `src/engine/decision_buffer.py`, `src/engine/detector.py`, `src/dashboard/server.py`
- `tests/test_buffer.py`
- The FPR-vs-delay trade-off plot and the chosen thresholds
- An end-to-end demo that replays a PCAP with `tcpreplay` and shows alerts arriving over WebSocket

### Phase 5: Dashboard, Edge Benchmarks & Report (Weeks 9–10)

**Tasks**
- **5.1** Build the dashboard UI (vanilla JS, Chart.js and pre-built Tailwind): live incident feed, decision-buffer panel, evidence time series and telemetry gauges (CPU % of the core, RSS, µs/packet, ms/window, drop rate).
- **5.2** Run the edge benchmarks in the capped container (`--cpus=1.0 --memory=512m --memory-swap=512m`), one process per model, plus the deployed decision model (XGBoost + FRE together), covering:
  - per-packet cost;
  - sustained throughput, raising the `tcpreplay --pps` rate until drops exceed 0.1%;
  - per-window inference p50/p95;
  - peak RSS;
  - CPU %;
  - model size.

  Optionally repeat on the 1 vCPU / 512 MB VM, and on a Raspberry Pi 4 if one is available.

  *Outcome:* `reports/edge_benchmark.md`. Every target is met: 18.8 µs per packet, 25,000 packets/s sustained, 3.9 ms p95 per window, 111 MB RSS. Meeting the memory target needed one change: the runtime predicts from models exported to NumPy arrays (`src/models/edge.py`), without scikit-learn and pandas, which cost about 100 MB of RSS. The optional VM and Raspberry Pi runs were not done.
- **5.3** Fill in the results tables and compare them with the literature reference values (cited, clearly labelled as prior work).

  *Outcome:* `reports/results.md`, and the Architecture Spec §5 results table. Every §6.1 target is met on the test split, with two qualifications: macro-F1 falls below 0.95 without the easy testbed scan run, and cross-environment false alarms stay high. The §6.2 literature values were checked against the three source papers. Three values were not in any of them (99.77% accuracy, FPR 0.085%, 1.27 ms/packet) and were replaced with the values the papers report.
- **5.4** Write the report:
  - limitations: out-of-scope attack classes, drops under extreme floods, adversarial evasion, dataset bias;
  - future work: MQTT, BiGRU, adaptive thresholds.

  *Outcome:* `reports/final-report.md`. It covers the design, data and protocol, the results per objective, the cited comparison with prior work, the limitations (the four listed above, plus validity threats and single hardware) and future work. Every number links to its phase report.
- **5.5** Prepare the demo script and slides. Keep 2–3 days of slack.

**Deliverables**
- `src/dashboard/static/`
- `reports/edge_benchmark.md`
- The final report, presentation slides and a recorded demo

---

## 3. Validation Matrix

| Test | Target | Method |
| :--- | :--- | :--- |
| Window macro-F1 | ≥ 0.95 | Temporal hold-out test split (CIC-IDS2017 + Slowloris + RoQ) |
| `SLOW_HTTP`, `ROQ` recall | ≥ 0.90 each | Same split |
| Cross-environment Slowloris recall | ≥ 0.85 (stretch) | Held-out environment trace |
| Incident FPR | ≤ 0.085% of benign windows | Held-out benign windows after the decision buffer |
| Episode detection / delay | ≥ 95% / median ≤ 5 s | Test-split attack episodes |
| Per-packet processing | ≤ 50 µs mean, ≤ 200 µs p99 | `perf_counter` around parse + push over a replayed PCAP |
| Sustained throughput | ≥ 10,000 packets/s with < 0.1% drops | `tcpreplay --pps` sweep in the capped container |
| Window inference | ≤ 50 ms p95 (tree models) | Batched `predict_proba` on real test windows |
| Peak RSS | ≤ 200 MB (stretch ≤ 128 MB) | `ru_maxrss` per model process, cross-checked with the live server's RSS and the container's cgroup memory peak (task 5.2) |
| RFE subset loss | ≤ 1 pp macro-F1 against all 37 features | Test split |
| Direction ablation | Report Δ macro-F1 (hypothesis: ≤ 1 pp) | LYCOS flows: forward-only vs bidirectional |
| Dashboard delay | ≤ 1 s after window close | Timestamped WebSocket messages |

### Edge benchmark script
This is the planning version. The script as built in task 5.2 is `tests/benchmark_edge.py`: it takes `<kind>_<view>` and the exported runtime models (`src/models/edge.py`), not joblib files, which the runtime image cannot load. It also measures the per-packet cost through `Detector.packet`.

```python
# tests/benchmark_edge.py
"""Run inside the capped container, one model per process:
    docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m ids-edge \
        python -m tests.benchmark_edge models/rf_roq.joblib data/splits/test_windows.npz
"""
import resource
import sys
import time

import joblib
import numpy as np


def bench_inference(model, X, batch=32, warmup=20):
    """Latency of one batched predict_proba call (one window boundary, `batch` active destinations)."""
    for i in range(warmup):
        model.predict_proba(X[(i * batch) % len(X):][:batch])
    lat = []
    for i in range(0, len(X) - batch + 1, batch):
        t0 = time.perf_counter()
        model.predict_proba(X[i:i + batch])
        lat.append((time.perf_counter() - t0) * 1000.0)
    return np.array(lat)


def bench_packets(packets, aggregator_factory):
    """Per-packet cost of WindowAggregator.push (pass pre-parsed packets; time the parser separately)."""
    agg = aggregator_factory()
    t0 = time.perf_counter()
    for p in packets:
        agg.push(p)
    dt = time.perf_counter() - t0
    return dt / len(packets) * 1e6, len(packets) / dt      # µs/packet, packets/s


def peak_rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0   # Linux: KiB -> MB


if __name__ == "__main__":
    model = joblib.load(sys.argv[1])
    X = np.load(sys.argv[2])["X"]            # real held-out windows, RFE-selected columns
    lat = bench_inference(model, X)
    print("--- EDGE BENCHMARK ---")
    print(f"Window inference (batch=32): p50 {np.percentile(lat, 50):.2f} ms | "
          f"p95 {np.percentile(lat, 95):.2f} ms | p99 {np.percentile(lat, 99):.2f} ms")
    print(f"Peak RSS (whole process):    {peak_rss_mb():.1f} MB")
```

**What changed from the earlier script**
- It measures **per-window batched inference** instead of calling one prediction "per-packet latency".
- It reports **peak** RSS (`ru_maxrss`) instead of the RSS after the loop.
- It uses real test windows instead of random data.
- It warms up before timing and reports percentiles, not only mean and max.
- It times the packet path separately.

**Sanity run on the dev machine**:
- feature update ≈ 2 µs per packet (parsing excluded);
- 100-tree RF ≈ 3.9 ms per batch of 32 windows;
- peak RSS ≈ 161 MB after loading scikit-learn and the model.

---

## 4. Risk Register

| Risk | Impact | Probability | Mitigation |
| :--- | :--- | :--- | :--- |
| **Packet-to-flow label join fails** (missing identifiers or timestamps in the LYCOS release) | High | Medium | Fall back to published attacker IPs and time ranges; spot-check labels by hand in Wireshark; record the remaining label noise as a limitation |
| **Train/serve feature mismatch** | Critical | Low (by design) | One `WindowAggregator` for both offline and live modes; a unit test asserts identical vectors; model files store the feature list and order |
| **Temporal leakage inflates scores** | High | Medium | Blocked temporal splits with purge gaps; SMOTE inside training folds only; no random shuffling of windows |
| **Slow attacks diluted in windows** | High | Low | Per-destination windows; `small_psh_ratio` and dispersion features; recall tracked per class |
| **RoQ suppressed by the decision buffer** | High | Medium | Sub-bin and 5-second context burstiness features; parameter sweep including T > 1 s; held-out configuration |
| **Python throughput too low for live traffic** | Medium | Medium | `dpkt` + libpcap instead of Scapy; kernel BPF filter; batched inference; the claim is a measured rate, not line rate; Cython for the hot loop only if profiling requires it |
| **Memory cap exceeded** | Medium | Medium | Bounded queue and destination cap; bounded tree depth; PyTorch kept out of the runtime image; peak RSS measured in every run |
| **Packet drops during floods distort features** | Medium | Medium | Drop counting per window; windows with > 1% drops flagged `degraded` and shown on the dashboard; documented as a limitation |
| **Dataset-identity bias** (model learns the source, not the attack) | Medium | Medium | Benign background inside every testbed; per-source results; dataset-identity check |
| **Fuzzy and RF predictions conflict** | Low | Medium | Defined ambiguity test followed by Euclidean prototype resolution; stage ablation shows whether it helps |
| **Testbed traffic escaping** | High | Low | Docker `internal: true` network, no host-network attackers, rate limits; spoofing only inside the isolated network |
| **Schedule overrun** | Medium | Medium | BiGRU, Edge-IIoTset and the Raspberry Pi are optional; MQTT dropped; 2–3 days of slack in Week 10 |
