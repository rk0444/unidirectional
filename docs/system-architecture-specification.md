# System Architecture Specification: Unidirectional Threat Monitoring & Edge Inference Pipeline

> Feature definitions, thresholds, schemas and targets are defined in the *System Design Specification*; this document refers to them rather than repeating them.

## 1. Architectural Principles & Layered Decomposition

The architecture follows four principles:

1. **Passive, one-way observation.** The sensor only receives a copy of traffic inbound to protected hosts. It never transmits on the monitored segment and never depends on return traffic.
2. **Bounded state.** Only per-window aggregates, keyed by protected destination IP, are kept. Nothing survives a 1-second window except, for each destination, the 5-value decision buffer and a 50-value history of 100 ms sub-bin counts. There is no TCP session table.
3. **One feature extractor, two modes.** The same code computes features from PCAP files (training and evaluation) and from live capture (demo). This removes any mismatch between training-time and serving-time features.
4. **Measured, not assumed, edge performance.** All resource figures are measured inside a container capped at 1 CPU core and 512 MB RAM.

The system is organised into four tiers:

```
+-----------------------------------------------------------------------------------+
|                    TIER 1: DATA CAPTURE & INGESTION                               |
|   - Passive TAP / SPAN interface (no IP address, ARP off, offloads disabled)      |
|   - libpcap capture thread  OR  PCAP file reader                                  |
|   - Header parser (dpkt): ts, 5-tuple, IP length, TCP flags, payload length       |
+-----------------------------------------------------------------------------------+
                                          | parsed headers (bounded queue)
                                          v
+-----------------------------------------------------------------------------------+
|                    TIER 2: WINDOW FEATURE EXTRACTION                               |
|   - Protected-destination filter                                                  |
|   - Per-destination tumbling 1 s windows with 10 x 100 ms sub-bins                |
|   - 37 features (volume, IAT, size, flags, entropy, dispersion, burstiness)       |
+-----------------------------------------------------------------------------------+
                                          | one vector per (window, destination)
                                          v
+-----------------------------------------------------------------------------------+
|                    TIER 3: CLASSIFICATION & DECISION                               |
|   - RFE-selected feature subset, standard scaler (for FRE / ED / MLP)             |
|   - Tree model (DT / RF / XGBoost) or FRE hybrid -> class probabilities           |
|   - Per-destination M = 5 decision buffer -> LEGITIMATE / WARNING / INCIDENT      |
+-----------------------------------------------------------------------------------+
                                          | alert events + telemetry
                                          v
+-----------------------------------------------------------------------------------+
|                    TIER 4: PRESENTATION & TELEMETRY                                |
|   - FastAPI: WebSocket /ws/events, REST /api/v1/{alerts,telemetry,health}         |
|   - Browser dashboard (vanilla JS + Chart.js + Tailwind, all assets served locally)|
+-----------------------------------------------------------------------------------+
```

---

## 2. End-to-End Data Flow

```
[TAP/SPAN live]  or  [PCAP file]
        |
        v
(Capture thread: libpcap, BPF filter "ip and dst net <protected prefixes>")
        |
        v
[Bounded queue, capacity 65,536 headers]  --overflow--> drop counter (telemetry)
        |
        v
(Processing thread: dpkt parse -> WindowAggregator.push)
        |
        |  every window boundary (1 s)
        v
[Matrix of feature vectors: one row per active protected destination]
        |
        v
(Batched model.predict_proba on all rows at once)
        |
        v
[Per-destination P_attack(t), class, s_fuzzy]
        |
        v
(Per-destination DecisionBuffer.update)
        |
        v
[State change or periodic update]  --> (FastAPI WebSocket broadcast) --> [Dashboard]
```

### Process Step Details
1. **Capture.** A capture thread reads packets with libpcap. libpcap releases the Python GIL while it waits for packets, so the processing thread can run in parallel. A kernel-level BPF filter discards traffic that is not addressed to protected prefixes before it reaches Python.
2. **Parsing.** Only headers are decoded: timestamp, src/dst IP, src/dst port, protocol, IP total length, TCP flags and TCP payload length.
3. **Windowing.** Packets update the `WindowState` of their destination in amortised O(1). When the capture clock crosses a 1-second boundary, every active destination's window is closed and converted to a 37-feature vector.
4. **Inference.** All closed windows are classified in **one batched call**. This is far cheaper than classifying rows one at a time, and per-window latency is measured on this batch.
5. **Decision buffer.** Each destination's buffer turns the per-window probability into a state (Design Spec §5.5).
6. **Presentation.** State changes and evidence are pushed as JSON (Design Spec §7.3) over WebSockets. Telemetry is pushed once per second.

**Offline mode (training and evaluation).** Steps 2–4 run directly over PCAP files, with no capture thread, so there are no drops and results are fully reproducible.

**Live demo mode.** Traffic is replayed onto a virtual interface with `tcpreplay` at a controlled rate (e.g. 1k–10k packets/s), or captured from a real TAP/SPAN port.

---

## 3. Module Specifications

### Module 1: Capture & Header Parser
- **Technology**: libpcap via `pcapy-ng`; `dpkt` for parsing. Scapy is used **only** for crafting test packets, never in the hot path, because it is too slow for sustained capture.
- **Interface setup**: the capture interface is put in promiscuous mode with no IP address and ARP disabled (`ip link set dev <if> arp off`). GRO, LRO and GSO are disabled with `ethtool -K <if> gro off lro off gso off` so that packet lengths are real on-wire sizes.
- **Privileges**: the process runs as a non-root user with only `CAP_NET_RAW` and `CAP_NET_ADMIN` (granted with `setcap`). In Docker, `--cap-add` alone is not enough for a non-root user: it only fills the bounding set, so the process's effective set stays empty (tested in Week 1). The runtime image therefore puts `setcap cap_net_raw,cap_net_admin+eip` on a separate interpreter, `python-capture`, which is used only for live capture and needs `--cap-add=NET_RAW --cap-add=NET_ADMIN`. Plain `python` keeps no capabilities. Capturing packets requires these capabilities, so the listener is *least-privilege*, not "unprivileged".
- **Overload behaviour**: the hand-off queue is bounded. When it is full, new headers are dropped and counted. Every window records its drop rate. Windows with a drop rate > 1% are flagged `degraded` in the alert payload, because dropped packets distort counts and entropy. This is a known limitation during very large floods.

### Module 2: Window Feature Extractor
- **Technology**: pure Python with `collections.Counter`, plus Welford running statistics. NumPy is used only when the batch matrix is built.
- **Features**: the 37 features defined in Design Spec §3.2.
- **State bound**: at most 1,024 destinations per window; further destinations are counted as `overflow`. The context history uses 110 numbers per destination (50 sub-bin counts and 10 × 6 window totals) and is dropped after 10 idle seconds.

### Module 3: Inference Engine
- **Technology**: training uses `scikit-learn` (DT, RF), `xgboost`, a custom FRE class (NumPy and scikit-learn k-means), and `joblib` for model files. The edge runtime does not load those files. Each trained model is exported once to an `.npz` file (`python -m src.models.edge`): the trees as flat NumPy node tables, the XGBoost booster in its own binary format, and FRE's corner points, scaler and prototypes as arrays. The runtime predicts from those with NumPy and XGBoost only (`src/models/edge.py`). The reason is memory: importing scikit-learn (which loads SciPy's stats and optimize packages) and pandas cost about 100 MB of RSS that prediction never uses, which put the process over the 200 MB target (task 5.2, `reports/edge_benchmark.md`). The export checks every model against the trained one on the test windows (largest difference 9e-15), and `tests/test_edge.py` repeats the check on small models.
- **Model artefact**: each exported model holds the selected feature names and, for FRE, the scaler, the membership corner points and the prototypes. The class order is checked at export. The runtime builds the feature matrix in `FEATURES` order, so the feature order is the same as in training.
- **Batching**: one batched call per window boundary, covering all active destinations. The deployed decision model is the mean of XGBoost and FRE (Design Spec §4; `src/models/ensemble.py` for evaluation, `src/models/edge.py` at the edge). It runs single-threaded: live batches are only a few rows, and a thread pool made FRE's forest about 4× slower per batch (102 → 26 ms).

### Module 4: Decision Buffer & State Machine
- **Technology**: `collections.deque(maxlen=5)` per destination (`src/engine/decision_buffer.py`). Buffers for destinations idle for more than 60 s are discarded.
- **Quiet seconds**: the window extractor emits no window for a second in which a destination received nothing. The buffer counts such a second as P = 0 (no traffic, no attack), so an incident clears down when the attack traffic stops instead of staying frozen until the destination is discarded. Added in task 4.1; the spec did not say.
- **Logic**: as in Design Spec §5.5 (weights, thresholds θ_W = 0.40 and θ_I = 0.70, persistence of 3 of 5 windows, hysteresis).

### Module 5: Dashboard Backend & Frontend
- **Backend**: FastAPI + Uvicorn (single worker), running in the same process as the detector or as a sidecar that reads from an in-memory queue.
- **Endpoints**:
  - `GET /api/v1/alerts?since=` — recent alerts (kept in a ring buffer of the last 1,000)
  - `GET /api/v1/telemetry` — current CPU, RSS, packet cost, inference latency and drop rate
  - `GET /api/v1/health` — status (`error` with the reason if the capture or processing thread failed), packets seen, uptime, alert count, connected clients and the last window
  - `WS /ws/events` — alert and telemetry stream
- **Frontend**: static HTML + ES6 JavaScript + Chart.js. Tailwind CSS is pre-built with the Tailwind standalone CLI and served locally, so the dashboard needs no internet access.

---

## 4. Deployment Architecture

### 4.1 Primary: resource-capped Docker container
```
docker run --rm --network host \
  --cpus=1.0 --memory=512m --memory-swap=512m \
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v $PWD/models:/app/models:ro ids-edge:latest \
  python-capture -m src.engine.detector
```
- `--memory-swap` equal to `--memory` disables swap, so memory figures are honest.
- Host networking is needed only in live mode; offline benchmarks run without it.

### 4.2 Alternative: 1 vCPU / 512 MB virtual machine
An Ubuntu Server or Alpine VM (VirtualBox or QEMU) provisioned with exactly 1 vCPU and 512 MB RAM, used to confirm that the Docker results hold without container overhead.

### 4.3 Optional: Raspberry Pi 4
Used only if one is available, as an ARM reference point. No objective depends on it.

### 4.4 Interfaces
- **Capture interface**: receive-only by configuration (no IP address, ARP off) and, ideally, by hardware (a passive TAP or a SPAN port that does not accept ingress).
- **Management interface**: a separate interface or VLAN that serves the dashboard. The dashboard is never exposed on the monitored segment.

---

## 5. Edge Benchmark Design

Every model is benchmarked in a **separate process** inside the same capped container, so that libraries loaded for one model (e.g. PyTorch for the MLP) do not inflate another model's memory figure.

| Metric | Method |
| :--- | :--- |
| Per-packet processing cost | `time.perf_counter()` around parse + `WindowAggregator.push` over a replayed PCAP; report mean, p50 and p99 in µs |
| Sustained throughput | `tcpreplay --pps=N` onto a veth pair at increasing N until the drop rate exceeds 0.1% |
| Per-window inference latency | `perf_counter()` around the batched `predict_proba` on real test windows; report p50 and p95 in ms |
| Peak memory | `resource.getrusage(RUSAGE_SELF).ru_maxrss` per model process, cross-checked with the RSS the live server reports (`psutil`) and with the container's cgroup `memory.peak` (the figure `docker stats` reads) under the same cap: 109 MB offline, 111 MB for the whole live server, 83–84 MB in the cgroup (task 5.2, `reports/edge_benchmark.md`). `/usr/bin/time -v` was not used: the runtime image has no GNU `time` |
| CPU | `psutil.Process().cpu_percent()` sampled each second, expressed as % of the single allowed core |
| Detection quality | macro-F1 and per-class recall on the same test split for every model |

**Results table (task 5.3; edge view; details and sources in `reports/results.md`)**

| Model | Macro-F1 | Peak RSS (MB) | Window inference p95, 32 dests (ms) | CPU % of 1 core at 10k pps | Model file size (MB) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Decision Tree | 0.925 | 72 | 0.23 | 45 | 0.02 |
| Random Forest (RFE) | 0.950–0.952 | 79 | 1.61 | 46 | 1.7 |
| XGBoost (RFE) | 0.958–0.959 | 109 | 2.22 | 42 | 0.4 |
| FRE hybrid | 0.947–0.951 | 76 | 2.24 | 41 | 1.0 |
| **XGBoost + FRE (deployed)** | 0.956 | 109 (111 whole server) | 3.88 | **44** (36 in task 5.2) | 1.4 |
| MLP (PyTorch, CPU) | 0.801 | 386 | 1.01 | 58 (dev image) | 0.08 |

Macro-F1 ranges are over 3 seeds. Live CPU: one protected destination, one run per model (`reports/edge_benchmark.md`, "Live CPU per model"); differences between the tree models are within host noise. The MLP's 386 MB is the offline benchmark process; the live MLP server peaked at 425 MB.

**Sanity measurement from the reference implementation** (development machine): a 100-tree RF with depth ≤ 12 on 16 features took about 3.9 ms per batch of 32 windows. Process peak RSS after loading scikit-learn and the model was about 161 MB. This is why the RSS target is ≤ 200 MB rather than the 86–113 MB reported in prior work for tree models (Rios et al., SAC 2024, Table 6).

---

## 6. Security, Resilience & Isolation

- **No transmission on the monitored segment**: guaranteed by the passive TAP or SPAN hardware, plus interface configuration (no IP, ARP off). Setting `txqueuelen 0` does **not** disable transmission and is not relied on. A BPF filter only selects which packets are captured; it is not a read-only mode.
- **No external network calls**: feature extraction, inference and scoring run entirely locally. Dashboard assets are served locally. The system is *self-contained*, not "air-gapped", because the dashboard is reachable over the management interface.
- **Management hardening**: Uvicorn binds to the management interface only, the dashboard sits behind a reverse proxy with basic authentication (or on localhost with SSH port forwarding), and model files are mounted read-only.
- **Daemon recovery**: Docker `--restart unless-stopped` or a `systemd` unit with `Restart=always`. A restart loses at most the in-progress window and the 5-window buffers, which refill within 5 s.
- **Known limitations** (documented in the report):
  - Packet drops during extreme floods distort features; this is mitigated by drop-rate flagging.
  - Encrypted or payload-level attacks are out of scope.
  - An attacker who knows the features could shape traffic to evade them (adversarial evasion is not evaluated).
