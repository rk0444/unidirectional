# Technology Stack Specification: Unidirectional Edge Intrusion Detection System (v3)

**Changes in v3:**
- One version of each component is chosen (Python 3.11, PyTorch only, FastAPI + vanilla JS only).
- The primary benchmark target is a Docker container capped at 1 CPU and 512 MB RAM, and all documents now say so.
- Scapy has been removed from the capture hot path; `dpkt` + libpcap are used instead.
- Dashboard assets are served locally.
- MQTT-IoT-IDS2020, TensorFlow and React have been removed.

---

## 1. Stack Architecture Map

| Layer | Technologies | Responsibilities |
| :--- | :--- | :--- |
| **Capture & parsing** | libpcap via `pcapy-ng`, `dpkt`, `tcpdump`/`tshark` (inspection only), `tcpreplay` | Live capture from a passive TAP/SPAN interface or PCAP reading; header-only parsing |
| **Window features** | Python 3.11 standard library (`collections`, `math`), NumPy | Per-destination 1 s windows, 37 features, amortised O(1) per packet |
| **Data preparation** | Pandas, NumPy, `pyarrow`, `imbalanced-learn` | Window datasets, label join, temporal splits, SMOTE inside training folds |
| **Machine learning** | scikit-learn, XGBoost, custom FRE (NumPy + scikit-learn k-means), PyTorch CPU (MLP baseline only), joblib | RFE, DT/RF/XGBoost, FRE hybrid, MLP baseline, model files |
| **Dashboard** | FastAPI, Uvicorn, WebSockets, vanilla ES6 JavaScript, Chart.js, Tailwind CSS (pre-built) | Alert and telemetry streaming, charts |
| **Edge environment** | Docker (cgroup limits), optional 1 vCPU / 512 MB VM, optional Raspberry Pi 4, `psutil`, `resource` | Resource-capped execution and measurement |
| **Testbed & testing** | Docker Compose (internal network), `hping3`, `nmap` (port-scan traces, testbed only), `slowhttptest`, `iperf3`, `tc`, Scapy (test packet crafting), pytest | RoQ/Slowloris trace generation in isolation, unit and integration tests |

---

## 2. Languages & Runtimes

- **Python 3.11** is used for everything in the backend: capture, features, training, inference, buffer and API. It is pinned in `pyproject.toml` and in the Docker base image (`python:3.11-slim`).
- **C** is used only indirectly, through libpcap and the compiled parts of NumPy, scikit-learn and XGBoost. No custom C extensions are planned. If profiling shows that the feature extractor is the bottleneck, it can be moved to Cython, but only if that is measured as necessary.
- **JavaScript (ES6+), HTML5, CSS3** are used for the dashboard, with no frontend framework and no build step apart from the Tailwind CSS compilation.

---

## 3. Capture, Parsing & Feature Engineering

| Tool | Purpose | Notes |
| :--- | :--- | :--- |
| `libpcap` + `pcapy-ng` | Live capture with a kernel BPF filter (`ip and dst net <protected>`) | Releases the GIL while waiting for packets, so capture and processing threads overlap |
| `dpkt` | Fast header parsing of PCAP files and live packets | Much faster than Scapy for bulk parsing |
| `tcpreplay` | Replays PCAPs onto a veth/virtual interface at a controlled rate (`--pps`) | Used for the live demo and throughput tests |
| `tcpdump` / `tshark` | Manual inspection and capturing the testbed traces | Not part of the runtime pipeline |
| `ethtool` | `-K <if> gro off lro off gso off` on the capture interface | Gives real on-wire packet lengths |
| Custom `WindowAggregator` | 37 features per protected destination per 1 s window | Same code for offline and live modes |
| LycoSTand outputs (LYCOS-IDS2017) | Labels, flow baseline, direction ablation | Not used as window-model input |
| Scapy | Crafting packets for unit tests only | Not used in the capture path |

---

## 4. Data Preparation & Maths

- **NumPy / Pandas**: building window datasets, the packet-to-flow label join, and temporal splits.
- **pyarrow**: the Parquet engine Pandas uses for the window datasets (`data/windows/*.parquet`). Dev image only; the runtime never reads Parquet.
- **imbalanced-learn**: SMOTE, applied only inside training folds, as an alternative to class weights. Both options are compared.
- **SciPy**: optional. Euclidean distances are computed directly in NumPy (`np.linalg.norm`), so SciPy is not a runtime dependency.

---

## 5. Machine Learning

- **scikit-learn**: `DecisionTreeClassifier`, `RandomForestClassifier`, `RFECV`, `KMeans` (FRE prototypes), `StandardScaler`, `RandomizedSearchCV` with `GroupKFold` on time blocks, and the metrics (macro-F1, `classification_report`, confusion matrix, PR-AUC).
- **XGBoost**: `XGBClassifier(tree_method="hist", n_jobs=1)`.
- **FRE**: a custom `FREModel` class (trapezoids, Mamdani rules, centroid defuzzification, RF, k-means prototypes) written in NumPy and scikit-learn. `scikit-fuzzy` is optional and only used to cross-check during development.
- **PyTorch (CPU build)**: only for the MLP baseline, with an optional BiGRU stretch. It is **not** installed in the tree-model runtime image, so it cannot inflate those memory figures.
- **joblib**: model files that bundle the model, scaler, selected feature list and class list. Dev image only: the edge runtime loads the same models exported to NumPy arrays (`src/models/edge.py`), so scikit-learn, pandas and joblib are not in the runtime image. Together they cost about 100 MB of RSS (task 5.2).

---

## 6. Dashboard

- **FastAPI + Uvicorn** (single worker):
  - `WS /ws/events` — alerts, state changes, 1 Hz telemetry
  - `GET /api/v1/alerts?since=`
  - `GET /api/v1/telemetry`
  - `GET /api/v1/health`
- **WebSockets** are used; Server-Sent Events are not needed.
- **Frontend**: static HTML + ES6 modules + **Chart.js** for the entropy, burstiness, flag and buffer charts and the telemetry gauges. **Tailwind CSS** is compiled once with the standalone Tailwind CLI into a static `.css` file. No CDN is used at runtime, so the dashboard works without internet access.
- The dashboard is served on the **management interface only**, behind basic authentication or through an SSH tunnel.

---

## 7. Edge Deployment & Measurement

| Component | Configuration |
| :--- | :--- |
| **Docker (primary)** | `--cpus=1.0 --memory=512m --memory-swap=512m --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN`; `--network host` only in live mode |
| **VM (alternative)** | Ubuntu Server or Alpine in VirtualBox/QEMU with exactly 1 vCPU and 512 MB RAM |
| **Raspberry Pi 4 (optional)** | ARM reference, only if available |
| `taskset` / cgroups | Pin to one core (`taskset -c 0`) for native, non-Docker runs |
| `resource.getrusage` | Peak RSS (`ru_maxrss`), the authoritative memory metric |
| `psutil` | CPU % of the allowed core, sampled each second; current RSS for the dashboard |
| `tracemalloc` | Development only, to find Python-level allocation hot spots |
| `time.perf_counter()` | Per-packet processing cost (µs) and batched per-window inference latency (ms) |
| `/usr/bin/time -v`, `docker stats` | Cross-checks for peak memory and CPU |

---

## 8. Mapping to Objectives

| Objective | Stack elements |
| :--- | :--- |
| **1 – Unidirectional features** | libpcap/`pcapy-ng`, `dpkt`, custom `WindowAggregator`, NumPy, Pandas, LycoSTand outputs (ablation) |
| **2 – False-alarm suppression** | scikit-learn RF, custom FRE (NumPy fuzzy logic + k-means ED), per-destination `deque` decision buffer |
| **3 – Low-rate attacks** | Burstiness and dispersion features; Zenodo Slowloris traces; isolated Docker testbed with `hping3`, `nmap`, `slowhttptest`, `iperf3`, `tc` |
| **4 – Lightweight ML & edge** | scikit-learn (RFECV, DT, RF), XGBoost, PyTorch (MLP baseline), Docker 1-CPU/512 MB cap, `resource`, `psutil`, `perf_counter` |
| **5 – Dashboard** | FastAPI, Uvicorn, WebSockets, ES6 JavaScript, Chart.js, Tailwind CSS (pre-built) |

---

## 9. Pinned Dependencies (starting point)

```
# requirements-runtime.txt  (tree-model edge image; models run from exported arrays, src/models/edge.py)
numpy>=1.26,<3
xgboost-cpu>=2.1   # CPU-only build of xgboost (same import); avoids ~650 MB of CUDA/NCCL libs
dpkt>=1.9.8
pcapy-ng>=1.0.9
fastapi>=0.110
uvicorn[standard]>=0.29
psutil>=5.9

# requirements-dev.txt  (training, baselines, tests)
-r requirements-runtime.txt
pandas>=2.1
scikit-learn>=1.4
joblib>=1.3
imbalanced-learn>=0.12
torch>=2.2        # CPU wheel
scikit-fuzzy>=0.4 # optional cross-check
scapy>=2.5        # test packet crafting only
pytest>=8
matplotlib>=3.8
```
The exact versions used are frozen with `pip freeze` at the end of Week 1 and recorded in the report.
