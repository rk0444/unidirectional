# AI-Based Cyber-Threat Detection via Unidirectional IP Traffic Analysis

A passive intrusion detector that sees **only inbound traffic** to a set of protected hosts, never the replies, and reads **packet headers only**. Every second it summarises the traffic to each protected host in 37 features and classifies that window into six classes: benign, volumetric DoS, slow HTTP, Reduction-of-Quality (RoQ) pulsing, port scan or brute force. A 5-window decision buffer turns those scores into incidents, which a local web dashboard shows live. The whole detector runs on one CPU core with 512 MB of RAM.

**Full write-up:** [`reports/final-report.md`](reports/final-report.md).

## Results

All numbers are project measurements on the temporal test split, for the deployed model (the mean of XGBoost and FRE). Targets are from Design Spec §6.1; sources and caveats are in [`reports/results.md`](reports/results.md).

| | Target | Measured |
| :--- | :--- | :--- |
| Window macro-F1 | ≥ 0.95 | 0.958 (victim view) / 0.956 (edge view); 0.942 / 0.932 without the easy testbed scans |
| Slow-HTTP and RoQ recall | ≥ 0.90 | 0.91–0.93 and 0.99–1.00 |
| Attack runs detected | ≥ 95% | 34 / 34 |
| Median detection delay | ≤ 5 s | 3 s |
| Incident false-positive rate | ≤ 0.085% of benign windows | 0.014–0.032% |
| Per-packet cost | ≤ 50 µs | 18.8 µs |
| Sustained throughput | ≥ 10,000 packets/s, < 0.1% drops | 25,000 packets/s, 0 drops |
| Inference per window | ≤ 50 ms p95 | 3.9 ms for 32 hosts |
| Memory, whole process | ≤ 200 MB | 111 MB |
| Dashboard alert delay | ≤ 1 s | 0.26 s at most |

Resource numbers were measured in Docker capped at `--cpus=1.0 --memory=512m --memory-swap=512m`.

**Main weakness:** generalisation to an unseen network. On the held-out MAN-IF Slowloris trace, the attack is found, but 21% of benign seconds (edge view) end up in a false incident. Limitations and future work are in the final report, §6–7.

## How it works

```
capture thread ──(bounded queue, drops counted)──► processing thread
  libpcap, 160 B snaplen, BPF       parse → resegment → 1 s windows per host (37 features)
  or a PCAP file                    → mean of XGBoost and FRE → decision buffer per host
                                    → alert events → FastAPI + WebSocket → dashboard
```

- **One feature path.** Live capture and PCAP files run through the same parser and `WindowAggregator`, so training never uses a feature the live sensor can't produce.
- **Temporal evaluation.** Windows are split by time with purge gaps, never shuffled. Two sets are never trained on: one Slowloris network and one RoQ setting.
- **Small runtime.** Trained models are exported once to NumPy arrays and an XGBoost booster file. The edge runtime needs neither scikit-learn nor pandas.

Data: CIC-IDS2017 with LYCOS-IDS2017 flow labels, the distributed Slowloris traces of Zenodo 8316038, and two Docker testbeds built for this project (RoQ pulsing and port scans).

## Repository layout

| Path | Contents |
| :--- | :--- |
| `src/capture/` | Header parser (dpkt) and PCAP reader |
| `src/features/` | `WindowAggregator`: the 37 window features |
| `src/labels/` | Packet and window labelling for every source |
| `src/datasets/` | Window building, temporal splits, EDA |
| `src/models/` | Training, RFE, tuning, FRE, MLP, evaluation, the mean model, edge export |
| `src/engine/` | Decision buffer, live detector, incident metrics, threshold sweep |
| `src/dashboard/` | FastAPI server and the dashboard (`static/`: vanilla JS, Chart.js, pre-built Tailwind) |
| `tests/` | pytest suite, plus the edge benchmark `tests/benchmark_edge.py` |
| `testbed/` | Docker testbeds (RoQ, port scan), the end-to-end demo and the throughput benchmark |
| `docker/` | Runtime image (`ids-edge`) and dev image (`ids-dev`) |
| `docs/` | Specifications: start with `system-design-specification.md` and `step-by-step-implementation-plan.md` |
| `reports/` | Results of every task, with raw outputs |
| `reference/` | The tested reference code the implementation was ported from |

Datasets, PCAPs, window files, model files and virtual environments are not committed.

## Setup

Python 3.11. On Windows:

```
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -q
```

`pcapy-ng` is skipped on Windows, because it needs MSVC and the Npcap SDK. Live capture runs in Docker or WSL 2 instead.

Docker images:

```
docker build -f docker/Dockerfile.runtime -t ids-edge .
docker build -f docker/Dockerfile.dev -t ids-dev .
```

The runtime image has no PyTorch, scikit-learn or pandas. It runs as a non-root user. For live capture it uses `python-capture`, a copy of the interpreter with only the `NET_RAW` and `NET_ADMIN` capabilities (`reports/environment-check.md`).

## Reproduce the pipeline

The raw data goes in `data/raw/`. Where to get it, and the checks it must pass, are in `reports/dataset-verification.md`. Each step writes the report named next to it.

| Step | Command | Report |
| :--- | :--- | :--- |
| Build windows | `python -m src.datasets.build_windows cic` (also `slowloris`, `roq`, `scan`) | `window-datasets.md` |
| Temporal splits | `python -m src.datasets.splits` | `window-datasets.md` |
| EDA | `python -m src.datasets.eda` | `eda.md` |
| Baselines | `python -m src.models.train` | `baselines.md` |
| Flow baseline and direction ablation | `python -m src.models.flow_baseline` | `flow-baseline.md` |
| RFE, tuning, FRE, MLP | `python -m src.models.rfe`, `.tune`, `.fre`, `.mlp` | `rfe.md`, `tuning.md`, `fre.md`, `mlp.md` |
| Final models and test evaluation | `python -m src.models.evaluate` | `evaluation.md` |
| Deployed mean model | `python -m src.models.ensemble` | `evaluation.md` |
| Incident metrics and threshold sweep | `python -m src.engine.tune_buffer` | `incidents.md` |
| Export the edge models | `python -m src.models.edge` | `edge_benchmark.md` |

The RoQ and port-scan traces are generated by the testbeds; see [`testbed/README.md`](testbed/README.md). All generated attack traffic stays inside Docker networks declared `internal: true`.

## Run the detector

The detector needs the exported edge models (`models/edge_*.npz`, from the last step above).

**Dashboard on a PCAP file** (works on Windows). Then open http://127.0.0.1:8000:

```
python -m src.dashboard.server --pcap <file.pcap> --protect 10.10.0.0/24
```

**Live capture** (Linux host, runtime image). The dashboard binds to `127.0.0.1` by default; serve it on a management interface only, never on the monitored segment:

```
docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m --network host --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN -v "$PWD/models:/app/models:ro" ids-edge python-capture -m src.dashboard.server --iface eth0 --protect 192.168.10.0/24
```

On Docker Desktop (Windows or macOS), `--network host` is the Docker VM's network: the container captures the VM's `eth0`, and the dashboard is not reachable from the desktop. Use the compose demo in `testbed/` there instead.

**Alerts as JSON lines, without the dashboard:**

```
python -m src.engine.detector --pcap <file.pcap> --protect 10.10.0.0/24
```

`--view roqedge` (the default) uses the models trained for a sensor in front of the hosts; `--view roq` uses the models trained for a sensor on the host's own link.

**End-to-end demo and throughput benchmark:** `tcpreplay` into an internal Docker network, captured live by the capped runtime image. Steps are in [`testbed/README.md`](testbed/README.md). To show it live to an audience, with the dashboard at http://127.0.0.1:8080, follow [`docs/demo-script.md`](docs/demo-script.md).

**Edge benchmark**, one model per process in the capped container:

```
docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m -v "$PWD/models:/app/models:ro" -v "$PWD/data:/app/data:ro" ids-edge python -m tests.benchmark_edge mean_roqedge data/bench/test_roqedge.npz
```

The windows file is made once with `python -m tests.benchmark_edge --export roqedge data/bench/test_roqedge.npz`.

The Docker commands are written for PowerShell or a Linux shell, run from the repository root. In Git Bash on Windows, use `$(pwd -W)` instead of `$PWD`: Docker cannot mount the `/e/...` path that Git Bash gives.

## Documentation

- **Specifications (`docs/`):** design (features, classes, formulas, targets), architecture, methodology, datasets and models, technology stack, objectives, and the implementation plan.
- **Reports (`reports/`):** one per task, from dataset verification to the edge benchmark; `final-report.md` ties them together.
- **`CLAUDE.md`:** working rules for Claude Code in this repository.
