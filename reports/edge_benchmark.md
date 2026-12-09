# Task 5.2: edge benchmarks

All runs used Docker capped at `--cpus=1.0 --memory=512m --memory-swap=512m` (Docker Desktop on Windows 11, WSL 2 VM with 8 cores and 3.8 GB). These are project measurements. Values reported in prior work are in Design Spec §6.2 and are compared in task 5.3.

**Code.**
- `tests/benchmark_edge.py`: offline, one process per model.
- `testbed/docker-compose.bench.yml` and `testbed/bench/`: live throughput (steps in `testbed/README.md`).
- `src/models/edge.py`: the runtime models, introduced by this task (below).

## Result against the targets (deployed decision model, XGBoost + FRE, edge view)

| Target (Design Spec §6.1) | Measured | |
| :--- | :--- | :--- |
| Per-packet parse + feature update ≤ 50 µs mean, ≤ 200 µs p99 | 18.8 µs mean, 63.0 µs p99 | ✅ |
| Sustained live throughput ≥ 10,000 packets/s, < 0.1% drops | **25,000 packets/s** with 0 drops (27,500: 4.2% dropped) | ✅ |
| Per-window inference ≤ 50 ms p95 | 3.9 ms p95 for 32 destinations, 1.8 ms for 1 | ✅ |
| Peak RSS ≤ 200 MB (stretch ≤ 128 MB), whole process | **111 MB** (server, capture, detector), stretch met | ✅ |
| CPU < 100% of the core at the target rate | 36% at 10,000 packets/s | ✅ |

## Change made in this task: models exported to NumPy for the runtime

The first run used the trained models as saved (scikit-learn and XGBoost objects through joblib). Every model was over the memory target, even the 0.2 MB decision tree (194 MB). The deployed model used 223 MB before the server was added.

Measured RSS after each import in the runtime image:

| Import | RSS |
| :--- | ---: |
| Python | 11 MB |
| numpy | 28 MB |
| pandas | 70 MB |
| scipy.optimize | 105 MB |
| scipy.stats | 127 MB |
| sklearn, sklearn.tree, sklearn.ensemble | 157 MB |
| xgboost | 162 MB |

The memory is in the libraries, not the models. scikit-learn imports SciPy's stats and optimize packages, which prediction never uses. Limiting the BLAS/OpenMP threads to one changed nothing.

**What changed.**
- **Export.** `python -m src.models.edge` exports each trained model once to `models/edge_<kind>_<view>.npz`:
  - trees as flat NumPy node tables;
  - the XGBoost booster in its own format;
  - FRE's corner points, scaler and prototypes as arrays.
  The files contain no pickle.
- **Runtime.** `EdgeModel` predicts from those files with NumPy and XGBoost only. The detector builds a NumPy array instead of a DataFrame.
- **Image.** scikit-learn, pandas and joblib left `requirements-runtime.txt`. Two modules on the runtime import path (`build_windows`, `flow_join`) now import pandas only inside the function that needs it.
- **Same predictions.** The export compares every model with the trained one on its view's test windows (about 117,000 each). The largest difference is 9e-15 (FRE edge view); DT, RF and XGBoost are within 4e-16. For the deployed model, the fuzzy score and the ambiguous-window flags are identical too. `tests/test_edge.py` repeats the check on small models and fails if the runtime path imports scikit-learn or pandas.

The trained models and the evaluation code are unchanged. All earlier results still hold, because the predictions are the same.

## Offline benchmark, one process per model (`tests/benchmark_edge.py`)

**Inputs.**
- Inference: the 117,646 test windows of the edge view, in batches of 1 and 32 destinations; 300 batches after 10 warm-up batches.
- Packet cost: the 100,810 packets of the demo capture (stealth, connect and UDP scans; one protected host), cut to 160 B as live. It is timed through `Detector.packet` with a no-cost model: parse, resegment, window update and source count, plus the feature step whenever a packet closes a window.

**RSS** is the peak (`ru_maxrss`) for model loading plus inference, before the packet list is loaded. Cross-checks for the deployed model:
- **Live server:** 108–111 MB through `psutil` (live table below), against 109 MB here.
- **Container cgroup** (`memory.peak`, the figure behind `docker stats` and the 512 MB limit; checked 2026-12-07): 83–84 MB in two warm runs. It is lower than RSS because shared-library pages are charged to whichever container first read them. The first run after a Docker restart peaked at 201 MB, of which 116 MB was page cache from reading the image's libraries; page cache is reclaimable and stays far below the cap.
- **`/usr/bin/time -v`** (Architecture §5) could not be used: the runtime image has no GNU `time`.

RSS is therefore the conservative figure, and it is the one reported.

| Model | Files | Inference p95, 1 / 32 dests | Packet cost mean / p99 | Peak RSS |
| :--- | ---: | ---: | ---: | ---: |
| DT (edge) | 0.02 MB | 0.18 / 0.23 ms | 20.0 / 64.1 µs | 72 MB |
| RF (edge) | 1.7 MB | 0.30 / 1.61 ms | 21.5 / 72.5 µs | 79 MB |
| XGBoost (edge) | 0.4 MB | 1.46 / 2.22 ms | 19.0 / 63.0 µs | 109 MB |
| FRE (edge) | 1.0 MB | 0.60 / 2.24 ms | 18.9 / 65.7 µs | 76 MB |
| **XGBoost + FRE (edge, deployed)** | 1.4 MB | 1.77 / **3.88 ms** | **18.8 / 63.0 µs** | **109 MB** |
| XGBoost + FRE (victim view) | 6.5 MB | 1.94 / 9.52 ms | 18.7 / 63.5 µs | 143 MB |
| RF (victim view) | 10.5 MB | 0.50 / 6.64 ms | 19.2 / 65.2 µs | 138 MB |
| MLP (edge; dev image, PyTorch, 1 thread) | 0.08 MB | 1.57 / 1.01 ms | 19.7 / 67.6 µs | 386 MB |

**Notes.**
- **Victim view.** It runs on edge-view windows here: same 37 features, so the cost is representative but the inputs are not that model's own test set.
- **Packet cost** does not depend on the model; the rows differ only by run-to-run noise. On one core it allows about 50,000 packets/s before capture and inference are added.
- **MLP.** Its RSS includes PyTorch and the dev image's scikit-learn and pandas. PyTorch alone puts it over the 200 MB target, which is why it stays out of the runtime image (Technology Stack §5).
- **Saved model sizes.** The trained joblib files are larger than the exports: RF edge 11 MB against 1.7 MB, FRE edge 7.1 MB against 1.0 MB. The XGBoost joblib file also holds the scikit-learn wrapper.

**Before the export** (same harness, trained models through joblib, both models with `n_jobs=1`):

| Model (edge) | Inference p95, 32 dests | Peak RSS |
| :--- | ---: | ---: |
| DT | 2.33 ms | 194 MB |
| RF | 15.89 ms | 219 MB |
| XGBoost | 4.25 ms | 205 MB |
| FRE | 12.73 ms | 218 MB |
| XGBoost + FRE | 17.24 ms | 223 MB |
| XGBoost + FRE (victim view) | 31.64 ms | 316 MB |

Inference also became 4–10 times faster. scikit-learn's per-call checks and its DataFrame handling cost more than the tree walk for batches this small.

## Live throughput (full server process, live capture)

**Setup.**
- The detector and dashboard server (`ids-edge` image, `python-capture`, deployed model, edge view) ran capped at 1 CPU / 512 MB.
- It captured from `eth0` on an `internal: true` Docker network.
- `tcpreplay --preload-pcap --pps=<rate>` replayed the demo capture in loops, about 30 s per rate.
- A probe logged `/api/v1/health` (packets, drops, queue backlog) and `/api/v1/telemetry` every second.
- Drops count both packets the bounded queue refused and packets the kernel dropped before libpcap read them (`pcap_stats`, added in this task).
- *Sustained* means drops < 0.1% and the queue empty within 2 s after the send ends.

| Rate (packets/s) | Sent | Processed | Dropped | Peak backlog | CPU median / max | RSS | Sustained |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| 2,000 | 100,810 | 100,810 | 0 | 0 | 8 / 9% | 108 MB | yes |
| 5,000 | 201,620 | 201,620 | 0 | 38 | 18 / 21% | 109 MB | yes |
| 10,000 | 302,430 | 302,430 | 0 | 21 | 36 / 39% | 110 MB | yes |
| 15,000 | 504,050 | 504,050 | 0 | 23 | 54 / 65% | 111 MB | yes |
| 20,000 | 604,860 | 604,860 | 0 | 29 | 71 / 77% | 111 MB | yes |
| 22,500 | 705,670 | 705,670 | 0 | 20 | 80 / 85% | 111 MB | yes |
| **25,000** | 806,480 | 806,480 | **0** | 13 | 88 / 98% | 111 MB | **yes** |
| 27,500 | 907,290 | 869,014 | 38,276 (4.2%) | 712 | 100 / 101% | 111 MB | no |
| 30,000 | 907,290 | 847,281 | 58,738 (6.5%) | 965 | 100 / 101% | 111 MB | no |

Rates up to 20,000 and 30,000 come from the first run; 22,500–27,500 come from a second run to narrow the limit. Raw logs are in `data/raw/bench/` (not committed).

**What the table shows.**
- **Capacity.** CPU grows linearly, about 3.5% of the core per 1,000 packets/s, so one core carries about 25,000–27,000 packets/s.
- **Where it breaks.** Above that, the drops are in the kernel, not the queue: the backlog stays under 1,000 of 65,536. Capture and processing share Python's GIL, so when the core is full the capture thread stops reading fast enough.
- **Unseen packets.** At 30,000 packets/s, 1,271 sent packets were neither processed nor counted as dropped. They were lost in the Docker bridge or the socket before libpcap's counters saw them. At every other rate, sent = processed + dropped exactly.
- **Alerts.** The replay compresses the scan capture's timing, so the detector raised alerts during the run (185 in the first run). The throughput above includes that alert work.

**Limits of this measurement.**
- **One protected destination.** Each window's batch has one row, so inference per window is small. The offline batch-of-32 numbers cover many active destinations: 3.9 ms per window, about 0.4% of a core.
- **Docker Desktop.** The host is a laptop running Docker Desktop's VM, not the 1 vCPU / 512 MB VM or a Raspberry Pi 4. Those optional runs (plan task 5.2) were not done.
- **One traffic mix.** The packet mix is the scan capture's (about 70 B per packet). Other mixes were not measured.

## Live CPU per model (added 2026-12-09)

The live run above used the deployed model only. To fill the CPU column of the model benchmark, the same harness ran once per decision model at 10,000 packets/s, with `--model` choosing the model (`MODEL=… docker compose -f docker-compose.bench.yml up`; testbed README).
- **Tree models** ran in the `ids-edge` image, as deployed.
- **MLP** ran in the `ids-dev` image as root with plain `python`, because PyTorch is kept out of the runtime image. Its warm-up was 90 s instead of 40 s, so PyTorch had loaded before the first round.

| Model | CPU median / max, % of the core | Packet cost (median, µs) | Inference per window (median, ms) | RSS, whole server | Drops | Windows host load (median) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Decision tree | 45 / 84 | 25.3 | 0.62 | 76 MB | 0 | 40% |
| Random forest | 46 / 75 | 27.1 | 1.12 | 84 MB | 0 | 46% |
| XGBoost | 42 / 58 | 24.6 | 1.21 | 107 MB | 0 | 34% |
| FRE | 41 / 83 | 24.0 | 1.65 | 82 MB | 0 | 36% |
| **XGBoost + FRE (deployed)** | 44 / 76 | 24.9 | 3.60 | 108 MB | 0 | 54% |
| MLP (PyTorch, 1 thread) | 58 / 85 | 32.6 | 5.46 | 425 MB | 0 | 56% |

**Reading it.**
- **Every model keeps up at 10,000 packets/s** with no drops, at 41–46% of the core for the tree models and 58% for the MLP.
- **The model barely matters for CPU.** One protected destination gives one window per second, so inference costs 0.6–5.5 ms of each second: at most about 0.5% of the core. Parsing and windowing, which every model shares, take nearly all the rest. The MLP's higher packet cost (32.6 µs) is probably its PyTorch threads and the larger process competing with capture, but that was not isolated.
- **Memory does differ:** 76–108 MB for the tree models, 425 MB for the MLP. The MLP is the only one over the 200 MB target.

**Noise, and a discarded first pass.** A first pass (same day, order mean, XGBoost, FRE, RF, DT, at 10,000 and 20,000 packets/s) gave 38, 51, 36, 60 and 72% at 10,000. Packet cost, which does not depend on the model, rose from 22 to 46 µs over that pass, so the laptop was getting busier, not the models costlier. The table above is the second pass, run in reverse order, with Windows CPU load logged every 5 s. Its packet costs agree within 3 µs across the tree models. The CPU figures still carry a few points of host noise: the deployed model measured 36% in the task 5.2 run and 38–44% here. The 20,000 packets/s results of the first pass are not used. Raw logs: `data/raw/bench/models/` and `models2/` (not committed).

## Other fixes made in this task
- **Dashboard packet-cost telemetry.** `Detector.packet` also timed the window inference triggered when a packet closed a window. The 56 µs per packet reported in task 4.5 included that inference. Packet cost now excludes it.
- **Kernel drops** (`pcap_stats`) now count in the drop rate and the degraded-window flag. This removes the Phase 4 `shortcut:`.
- **`/api/v1/health`** also reports the total of dropped packets and the queue backlog.
