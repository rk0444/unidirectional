# Environment Check (task 1.1)

Run on 2026-12-01.

**Host**
- Windows 11, Docker Desktop with Docker Engine 29.10.1, WSL 2 backend.
- The WSL VM has 8 CPUs and 3.98 GB of RAM.
- Docker's disk image is on `E:\DockerDesktopWSL`.

## Runtime image `ids-edge` (`docker/Dockerfile.runtime`)
- Size: **764 MB**.
  - It was 1.89 GB with `xgboost`, whose Linux wheel pulls about 650 MB of CUDA/NCCL libraries.
  - `requirements-runtime.txt` now uses `xgboost-cpu`, the same library and the same `import xgboost`, built for CPU only.
- `pcapy-ng` builds and imports. `import torch` fails, as intended (PyTorch is kept out of this image).
- It runs as the non-root user `ids` (uid 1000).

## Resource cap: `--cpus=1.0 --memory=512m --memory-swap=512m`

| Check | Result |
| :--- | :--- |
| `memory.max` / `memory.swap.max` / `cpu.max` inside the container | 536870912 / 0 / `100000 100000` (1 core) |
| Allocate and touch 600 MB | **OOM-killed**: exit 137, `State.OOMKilled=true` ✓ |
| Allocate and touch 300 MB (control) | Exits 0 ✓ |

## Dev image `ids-dev` (`docker/Dockerfile.dev`)
- Size: **2.59 GB**. It includes PyTorch **2.15.0+cpu** (`torch.cuda.is_available()` is False) from the CPU-only wheel index.
- `pcapy-ng` builds and imports.
- `pytest -q` inside the image: **18 passed**, the same as the native Windows venv.

## Capture privileges (Phase 1 audit, 2026-12-02)
**Bug found and fixed.** As the non-root user `ids`, `pcapy.open_live('eth0')` failed with `Operation not permitted`, even with `--cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN`.
- Cause: `--cap-add` only fills the bounding set (`CapBnd 0x3000`); the effective set stayed `0`.
- Fix: the image now carries `python-capture`, a copy of the interpreter with `setcap cap_net_raw,cap_net_admin+eip`.

| Run (non-root, `--cap-drop=ALL`) | Result |
| :--- | :--- |
| `python-capture` + `--cap-add=NET_RAW --cap-add=NET_ADMIN` | `open_live` OK, datalink 1 ✓ |
| plain `python` + the same caps | still refused ✓ (benchmarks and tests run unprivileged) |
| plain `python`, no caps, capped container | runs ✓ |
| `python-capture` without the caps | exec refused (fails closed) ✓ |

## Per-packet cost (Phase 1 deliverable)
Measured with `perf_counter` around `parse()` and `WindowAggregator.push()` on the first 2,000,000 packets of the real `Wednesday-workingHours.pcap`.
- Read with `dpkt.pcapng.Reader`; file reading is not timed.
- Protected prefix 192.168.10.0/24, excluding .255.
- Native Windows venv, Python 3.11, one process.

| Step | Mean | Target |
| :--- | ---: | :--- |
| `parse()` (dpkt) | 17.24 µs | |
| `push()` (features) | 9.23 µs | |
| **parse + push** | **26.47 µs mean, 85.90 µs p99** | ≤ 50 µs mean, ≤ 200 µs p99 ✓ |

Earlier synthetic figure (one destination, no parsing cost from real headers): about 15.5 µs per packet.
The capped-container figure is measured in Phase 5 (task 5.2).
