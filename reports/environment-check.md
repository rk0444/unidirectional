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
