# CLAUDE.md — Unidirectional Cyber-Threat Detection (mini project)

## What this project is
A passive intrusion detector that classifies **1-second windows of inbound traffic per protected destination IP**, using header-only features. It sees one direction of traffic only and never sees return traffic.

## Source of truth
- `docs/system-design-specification.md` defines features, classes, formulas, thresholds, schemas and targets. **Follow it exactly.** If code needs to deviate, update the spec in the same change and say why.
- `docs/step-by-step-implementation-plan.md` holds the phases, tasks, repository layout and deliverables. Work through it one task at a time.
- The other files in `docs/` give context: architecture, methodology, datasets and models, tech stack, objectives.
- `reference/` contains tested reference code (`window_features.py`, `decision_buffer.py`, `benchmark_edge.py`). Port it into `src/`; don't reinvent it.

## Stack (do not add alternatives)
- **Language and core libraries**: Python 3.11, `dpkt`, `pcapy-ng` (libpcap), NumPy, Pandas, scikit-learn, XGBoost, joblib.
- **MLP baseline**: PyTorch CPU only, kept in the dev image, never the runtime image.
- **Dashboard**: FastAPI + Uvicorn + WebSockets; vanilla ES6 JavaScript + Chart.js + pre-built Tailwind. No React, no Node.js, no CDN.
- **Tests**: pytest.
- **Edge runs**: Docker capped at `--cpus=1.0 --memory=512m --memory-swap=512m`.

## Rules
- The same `WindowAggregator` code must run for both PCAP files and live capture. Never train on features the live pipeline cannot produce.
- Never shuffle windows randomly for train/test splits. Use the temporal splits with purge gaps from the spec. Apply SMOTE inside training folds only.
- Report macro-F1 and per-class recall as headline metrics, not accuracy.
- Never present literature numbers as project results.
- Scapy is for crafting test packets only. Keep it out of the capture or processing hot path.
- Testbed traffic generators (`hping3`, `nmap`, `slowhttptest`) run only inside the Docker network declared `internal: true`. Never target real hosts.
- Do not commit datasets, PCAPs, model binaries or virtual environments. They are already listed in `.gitignore`.
- After each task: run `pytest`, then make a small commit with a clear message.

## Commands
- Run tests: `pytest -q`
- Build the runtime image: `docker build -f docker/Dockerfile.runtime -t ids-edge .`
- Run the edge benchmark: `docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m ids-edge python -m tests.benchmark_edge <model> <windows.npz>`

## Environment
- Development happens on Windows. Phases 1, 3 and 5 (UI) work in native Windows with Python 3.11.
- The Phase 2 testbed (tcpreplay, `tc`, `hping3`, Docker internal networks) and live capture need Linux, so use WSL 2 or Docker for those.
