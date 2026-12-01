# AI-Based Cyber-Threat Detection via Unidirectional IP Traffic Analysis

A passive detector that classifies 1-second windows of inbound traffic per protected host. It uses header-only features, sees one direction of traffic only, and is built to run inside a 1-CPU / 512 MB container.

- Specifications: `docs/` (start with `docs/system-design-specification.md` and `docs/step-by-step-implementation-plan.md`)
- Tested reference code: `reference/`
- Instructions for Claude Code: `CLAUDE.md`

## Setup
```
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -q
```
Datasets go in `data/raw/` and are not committed. Sources, checksums and findings: `reports/dataset-verification.md`.
(`pcapy-ng` is skipped on Windows (it needs MSVC + the Npcap SDK); live capture runs in Docker/WSL via `python-capture`.)

## Docker
```
docker build -f docker/Dockerfile.runtime -t ids-edge .
docker build -f docker/Dockerfile.dev -t ids-dev .
# Cap check (verified 2026-12-01, see reports/environment-check.md): 600 MB under the 512 MB cap is OOM-killed (exit 137)
docker run --rm --cpus=1.0 --memory=512m --memory-swap=512m ids-edge python -c "b = bytearray(600 * 2**20)"; echo $?
```
