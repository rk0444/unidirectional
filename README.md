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
Datasets go in `data/raw/` and are not committed.
