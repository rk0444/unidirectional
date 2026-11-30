# What Changed in the Corrected Document Set

The seven documents now agree with each other. All definitions, formulas, thresholds and targets live in **system-design-specification.md**; the other documents refer to it.

## Design fixes
| # | Problem in the original | Fix |
| :-- | :--- | :--- |
| 1 | Models were trained on 82–84 bidirectional *flow* features (LYCOS CSVs), but the live pipeline produced ~17 *window* features. A model trained one way could not run the other way. RFE was meant to select "20–50 features" out of 17. | Window models are trained only on features produced by the project's own extractor from raw PCAPs. LYCOS is used for labels, a flow-level baseline and the direction ablation. RFE runs over 31 window features (31 → 5). |
| 2 | No rule for labelling a window from per-flow labels. | Packet → flow label join, then majority-fraction window labelling, `MIXED` windows, and a rule for quiet windows inside RoQ episodes (Design Spec §3.3). |
| 3 | Whole-link windows dilute low-rate attacks, and an alert could not name a single "flow identifier". | Windows are kept **per protected destination**. Alerts show the victim host plus its top contributing sources. |
| 4 | Slowloris was detected via "distinct destination ports > 80". That is a port-scan signature; Slowloris targets one port. The example alert labelled a SYN flood as Slowloris. | Slowloris indicators: 1 destination port, many source ports/5-tuples, small PSH payloads (new `small_psh_ratio`), low length variance. The example alert was rebuilt from a tested slow-HTTP window. |
| 5 | Entropy thresholds of H > 8.5 / 9.0 bits are impossible with W = 100 packets (max 6.64) and need ≥ 362 packets in general. "High entropy with low volume" contradicted itself. | Normalised entropy H/log₂N ∈ [0,1]; thresholds are learned. The W = 100-packet window was dropped. |
| 6 | RoQ with T = 1 s was invisible in 1 s windows, and the decision buffer was built to suppress exactly the short spikes RoQ produces. RoQ timing (1 s/2–3 s vs 0.3 s/0.7 s) disagreed between documents. | Sub-bin burstiness features (10 × 100 ms), plus 5-second context features for periods > 1 s. Both were tested on synthetic traces. A defined (T, ON) parameter grid, with one configuration held out. |
| 7 | The decision buffer was defined two different ways (weighted vs plain mean). "Sustained across 5 windows" on top of a 5-window average meant ~9 s of memory. Thresholds were arbitrary. | One weighted formula, k-of-M persistence, hysteresis, thresholds tuned on validation. Tested behaviour: a single spike → at most Warning; a sustained attack → Incident in the 3rd window. |
| 8 | FRE was under-specified: Mamdani rules vs RF inputs, "ambiguous" undefined, prototypes undefined, no feature scaling. | Full specification: 3 fuzzified inputs (9 degrees), a 9-rule Mamdani table giving s_fuzzy, an RF on features ‖ memberships ‖ s_fuzzy, a defined ambiguity test, k-means prototypes on z-scored features, blended probabilities. |
| 9 | Random 10-fold CV on overlapping windows leaks near-duplicates between train and test. SMOTE placement was not specified. | Blocked temporal splits with purge gaps, `GroupKFold` on time blocks, SMOTE only inside training folds, a cross-environment hold-out. |
| 10 | Accuracy was the headline metric on heavily imbalanced data. | Macro-F1 and per-class recall are the headline metrics; incident FPR, false incidents per hour and detection delay are reported after the buffer. |

## Measurement fixes
| # | Problem | Fix |
| :-- | :--- | :--- |
| 11 | "Per-packet latency" timed one model prediction per row. 1.27 ms/packet ≈ 790 packets/s, which is below the documents' own example (850 packets in 1 s) and far below gigabit. | Two separate metrics: per-packet processing cost (µs) and batched per-window inference (ms). Throughput is measured as the highest rate with < 0.1% drops. |
| 12 | A Docker cap of 100 MB against an 80–112 MB target (FRE measured 112.85 MB): the process would be OOM-killed. | Cap is 1 CPU / 512 MB, no swap. Target is ≤ 200 MB peak RSS (stretch ≤ 128 MB), based on a measured ~161 MB for scikit-learn plus an RF. |
| 13 | CPU target "≤ 100%" while the reported figures were 98–159%, which is impossible on 1 core. | CPU is reported as a percentage of the single allowed core at the target packet rate. |
| 14 | MLP RAM was "> 2,000 MB" in one document and 79.7–90.0 MB in another. MLP accuracy (99.92%) undercut the "superior accuracy" claim. | The "95% memory reduction" and "superior accuracy" claims are removed. The project's claims are limited to measured latency and CPU, and every model is benchmarked in its own process under the same cap. |
| 15 | Literature numbers (99.77%, 0.085%, 1.27 ms, 87.1%, 80–112 MB) were written as this project's results ("empirical evaluation confirms"). | These are now marked *reported in prior work / as reported*, with a citation required, and kept separate from project targets. |
| 16 | The benchmark script used RSS after the loop (not peak), random data and no warm-up. | Rewritten: `ru_maxrss` for peak memory, real test windows, warm-up, p50/p95/p99, packet path timed separately. Tested. |
| 17 | The "27.81 ms/flow" vs "25.38 ms/flow" baselines disagreed, and compared ms/packet with ms/flow. | Quoted once as a literature value with the comparison caveat. |

## Engineering and security fixes
| # | Problem | Fix |
| :-- | :--- | :--- |
| 18 | `txqueuelen 0` was described as disabling transmission; `SO_ATTACH_FILTER` as a "read-only mode". | One-way operation comes from the passive TAP/SPAN, no IP address and ARP off. BPF is described correctly as a capture filter. |
| 19 | The listener was called "unprivileged", but promiscuous capture needs CAP_NET_RAW. | Least-privilege: non-root user with only NET_RAW and NET_ADMIN. |
| 20 | The system was called "air-gapped" while serving a WebSocket dashboard. | Described as self-contained with no external calls. The dashboard sits on a separate management interface, and its assets are served locally (no CDN). |
| 21 | Scapy and multithreading were proposed for high-rate capture (Scapy is slow; the GIL limits threads). | libpcap (`pcapy-ng`) + `dpkt`, a kernel BPF filter and batched inference. Scapy is used for tests only. |
| 22 | Dropping packets "maintains classification state integrity". | Drops are counted per window; windows with > 1% drops are flagged `degraded`; this is listed as a limitation. |
| 23 | Packet length (frame vs IP) was undefined; "> 1500 B" frames come from NIC offload. | IP total length is used, and GRO/LRO/GSO are disabled on the capture NIC. |

## Consistency fixes
- Python **3.11** everywhere (previously 3.12 vs 3.10+).
- Primary target is the **Docker 1 CPU / 512 MB** container in every document; the VM is the alternative and the Raspberry Pi 4 is optional.
- Frontend is **vanilla JS + Chart.js + Tailwind** with a **FastAPI** backend (React and Node.js removed).
- Deep learning uses **PyTorch** only (the TensorFlow 2.3 reference is removed).
- **6 classes** throughout: BENIGN, VOLUMETRIC_DOS, SLOW_HTTP, ROQ, PORTSCAN, BRUTE_FORCE. The undefined "Slow-Scan" class is removed.
- Severity levels LOW / MEDIUM / HIGH / CRITICAL are mapped from the alert states.
- Web attacks, infiltration, bot and Heartbleed are explicitly out of scope.
- XGBoost is added to the model deliverables; the data split description is unified.
- Objective 2 now says "per-**window** probabilities" (previously "per-packet").

## Scope changes (to fit 10 weeks)
- **Dropped**: MQTT-IoT-IDS2020.
- **Optional**: BiGRU, Edge-IIoTset, Raspberry Pi 4.
- **Added**: dataset verification checklist (Week 1), labelling pipeline and RoQ testbed (Phase 2), threshold tuning for FPR vs delay (Phase 4), slack in Week 10.

## Still to do before submission
- Add a citation next to every number marked *reported in prior work* or *as reported*.
- Work through the Week-1 verification checklist (Datasets & Models Spec §6) and replace any figure that differs from the downloaded data.
