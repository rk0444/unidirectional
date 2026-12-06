# Task 5.3: results against the targets, and prior work

This file collects the project's measured results in one place and sets them next to values reported in prior work. Every number in sections 1 and 2 is a **project measurement**, copied from the report named next to it. Section 3 holds **values reported in prior work**. They are kept apart and are not project results.

Unless stated otherwise: seed 0, the task 3.5 models, the temporal test split, and the deployed decision model (the mean of XGBoost and FRE, Design Spec §4).

## 1. Project targets (Design Spec §6.1)

| Metric | Target | Measured | Met | Source |
| :--- | :--- | :--- | :--- | :--- |
| Window macro-F1 | ≥ 0.95 | Deployed model: 0.958 (victim view), 0.956 (edge view). XGBoost alone: 0.954–0.960 / 0.958–0.959 over 3 seeds. Without the easy testbed scan run: 0.942 / 0.932 (deployed) | Yes on the spec's test split; no without the scan run | `evaluation.md` |
| Recall, `SLOW_HTTP` and `ROQ` | ≥ 0.90 each | Deployed model: SLOW_HTTP 0.906 / 0.925, ROQ 0.985 / 0.998 | Yes (victim SLOW_HTTP is close to the limit) | `ensemble-output.txt` |
| Cross-environment Slowloris recall (stretch) | ≥ 0.85 | MAN-IF: 0.862 / 0.879 (deployed). But 18% / 37% of MAN-IF benign windows are flagged, and MAN-IF is not blind for the deployed model (it was chosen after MAN-IF was inspected) | Recall yes; false alarms high | `evaluation.md` |
| Incident false-positive rate | ≤ 0.085% of benign windows (≈ ≤ 3 false incidents per host-hour) | Clean incident FPR 0.032% / 0.014%; 0 false incidents per host-hour | Yes | `incidents.md` |
| Attack episodes detected | ≥ 95% | 34/34 (100%) per attack run; 39/47 (83%) over 10 s fragments | Yes, with the per-run episode rule | `incidents.md` |
| Median detection delay | ≤ 5 s | 3 s (p95 24.5 s) | Yes | `incidents.md` |
| Per-packet processing | ≤ 50 µs mean, ≤ 200 µs p99 | 18.8 µs mean, 63.0 µs p99 | Yes | `edge_benchmark.md` |
| Sustained live throughput | ≥ 10,000 packets/s, < 0.1% drops | 25,000 packets/s with 0 drops | Yes | `edge_benchmark.md` |
| Per-window inference | ≤ 50 ms p95 | 3.9 ms p95 for 32 destinations (edge view) | Yes | `edge_benchmark.md` |
| Peak RSS, whole process | ≤ 200 MB (stretch ≤ 128 MB) | 111 MB | Yes, stretch too | `edge_benchmark.md` |
| CPU | < 100% of one core at the target rate | 36% at 10,000 packets/s | Yes | `edge_benchmark.md` |
| RFE subset against all 37 features | Macro-F1 loss ≤ 1 pp | XGBoost (20 features) on the test split without the scan run, against the 37-feature baseline: +1.1 pp (victim), −0.9 pp (edge). On validation, XGBoost lost 1.8–2.3 pp at the chosen k, so 20 features were used | Yes on test; not at the chosen k on validation | `evaluation.md`, `rfe.md` |
| Dashboard alert delay | ≤ 1 s after window close | p50 0.07 s, p95 0.26 s | Yes | `live-pipeline.md` |

The first value in a cell is the victim view, the second the edge view.

## 2. Model benchmark (Architecture Spec §5; objective 4)

Edge view (the deployed view). Macro-F1 is on the full test split. Resource numbers are from the capped container (1 CPU, 512 MB), one process per model, with the exported runtime models.

| Model | Macro-F1 | Accuracy | Peak RSS | Inference p50 / p95, 32 dests | Model file | Training time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Decision tree | 0.925 | 99.74% | 72 MB | 0.15 / 0.23 ms | 0.02 MB | 4 s |
| Random forest (RFE) | 0.950–0.952 | 99.81% | 79 MB | 1.03 / 1.61 ms | 1.7 MB | 39 s |
| XGBoost (RFE) | 0.958–0.959 | 99.86% | 109 MB | 0.87 / 2.22 ms | 0.4 MB | 78 s |
| FRE hybrid | 0.947–0.951 | 99.78% | 76 MB | 1.38 / 2.24 ms | 1.0 MB | 44 s |
| **XGBoost + FRE (deployed)** | **0.956** | – | **109 MB** (111 MB with server and capture) | 2.96 / **3.88 ms** | 1.4 MB | (both) |
| MLP (PyTorch, CPU, 1 thread) | 0.801 | 98.3% | 386 MB | 0.50 / 1.01 ms | 0.08 MB | 92 s |

- **Ranges** are over seeds 0–2 where three seeds were run (`evaluation.md`); other values are seed 0.
- **p95** is from `edge_benchmark.md`. **p50** was not kept there, so the five tree rows were re-run on 2026-12-06 with the same harness and cap (their p95s agreed within 0.5 ms); the MLP p50 is from its original run.
- **Training time** is wall-clock on the development machine, from `evaluation.json`, not capped and not comparable with the edge figures.
- **Accuracy** is shown for completeness only. 97.6% of test windows are BENIGN, so a model that always says BENIGN would score 97.6%.
- **CPU % at 10,000 packets/s** was measured live for the deployed model only: 36%. Packet cost does not depend on the model (18.7–21.5 µs for every model offline), and window inference adds about 0.4% of a core at 32 busy destinations, so the other tree models would land within a few points of it. That is an estimate, not a measurement. The MLP was not run live.
- **MLP memory** includes PyTorch, the real deployment cost (Methodology §5.3). It is the only model over the 200 MB target.

## 3. Comparison with prior work (Design Spec §6.2)

> **Values in this section are reported in prior work. They are not this project's results.** They come from other data, features and hardware, so they are not directly comparable.

**Citation status.** The spec lists these values without their sources. In this task the sources were looked up with a web search. The full texts could not be read: the ACM pages returned 403 and the HAL copy showed a bot check. So each value carries one of three statuses:
- **Confirmed:** the number appears in the source's abstract or search snippet.
- **Partial:** the source was found, but the exact meaning of the number could not be checked.
- **Not found:** no source was found. The value must be sourced, or dropped, before the final report (task 5.4).

| Reported value (prior work) | Source | Status | This project (measured) | Comparison |
| :--- | :--- | :--- | :--- | :--- |
| 99.77–99.96% accuracy, DT/RF/XGBoost, flow-level, LYCOS-IDS2017 / CIC-IDS2017 | Not identified. The LYCOS-IDS2017 paper (Rosay et al., ICISSP 2022, DOI 10.5220/0010774000003120) reports accuracies in this range, but a search snippet put 99.96% on a k-NN row, not on DT/RF/XGBoost | Not found | Flow level (LYCOS, all 75 features): 99.8% accuracy, macro-F1 0.970–0.985. Window level: 99.74–99.86% accuracy, macro-F1 0.925–0.959 | Accuracy is in the same range at both levels. Accuracy is dominated by BENIGN; macro-F1 shows the gap (8–9% of slow-HTTP flows are missed). Windows give per-second alerts; flow records exist only after a flow ends |
| 99.80% accuracy, FPR 0.085%, FRE hybrid (fuzzy logic + random forest + Euclidean distance), distributed Slowloris traces | "Detection of Slowloris Attacks Using Machine Learning Algorithms", ACM SAC 2024, DOI 10.1145/3605098.3635919 (also HAL hal-04621123) | Accuracy confirmed (99.80% test accuracy for FRE with default parameters). FPR 0.085% not found in what could be read | Deployed model on the Slowloris test traces (window level): SLOW_HTTP recall 0.912, benign FPR 0.96%. Incident FPR: 0.014–0.032% | Same traces (Zenodo 8316038), but the source classifies records of the whole trace, while this project uses one-way 1 s windows with a temporal split. The project's incident FPR target (0.085%) was taken from this value |
| ~1.27 ms per packet against ~27.81 ms per flow, packet-window vs full-flow feature extraction, IoT data | "Bringing IoT Intrusion Detection to the Edge", ACM, DOI 10.1145/3726122.3726166 | Partial: 27.81 ms appears in the paper, but what it measures could not be checked. 1.27 ms not found | 18.8 µs mean per packet (parse + window update) on one capped core | Per-packet cost is about 68× lower than the reported 1.27 ms, but the work measured is likely different (Python header parsing only, no payload) |
| 80–113 MB RAM, 0.40–0.80 s batch time, tree models, quad-core edge CPU | Not identified (possibly the same edge paper; not checked) | Not found | 72–109 MB per tree model, 111 MB whole process; 0.23–3.9 ms per batch of 32 windows | Similar memory; the batch sizes of the source are unknown, so the times cannot be compared |
| 1.73–3.01 s batch time, 240–282% CPU, MLP, same hardware | Not identified | Not found | MLP: 1.0 ms per 32 windows, 386 MB, at most 100% (one core by the cap) | Over 100% CPU means the source used several cores; this project caps at one. The project's MLP is small (0.08 MB), and its cost is mostly PyTorch's memory |

**Spec inconsistency found:** the Design Spec gives 80–113 MB, the Architecture Spec's sanity note gives 80–112 MB. Use the value in the source once it is found.

**What the comparison supports.**
- **Accuracy.** The project's accuracy is in the range prior work reports, at flow and at window level. That says little: the test data is about 98% benign.
- **Memory.** A full one-way detector (capture, windows, two models and the dashboard server) fits in the RAM prior work reports for a tree model alone. This needed the NumPy export of task 5.2.
- **Not supported.** Claims that the project is faster than prior work. The measured work differs, and the reported times could not be checked.

## 4. Gaps that remain open

- **Cross-environment false alarms.** On MAN-IF the edge view stays at a 21% clean incident FPR, far above the target. The cause is training benign with no busy multi-client servers (`incidents.md`).
- **Probe-style port scans in CIC-IDS2017.** Recall is 0.64–0.75 without the testbed scan run (`scan-testbed.md`).
- **The gentlest held-out RoQ setting** (T = 4 s, ON = 0.1 s). It is detected, but slowly (median 19 s in the victim view).
- **Single hardware.** Docker Desktop on one laptop only. The 1 vCPU VM and the Raspberry Pi runs were not done.
- **Literature sources.** Three of the five §6.2 values have no confirmed source (section 3).
