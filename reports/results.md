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
- **CPU % at 10,000 packets/s**, measured live per model, one protected destination (`edge_benchmark.md`, "Live CPU per model"): DT 45%, RF 46%, XGBoost 42%, FRE 41%, deployed 44% (36% in the task 5.2 run), MLP 58%. Every model kept up with no drops. The spread between tree models is within host noise; parsing and windowing, shared by every model, take nearly all of it.
- **MLP memory** includes PyTorch, the real deployment cost (Methodology §5.3). It is the only model over the 200 MB target.

## 3. Comparison with prior work (Design Spec §6.2)

> **Values in this section are reported in prior work. They are not this project's results.** They come from other data, features, splits and hardware, so they are not directly comparable.

**Sources** (each value below was checked against the paper's PDF):
- **[Rosay]** A. Rosay, E. Cheval, F. Carlier, P. Leroux, "Network Intrusion Detection: A Comprehensive Analysis of CIC-IDS2017", ICISSP 2022. DOI 10.5220/0010774000003120.
- **[Rios]** V. de Miranda Rios, P. R. M. Inácio, D. Magoni, M. M. Freire, "Detection of Slowloris Attacks using Machine Learning Algorithms", ACM SAC 2024. DOI 10.1145/3605098.3635919.
- **[Asulba]** B. Asulba, P. F. Souto, L. Almeida, "Bringing IoT Intrusion Detection to the Edge", ICFNDS 2024. DOI 10.1145/3726122.3726166.

| Reported in prior work | Source | This project (measured) | Comparison |
| :--- | :--- | :--- | :--- |
| 99.88–99.96% accuracy, FPR 0.06–0.13%, DT and RF, flow-level, binary (benign vs attack) | [Rosay] Table 3 (LYCOS-IDS2017 99.92–99.96%; original CIC-IDS2017 CSVs 99.88–99.90%) | Flow level, LYCOS, 5 classes, temporal split: 99.8% accuracy, benign FPR 0.01–0.02%, macro-F1 0.970–0.985. Window level: 99.74–99.86% accuracy, macro-F1 0.925–0.959 | Accuracy is close at both levels. It says little, because about 98% of our test windows are benign. Macro-F1 shows what accuracy hides: 8–9% of slow-HTTP flows are missed. Windows give per-second alerts; flow records exist only after a flow ends |
| 99.80% test accuracy for FRE, attack recall 99.70%, FPR ≈ 0.18%; DT, XGBoost, RF 99.29–99.54% | [Rios] Table 4. The FPR is derived from its confusion matrix (0.90 FP against 494.90 TN; legitimate recall 99.82%) | Deployed model on the same Slowloris traces, window level: SLOW_HTTP recall 0.912, benign FPR 0.96%. On MAN-IF, held out of training: recall 0.86–0.88. Incident FPR after the buffer: 0.014–0.032% | [Rios] merges the four traces and splits records 75:25 at random, so neighbouring seconds of one attack sit in both train and test. This project splits in time and holds MAN-IF out, which is harder; its window recall is lower. Our incident-FPR target (0.085%) is stricter than the source's 0.18% |
| Tree models (DT, XGBoost, RF, FRE): 86–113 MB RAM, 137–159% CPU, 0.40–0.80 s to classify the test set | [Rios] Table 6. GNU `time` over each classification run, desktop quad-core CPU, 8 GB | Whole benchmark process: 72–109 MB per tree model; the whole server with two models, capture and dashboard: 111 MB. CPU capped at one core. 0.23–3.9 ms per batch of 32 windows | Memory is measured the same way (whole process) and is similar. The times are not comparable: the source times a whole run (about 563 test records per repeat), likely including start-up, while this project times one batch of windows |
| MLP: 80–90 MB RAM, 246–282% CPU, 1.73–3.01 s | [Rios] Table 6 | MLP (PyTorch, 1 thread): 386 MB, at most 100% of one core, 1.0 ms per batch of 32 | The source's MLP used more CPU and time than its trees but not more RAM. Ours uses far more RAM: the source's MLP is scikit-learn's (its Table 2 parameters), ours runs on PyTorch, whose runtime is most of the 386 MB (task 5.2). Over 100% CPU means the source used several cores |
| `tstat` flow-feature extraction: 0.35 ms per packet, 2.43 ms per flow, 22 MB; over 3,800 packets/s without drops; one-class SVM inference 6.59–27.81 ms per flow | [Asulba] Tables 7, 8 and 11, Raspberry Pi 3B+ | 18.8 µs per packet (parse and window update); 25,000 packets/s with no drops on one laptop core | Different hardware (Cortex-A53 against an x86 laptop core) and different work (TCP flow tracking against one-way windows). The comparison only shows that per-packet work in Python fits on one core; a Raspberry Pi run (optional in task 5.2, not done) would be needed to compare like for like |

**Values removed.** The Design Spec used to list "99.77%" accuracy, "FPR 0.085%" for FRE, and "~1.27 ms/packet". None of the three is in these papers, so they were removed from the specs (Design Spec §6.2 note). The 0.085% incident-FPR target stays as a project choice. "80–112 MB" and "80–113 MB" in the specs are now 86–113 MB, the value in [Rios].

**What the comparison supports.**
- **Accuracy.** The project's accuracy is in the range prior work reports, at flow and at window level. That says little on data that is about 98% benign.
- **Memory.** The complete one-way detector (capture, windows, two models and the dashboard server, 111 MB) fits in the RAM [Rios] reports for one tree model's classification run. This needed the NumPy export of task 5.2.
- **Generalisation.** Prior work's near-perfect Slowloris scores come from a random split of merged traces. With a temporal split and an unseen network, this project's recall is lower and false alarms are higher. That difference is a finding to report, not a weakness hidden by the comparison.
- **Not supported.** Claims that the project is faster than prior work. The measured work and the hardware differ.

## 4. Gaps that remain open

- **Cross-environment false alarms.** On MAN-IF the edge view stays at a 21% clean incident FPR, far above the target. The cause is training benign with no busy multi-client servers (`incidents.md`).
- **Probe-style port scans in CIC-IDS2017.** Recall is 0.64–0.75 without the testbed scan run (`scan-testbed.md`).
- **The gentlest held-out RoQ setting** (T = 4 s, ON = 0.1 s). It is detected, but slowly (median 19 s in the victim view).
- **Single hardware.** Docker Desktop on one laptop only. The 1 vCPU VM and the Raspberry Pi runs were not done.
