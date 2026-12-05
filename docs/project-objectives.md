# Objectives of the Project

This document specifies the five core objectives of the project **AI-Based Cyber-Threat Detection via Unidirectional IP Traffic Analysis**, together with the measurable success criteria used to judge each one. All numeric targets are defined once in the *System Design Specification* (§6, "Targets") and are repeated here only for convenience.

**Scope assumption.** The sensor observes only one direction of traffic: packets travelling *towards* a set of protected hosts (inbound). Return traffic from those hosts is never seen. Classification is performed on 1-second windows of traffic aggregated per protected destination host, using packet headers only (no payload inspection, no TLS decryption).

---

## 1. Unidirectional Feature Engineering
Extract a compact set of unidirectional window-level statistical features (inter-arrival times, packet length distributions, protocol flag counts, normalised traffic entropy, source/port dispersion and sub-second burstiness) relying purely on one-way packet headers, without session reconstruction or return-path information.

**Success criteria**
- A 37-feature extractor running from PCAP files and live capture, with identical output in both modes (unit-tested).
- Per-packet processing cost (parse + feature update) ≤ 50 µs mean on one CPU core.
- A direction ablation on LYCOS-IDS2017 flow data that reports how much macro-F1 is lost when all backward-direction features are removed.

## 2. False-Alarm Suppression Mechanism
Develop a low-overhead temporal decision-score buffer, combined with fuzzy inference, that aggregates **per-window** anomaly probabilities into high-confidence incident alerts.

**Success criteria**
- An M = 5 window weighted buffer with a three-state alert machine (Legitimate / Warning / Incident).
- Incident-level false-positive rate ≤ 0.085% of benign windows on held-out benign traffic.
- ≥ 95% of attack episodes raise an Incident; median detection delay ≤ 5 s.

## 3. Stealthy Low-Rate Attack Detection
Integrate temporal-variance and dispersion metrics to identify low-rate DoS threats (Slowloris/slow-HTTP and Reduction-of-Quality pulsing attacks) under strict one-way constraints, without observing server responses.

**Success criteria**
- Window-level recall ≥ 0.90 for the SLOW_HTTP and ROQ classes on the temporal hold-out test set.
- Cross-environment test: recall reported on a Slowloris trace from an environment not seen in training.

## 4. Lightweight Model Optimisation & Edge Evaluation
Optimise tree-based ML models using wrapper-based feature selection (RFE) and benchmark detection quality, memory footprint, CPU usage and latency against a deep-learning baseline on resource-capped edge hardware (Docker container capped at 1 CPU core and 512 MB RAM).

**Success criteria**
- RFE-selected tree models whose macro-F1 is within 1 percentage point of the same model on all 37 features.
- A benchmark table (DT, RF, XGBoost, FRE, MLP) measured under the same cap: macro-F1, peak RSS, CPU %, per-window inference latency (p50/p95), training time.

## 5. Real-Time Threat Monitoring Dashboard
Implement a dashboard displaying live detections, threat categories, severity levels, confidence scores, timestamps, the affected destination host with its top contributing sources, and the supporting evidence features behind each alert.

**Success criteria**
- An alert appears on the dashboard ≤ 1 s after its window closes.
- Every alert shows its decision-buffer scores, fuzzy suspicion score and top evidence features.
