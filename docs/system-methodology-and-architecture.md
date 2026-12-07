# System Methodology, Datasets, and Model Architecture for Unidirectional Cyber-Threat Detection

> Definitions of features, classes, formulas and thresholds are in the *System Design Specification* (the "Design Spec"). This document explains **how** the project builds and evaluates the system, and **why** each method was chosen. Figures marked *reported in prior work* come from published papers and must be cited; every other figure is a target that this project will measure.

## 1. Introduction & Problem Statement

Intrusion detection systems often see only one direction of traffic. Asymmetric routing, optical taps, data diodes and some edge gateways expose only packets travelling one way. Flow-based tools such as CICFlowMeter compute many features from the backward direction: return packet counts, backward inter-arrival times, server flags. When return traffic is missing, those features are empty or wrong, and models trained on them degrade.

This project builds a **passive, bounded-state, header-only** detector that classifies **1-second windows of inbound traffic per protected destination host**. It targets both high-rate attacks (volumetric DoS, port scans, brute force) and stealthy low-rate attacks (Slowloris/slow-HTTP and Reduction-of-Quality).

The methodology has five parts, one for each objective:

1. **Unidirectional feature pipeline**: 37 window features extracted identically from PCAP files and live capture.
2. **False-alarm suppression**: a per-destination M = 5 temporal decision buffer combined with the FRE (Fuzzy + Random Forest + Euclidean distance) hybrid.
3. **Low-rate attack detection**: dedicated dispersion, payload-shape and burstiness features, evaluated with class-specific recall and a cross-environment test.
4. **Lightweight optimisation and edge evaluation**: RFE over the window features, and tree models benchmarked against an MLP under a 1-core / 512 MB cap.
5. **Real-time dashboard**: alerts with severity, confidence, victim host, top sources and evidence.

---

## 2. Unidirectional Feature Engineering (Objective 1)

### 2.1 Why per-destination windows
Aggregating all traffic on a link into one window dilutes low-rate attacks. A Slowloris attack sending tens of packets per second disappears among thousands of benign packets. Grouping packets by protected destination IP means each victim's window contains mostly its own traffic. It also tells the operator *which* host is under attack. The state needed is bounded: per-window counters for each active destination, plus a 50-value sub-bin history. No TCP session table is kept.

### 2.2 Window parameters
| Parameter | Value |
| :--- | :--- |
| Window | Tumbling ΔT = 1.0 s |
| Sub-bins | 10 × 100 ms per window |
| Context history | 50 sub-bins (5 s); 10 s of window totals |
| Packet length | IP total length |
| Capture NIC | Offloads (GRO/LRO/GSO) disabled |

### 2.3 Feature groups (37 features; full table in Design Spec §3.2)
- **Volume**: packet and byte counts.
- **Inter-arrival times**: mean, standard deviation, minimum and maximum. These are computed with Welford's running algorithm, so they cost O(1) per packet.
- **Packet sizes**: mean and variance of IP length, plus four bins (≤ 64 B, 65–1024 B, 1025–1500 B, > 1500 B).
- **TCP flags**: counts of SYN, ACK, FIN, RST, PSH and URG, plus the SYN-without-ACK ratio.
- **Dispersion**:
  - normalised Shannon entropy of 5-tuples and of destination ports, H / log₂N, which always lies in [0, 1];
  - distinct counts of source IPs, source ports, destination ports and 5-tuples.
- **Payload shape**: fraction of TCP packets with PSH set and a 1–100 byte payload. This is a slow-HTTP keep-alive indicator that needs only the payload *length*, never the payload content.
- **Burstiness**: coefficient of variation, peak ratio and active fraction over the 10 sub-bins of the window, plus CV and peak ratio over the last 5 s.
- **Memory**: packets, SYNs, RSTs, destination ports, 5-tuples and small-PSH ratio summed over the last 10 s.

**Why entropy is normalised.** Raw entropy can never exceed log₂N. For a 100-packet window the maximum is 6.64 bits, and a raw threshold of 8.5 bits needs at least 362 packets in the window. Normalisation removes this dependence on volume. All thresholds are learned from data.

### 2.4 Direction ablation
The claim that forward-only information is sufficient is tested in two complementary experiments:

1. **Flow-level ablation (LYCOS-IDS2017).** The same RF/XGBoost models are trained on (a) all flow features and (b) forward-direction features only, with every `Bwd*` feature and every feature that mixes both directions removed. Macro-F1 and per-class recall are compared on the same temporal test split. "Forward" means from the flow's initiator, so for benign flows that leave the protected LAN it is not what an inbound-only sensor sees; a third variant, (c), takes the same features from whichever direction reaches the protected LAN. Flows that start and end in different splits are dropped. The project's hypothesis is a loss of ≤ 1 percentage point in macro-F1. Whatever the result, it is reported as measured.
2. **Window-level confirmation.** The 37 window features are inbound-only by construction. Their macro-F1 is compared with result (a) to show what is gained or lost by moving from bidirectional flows to one-way windows.

---

## 3. False-Alarm Suppression (Objective 2)

### 3.1 Temporal decision buffer
Single-window classifications produce isolated false positives, for example from a legitimate burst or a brief congestion event. For each protected destination the system keeps the last five per-window attack probabilities and computes the weighted score

$$S(t) = \sum_{k=0}^{4} w_k P(t-k), \quad w = (0.30, 0.25, 0.20, 0.15, 0.10).$$

**Alert states** (defaults, tuned on the validation split)
- **Legitimate**: S(t) ≤ 0.40 (and, as designed, a fuzzy suspicion score below 0.60).
- **Warning**: S(t) > 0.40. A warning means "watch this host". The designed fuzzy-only warning (suspicion ≥ 0.60 on its own) was turned off in task 4.4: the score does not separate benign from attack windows (Design Spec §5.5).
- **Incident**: S(t) > 0.70 **and** at least 3 of the last 5 windows have P > 0.5. The incident clears only after S(t) < 0.40 for 3 consecutive windows.

**Measured behaviour of the reference implementation**
- One spike surrounded by benign windows gives at most a Warning.
- A sustained attack reaches Incident in its 3rd window, so the minimum detection delay is about 3 s.
- Detection delay is therefore reported next to the false-positive rate. Both are part of the trade-off.

### 3.2 FRE hybrid (Fuzzy + Random Forest + Euclidean distance)
FRE addresses windows where benign bursts and low-rate attacks overlap in feature space. It runs in four steps:

1. **Fuzzification.** Three inputs are each mapped to Low, Medium and High degrees with trapezoidal membership functions, giving 9 membership degrees:
   - E = normalised 5-tuple entropy
   - V = log₁₀(packet count + 1)
   - B = sub-bin CV

   The corner points come from training-set percentiles.
2. **Fuzzy inference.** A 9-rule Mamdani rule base over V × E (Design Spec §5.3) produces an interpretable suspicion score s_fuzzy, which is also shown on the dashboard as an explanation.
3. **Random Forest.** The RF is trained on the selected features, the 9 membership degrees and s_fuzzy, and outputs class probabilities.
4. **Euclidean-distance resolution.** This step runs only when a prediction is ambiguous: the top-2 probability margin is < 0.20, or the fuzzy score and the RF disagree by more than 0.50. The standardised feature vector is compared with 5 k-means prototypes per class, and the distance-based probabilities are blended 50/50 with the RF probabilities.

Ablation: FRE is evaluated against (i) RF alone, (ii) RF plus fuzzy features without the ED step, and (iii) full FRE. This shows what each stage contributes.

**Decision input (added in task 4.3).** The buffer is fed the mean of the XGBoost and FRE class probabilities, not XGBoost alone. On the unseen MAN-IF network, XGBoost alone puts 43–46% of benign seconds into an incident; FRE seldom flags them, and the mean keeps XGBoost's test-split detection. Design Spec §4 has the details and the hold-out caveat.

---

## 4. Stealthy Low-Rate Threat Detection (Objective 3)

### 4.1 Slowloris / slow-HTTP
**Mechanism.** The attacker opens many HTTP connections to **one** web service (port 80 or 443). It sends partial request headers and then periodically sends small header lines (e.g. `X-a: b\r\n`) without ever completing the request with `\r\n\r\n`. The server's worker pool is exhausted while traffic volume stays low.

**What the one-way sensor sees at the victim** (no HTTP responses are needed)
- `distinct_dst_ports` = 1, which separates Slowloris from scans.
- Many concurrent connections: high `distinct_src_ports`, `distinct_5tuples` and `h_5tuple_norm`.
- Many small PSH segments: high `small_psh_ratio`, small `len_mean`, low `len_var`.
- Regular, timer-driven sending: low `iat_std_ms` relative to `iat_mean_ms` once many connections interleave.
- Low to moderate `pkt_count`. Volume thresholds alone will not catch it.

High destination-port dispersion is a **port-scan** signature, not a Slowloris signature.

### 4.2 Reduction of Quality (RoQ)
**Mechanism.** Short, high-rate bursts with period T are sent towards a bottleneck. Each burst fills router queues and forces TCP flows into retransmission timeouts. Average bandwidth stays low.

**What the one-way sensor sees**
- **Period ≤ 1 s** (e.g. 300 ms ON / 700 ms OFF): bursts sit *inside* one window. `subbin_cv` and `subbin_peak_ratio` are high, and `subbin_active_frac` is about ON ÷ T. A synthetic 300 ms burst gave CV ≈ 1.5, peak ratio ≈ 3.35 and active fraction 0.3.
- **Period > 1 s** (e.g. T = 2–4 s): some windows contain no burst. The 5-second context features `ctx5_subbin_cv` and `ctx5_peak_ratio` stay high even in these quiet windows (≈ 2.6 for T = 2 s in testing, against ≈ 0 for steady traffic). Every window of the attack therefore looks anomalous and the decision buffer does not suppress it.
- Mixed small probe and full-size packets raise `len_var`.

### 4.3 Evaluation focus for Objective 3
- Per-class recall and precision for `SLOW_HTTP` and `ROQ`, not just overall accuracy.
- **Cross-environment test**: train on Slowloris traces from some environments, then test on a trace from an environment never seen in training (§7.2).
- **RoQ parameter sweep**: detection rate and delay for T ∈ {1, 2, 4} s and ON durations ∈ {0.1, 0.3, 0.5} s. One configuration is held out entirely from training.

---

## 5. Lightweight Model Optimisation & Edge Evaluation (Objective 4)

### 5.1 Recursive Feature Elimination
- **Window features.** RFECV with a Random Forest base estimator removes one feature per step from 37 down to 5. It is scored on macro-F1 with blocked temporal cross-validation and run on the training split only, to avoid selection bias. The curve of macro-F1 against the number of features is reported, along with the chosen subset, and the fixed subset sizes k ∈ {8, 12, 16, 20} are compared.
- **Flow features (LYCOS baseline).** The same procedure is applied to the 80+ LYCOS-IDS2017 flow features. This is where the "reduce to 20–50 features" result reported in prior work can be checked.
- **Cost of features.** For each subset, the per-packet processing cost and inference time are reported. Removing a feature only saves runtime if its computation is removed from the extractor, and this is measured, not assumed.

### 5.2 Models compared
| Model | Role |
| :--- | :--- |
| Decision Tree (CART) | Fastest, most interpretable |
| Random Forest | Primary ensemble and RFE estimator |
| XGBoost (`hist` tree method) | Boosted trees for imbalanced classes |
| FRE hybrid | False-alarm suppression and ambiguity resolution |
| MLP (PyTorch, CPU) | Deep-learning baseline |

Gaussian Naive Bayes and LDA are optional quick baselines. BiGRU is an optional stretch goal and is not required.

### 5.3 Edge benchmark protocol
- **Environment.** A Docker container capped with `--cpus=1.0 --memory=512m --memory-swap=512m`. Each model is run in its own fresh process. Optionally the run is repeated on a 1 vCPU / 512 MB VM, and on a Raspberry Pi 4 if one is available.
- **Measurements**:
  - per-packet processing cost (µs, mean/p99);
  - sustained throughput before 0.1% drops (`tcpreplay` at increasing rates);
  - per-window batched inference latency (ms, p50/p95);
  - peak RSS (`ru_maxrss`);
  - CPU % of the single core;
  - model file size and training time.
- **Fairness.** Every model is evaluated on the same windows, the same features and the same cap. MLP memory includes the PyTorch runtime, because that is the real deployment cost.
- **Reference values.** Values *reported in prior work* (86–113 MB RAM and 0.40–0.80 s per test set for tree models, 246–282% CPU and 1.73–3.01 s for an MLP, Rios et al., SAC 2024; 0.35 ms per packet for flow-feature extraction on a Raspberry Pi 3B+, Asulba et al., ICFNDS 2024; sources in Design Spec §6.2) are discussed alongside the project's measurements. They are not presented as the project's results.

---

## 6. Real-Time Threat Monitoring Dashboard (Objective 5)

| Panel | Content |
| :--- | :--- |
| Live incident feed | Time, victim destination IP, top 3 contributing sources (src IP, dst port, protocol, packet share), threat class, severity (LOW / MEDIUM / HIGH / CRITICAL), class probability |
| Decision buffer view | The last 5 probabilities as bars, the aggregated score S(t) with the θ_W and θ_I lines, current state, fuzzy suspicion score, and whether ED resolution was used |
| Evidence panel | Time series for the selected host: packet count, normalised entropy, distinct source ports, `small_psh_ratio`, sub-bin CV, flag breakdown |
| Edge telemetry | CPU % of the core, RSS (MB), per-packet cost (µs), window inference latency (ms), drop rate |

Threat classes on the dashboard are exactly the model's classes: `VOLUMETRIC_DOS`, `SLOW_HTTP`, `ROQ`, `PORTSCAN`, `BRUTE_FORCE`.

---

## 7. Experimental Protocol

### 7.1 Data preparation
1. Extract window features from **raw PCAPs** with the project's own extractor. Pre-computed flow CSVs are never used as model input for the window models.
2. Label packets, then windows, using the rule in Design Spec §3.3: majority attack fraction ≥ 0.5, `MIXED` windows excluded from training, and quiet in-episode RoQ windows labelled `ROQ`.
3. Clean the data: undo offload artefacts, and check for NaN or infinite values (there should be none, by construction). CIC-IDS2017 and the MAN-Pal trace were captured with NIC offloads on, so some TCP packets are merged segments over 1500 B. When the offline PCAPs are windowed, each such packet is split into the MTU-sized segments the wire carried (headers repeated, FIN/PSH on the last, same timestamp; `resegment` in `src/datasets/build_windows.py`). Live capture runs with offloads off and never sees these packets. Dropping the affected windows instead, as first planned, would remove 11% of CIC benign windows (all its large transfers) and 94% of MAN-Pal's attack windows (task 2.5 EDA, `reports/eda.md` §4).

### 7.2 Splits (no temporal leakage)
Neighbouring windows are almost identical. A random shuffle would put near-duplicates in both the training and test sets and inflate scores. The project therefore splits by time.
- **CIC-IDS2017 (per capture day)**: within each day, the first 70% of the usable timeline (first to last window not labelled `EXCLUDE`) is used for training, the next 10% for validation and the last 20% for testing. A 60-second purge gap follows every change of split; purged windows are never used. Each attack period is cut 70 / 10 / 20 on its own timeline, so every attack tool appears in both training and test. An attack period is the windows of one attack tool merged across gaps under 10 minutes, at least 5 minutes long. The 70 / 10 / 20 cut runs up to the 95th percentile of its windows (stray packets otherwise stretch a period minutes past the real attack, leaving its test part almost empty), and the test part then runs on to its last window, so no tail of an attack is trained on after its test part; shorter periods follow the day's split. A day-level cut alone would have put all of Tuesday's SSH-Patator and Wednesday's slow-HTTP attacks outside the test segment. Periods are formed per tool, because tools can run minutes apart: Slowloris and Slowhttptest (4 minutes), Hulk and GoldenEye (3 minutes). With periods per class, as first built, GoldenEye was only in validation and test and CIC Slowloris only in training (found in task 2.7, changed 2026-12-04).
- **Distributed Slowloris traces**: each environment's trace is split by time in the same way, but with a **10-second** purge gap and a 1-minute minimum attack period. The traces last only 8.5–13 minutes, with 3.5–9 minutes of attack, so a 60-second gap would leave no validation or test part. 10 s still covers the 10 s `ctx10_*` history, the longest reach across windows. Additionally, one whole environment is held out as a cross-environment test.
- **RoQ testbed**: split by time, and one (T, ON) configuration is held out entirely, together with the 10 s after each of its episodes (its pulses are still in the `ctx10_*` history).
- **Implementation**: `src/datasets/splits.py`. Split plans (time intervals per day or trace) are stored in `data/splits/<source>.json`; counts are in `reports/window-datasets.md`.
- **Hyperparameter tuning**: 5-fold blocked cross-validation on the training split. Folds are contiguous 5-minute blocks, using `GroupKFold` on block IDs.
- **Class balancing**: SMOTE or class weights are applied **inside training folds only**, never to validation or test data.

### 7.3 Metrics
- **Window level**: macro-F1 (headline), per-class precision and recall, confusion matrix, and PR-AUC for attack vs benign. Accuracy is reported but is not a headline metric.
- **Incident level** (after the buffer): false-positive rate on benign windows, false incidents per host-hour, episode detection rate, detection delay (median and p95).
- **Resource level**: as in §5.3.

### 7.4 Dataset-bias check
Benign traffic from different sources (CIC-IDS2017, Slowloris testbeds, RoQ testbed) differs in ways unrelated to attacks. To make sure the model is not learning "which dataset" instead of "which attack":
- each attack source includes its own benign background;
- results are reported per source;
- a dataset-identity classifier is trained on benign windows only. If it reaches near-perfect accuracy, this is noted as a threat to validity.

---

## 8. Dataset & Model Summary

| Dataset | Use in project | Classes used | Form used |
| :--- | :--- | :--- | :--- |
| CIC-IDS2017 raw PCAPs | Main training and evaluation for window models | BENIGN, VOLUMETRIC_DOS, SLOW_HTTP, PORTSCAN, BRUTE_FORCE | Project's 37 window features |
| LYCOS-IDS2017 (LycoSTand flows) | Packet labels (flow join); flow-level baseline; direction ablation | Same mapping | Corrected flow CSVs |
| Distributed Slowloris traces | Objective 3; cross-environment test | BENIGN, SLOW_HTTP | Window features from PCAP |
| RoQ testbed traces (generated) | Objective 3 | BENIGN, ROQ | Window features from PCAP |
| Edge-IIoTset (optional) | Extra IoT validation if time allows | Mapped where possible | Window features from PCAP |

Full dataset details, sizes and the RoQ generation procedure are in the *Datasets and Models Specification*.

---

## 9. Expected Contributions

When implemented and measured, the project will deliver:
1. A header-only, inbound-only, per-destination window feature set that can be extracted at ≥ 10,000 packets/s on one CPU core.
2. A measured comparison of bidirectional-flow and one-way-window detection on the same underlying traffic.
3. A decision buffer and FRE hybrid evaluated on the trade-off between false-alarm rate and detection delay.
4. Low-rate attack detection, including a cross-environment test for Slowloris and a parameter sweep for RoQ.
5. A like-for-like edge benchmark of tree models against an MLP under a 1-core / 512 MB cap.
6. A live dashboard that explains each alert.

The final report states every result as measured. Numbers from prior work are cited and kept separate.
