# Specification of Benchmark Datasets and Machine Learning Models

> Class definitions, the window-labelling rule and feature definitions are in the *System Design Specification* (§3). Counts and figures quoted from dataset papers are marked *as reported*. They must be cited in the report and checked against the downloaded files in Week 1 (see the checklist in §6).

## 1. How Data and Models Fit Together

The deployed detector classifies **1-second windows of inbound traffic per protected destination** using 37 header-only features. To avoid any mismatch between training and serving:
- **Window models are trained only on features produced by the project's own extractor from raw PCAP files.** The same code runs in live deployment.
- Pre-computed flow CSVs (CIC-IDS2017 / LYCOS-IDS2017) are used for three things only:
  1. as a source of **ground-truth labels**, joined to packets by 5-tuple and time;
  2. for a **flow-level baseline**;
  3. for the **forward-only vs bidirectional direction ablation**.

---

## 2. Datasets

### 2.1 CIC-IDS2017 (raw PCAPs) — primary training and evaluation data
- **Source**: Canadian Institute for Cybersecurity, University of New Brunswick. Cite Sharafaldin, Habibi Lashkari and Ghorbani, ICISSP 2018.
- **Content (*as reported*)**: 5 working days (Monday–Friday) of benign background traffic with scheduled attacks, about 50 GB of PCAPs, and CICFlowMeter CSVs with 2,830,743 flow records, of which 2,273,097 are benign.
- **Use in this project**: the PCAPs are passed through the 37-feature window extractor. Protected destinations are the victim network's internal server/host prefix, taken from the dataset's published topology.
- **Classes used**:

  | Dataset label | Project class |
  | :--- | :--- |
  | BENIGN | `BENIGN` |
  | DoS Hulk, DoS GoldenEye, DDoS | `VOLUMETRIC_DOS` |
  | DoS Slowloris, DoS Slowhttptest | `SLOW_HTTP` |
  | PortScan | `PORTSCAN` |
  | FTP-Patator, SSH-Patator | `BRUTE_FORCE` |

- **Excluded**: Web Attacks, Infiltration, Bot and Heartbleed. They are payload- or host-level and cannot be identified reliably from inbound headers. This is stated as a limitation.

### 2.2 LYCOS-IDS2017 — labels, flow baseline and direction ablation
**Problems in the original CIC-IDS2017 CSVs (*as reported* by the LycoSTand authors; cite their paper)**
- Large numbers of empty rows, and NaN/Infinity values from division by zero in rate features.
- Flows are not terminated on TCP RST, so later packets with the same 5-tuple are merged into stale flows.
- Several bulk and directional features (e.g. `Bwd PSH Flags`, `Fwd/Bwd Avg Bytes/Bulk`) are constant zero.
- Labelling overlaps on Thursday afternoon (infiltration and port-scan activity).

**LYCOS-IDS2017** regenerates the flows from the original PCAPs with the LycoSTand extractor. It terminates flows correctly on FIN/RST and drops the ambiguous Thursday infiltration traffic.

**Reported composition (*as reported*; verify after download)**

| Dataset variant | Flow instances | Benign | Attack classes (instances) |
| :--- | :--- | :--- | :--- |
| Original CIC-IDS2017 CSV | 2,830,743 | 2,273,097 | DoS (Hulk, Slowloris, Slowhttptest, GoldenEye), PortScan, DDoS, Brute Force, Web Attacks, Infiltration, Bot, Heartbleed |
| LYCOS-IDS2017 | 1,837,500 | 1,395,659 | DoS Hulk (158,988), PortScan (160,106), DDoS (95,683), DoS GoldenEye (6,765), DoS Slowloris (5,674), DoS Slowhttptest (4,866), FTP-Patator (4,003), SSH-Patator (2,959), Web Attacks (2,033) |

**Uses**
1. **Packet labels.** Each packet is joined to a LYCOS flow by 5-tuple (either orientation), with its timestamp inside [flow start, flow end]. If the flow identifiers or timestamps needed for this join are missing from the released files, labels fall back to published attacker IPs and attack time ranges.
2. **Flow-level baseline.** RF/XGBoost on all flow features, then RFE down to 20–50 features. This puts the 99.88–99.96% accuracy *reported in prior work* (Rosay et al., ICISSP 2022) into context, using the project's own temporal split.
3. **Direction ablation.** All flow features vs forward-only flow features (every `Bwd*` feature and every feature mixing both directions removed), evaluated on the same split.

The exact feature count of the release (reported as 82–84 depending on whether identifier columns are counted) is recorded after download, and one number is used throughout the report.

### 2.3 Distributed Slowloris traces — Objective 3 and cross-environment test
- **Description (*as reported* in the source publication; cite it)**: multi-source Slowloris traces produced with `slowhttptest`. They cover an emulated network (Netkit: 4 attacker VMs, 3 legitimate clients, 1 web server), a LAN testbed and two metropolitan-area testbeds (MAN-IF, MAN-Pal). The four traces are published on Zenodo; reported sizes are about 40.6 MB (emulated), 1.0 GB (LAN), 165.5 MB (MAN-IF) and 23.6 MB (MAN-Pal).
- **Use**:
  - PCAPs go through the window extractor, with the web server as the protected destination.
  - Each trace is split by time (70 / 10 / 20), with a 10 s purge gap because the traces are only 8.5–13 minutes long (Methodology §7.2).
  - **Cross-environment test**: **MAN-IF** (`man_if.pcap`, HTTP on port 8080) is held out completely and used only for testing. It was changed from MAN-Pal after the Week-1 check: the downloaded MAN-Pal trace is 710.5 MB of HTTPS (port 443), not 23.6 MB, and it is the only TLS trace. It stays in training so the model sees encrypted Slowloris. Then a held-out miss means the model failed to generalise to a new network, not to a new protocol. MAN-Pal test-split results are still reported per source (see `reports/dataset-verification.md`).
- **Signature at the victim**: one destination port, with many source ports and 5-tuples. The EDA confirmed the last two; it rejected low `len_var`, and `small_psh_ratio` depends on the source (Design Spec §3.2).

  It is **not** high destination-port dispersion.

### 2.4 RoQ traces — generated in an isolated testbed
Public RoQ traces are scarce, so the project generates its own, following the M-RoQ approach (`hping3` floods switched on and off by a timing wrapper) described in the literature.

- **Isolation (mandatory)**:
  - Docker containers on a user-defined bridge network created with `internal: true`, so it has no route to the host LAN or the internet.
  - Rate limits are set inside the testbed.
  - Traffic is never sent to real networks or third-party addresses.
- **Topology**:
  - 1 victim (a web server plus an iperf3 server for legitimate TCP flows);
  - 1 router container with a constrained egress queue (`tc`: HTB plus netem);
  - 2–3 benign clients producing continuous web and iperf3 traffic;
  - 1–3 attacker containers;
  - a capture container on the victim side running `tcpdump` (inbound direction only);
  - a second capture on the router's link, recording packets for the victim as they arrive, in front of the bottleneck queue (`edge_*.pcap`, dataset `roqedge`). Added after the task 2.5 EDA: at the victim, behind a link kept full by iperf3, the bursts replace benign packets instead of adding to them, so the pulse shape barely shows (`reports/eda.md` §3). Both views share the episodes and labels.
- **Parameter grid**:
  - period T ∈ {1, 2, 4} s;
  - ON duration ∈ {0.1, 0.3, 0.5} s;
  - single and multiple attackers;
  - spoofed or fixed sources (spoofing allowed inside the isolated network only).
- **Run design** (`testbed/`):
  - A 300 s benign baseline first. The dataset starts there (first episode start − 300 s); anything earlier in the capture is start-up and setup checks, not data.
  - Then **10 rounds**. Each round runs all nine (T, ON) pairs in shuffled order, as 40 s episodes separated by 20 s benign gaps.
  - The attacker variant rotates per round: 1 fixed, 3 fixed, 1 spoofed, 3 spoofed.
  - Running each pair in every round puts every configuration into the train, validation and test parts of the time split. Running the pairs back to back would have put only the last configurations into the test split.
- **Implementation choices** (Week 3):
  - **One subnet.** Docker drops cross-subnet traffic on internal networks, so the testbed is a single internal subnet, with host routes forcing all traffic to and from the victim through the router.
  - **Spoofing.** Docker drops frames on an internal network whose source is outside its subnet, so fully random sources (`hping3 --rand-source`) never reach the victim; the first run lost all 36 spoofed episodes this way. Spoofed episodes therefore use a random source per packet from the unused range 10.10.0.100–.249, rewritten by nftables in the attacker container. Up to 150 distinct sources per window is enough to raise `distinct_src_ips` and source entropy; spoofing over the whole IPv4 space is not reproduced.
  - **Bottleneck.** HTB at 10 Mbit/s, then netem with 10 ms delay and a 40-packet limit. Without the delay the RTT is under 1 ms and TCP never reaches a retransmission timeout.
- **Labels**: attack packets are the UDP bursts to the victim's port 9999, which no benign traffic uses, so spoofed sources are labelled correctly too. Episode start and end come from the attackers' own burst logs (first burst start to last burst end plus 50 ms, which covers packets still queued at the bottleneck: measured at most 16 ms after the last burst). Windows are labelled with the Design Spec §3.3 rule: windows inside an episode with an attack fraction below 0.5 are labelled `ROQ`.
- **Effect check**: the throughput of the legitimate iperf3 flows is recorded with and without the attack, to confirm that the generated traffic really degrades quality. The literature reports a drop from 176.61 kb/s to 27.65 kb/s at T = 1 s (*as reported*). The project reports its own measured drop.
- **Hold-out**: one (T, ON) combination (default T = 4 s, ON = 0.1 s) is never used in training.

### 2.5 Port-scan traces — generated in the same testbed
Added in Phase 3 (task 3.3 follow-up, `reports/scan-testbed.md`). All CIC-IDS2017 `PORTSCAN` windows come from one Friday afternoon. Its later part contains a scan style that never occurs in the training split: about 11 packets per second with ACK, PSH and FIN but no SYN, touching 3 ports, probably service probing. Every model missed every such window in validation and test. These traces add scan styles to training. They were designed after seeing that miss, which the reports state. They help with full-speed scans, but not with that probe style, which stays a known limit (`reports/scan-testbed.md`).

- **Isolation:** the same internal network and rules as §2.4. Scans are only ever addressed to the victim (10.10.0.10).
- **Topology:** the §2.4 victim, router and both sensors, plus one `scanner` container (10.10.0.31) running `nmap` (`testbed/docker-compose.scan.yml`).
  - The benign clients send web requests only, with no iperf3 upload (`IPERF=0`). A full 10 Mbit/s upload would outnumber the scan packets in almost every window and turn them into `MIXED`.
  - Datasets: `scan` (victim sensor) and `scanedge` (router sensor). Each is trained with the RoQ view from the same sensor position.
- **Scan styles** (all `-Pn -n`):
  - SYN (`-sS -T4`), connect (`-sT -T4`), ACK (`-sA -T4`): top 1,000 ports;
  - FIN, NULL or Xmas, rotating per round (`-T4`): top 1,000 ports;
  - version detection (`-sV -T4`): top 100 ports;
  - UDP (`-sU -T4`): top 100 ports;
  - slow SYN (`-sS -T2`): top 1,000 ports.
- **Run design:**
  - a 120 s benign baseline;
  - then 10 rounds, each running all 7 styles in shuffled order as 30 s episodes (the scan is repeated within the episode), separated by 20 s benign gaps;
  - then a 300 s benign tail.
  As in §2.4, every style lands in the train, validation and test parts of the time split.
- **Labels:** every packet from the scanner's address is `PORTSCAN`; nothing else uses that address. Windows follow the Design Spec §3.3 majority rule, with no in-episode rule. An in-episode rule (any scanner packet → `PORTSCAN`) was tried and dropped: it did not teach the probe style and lowered validation macro-F1. `scan_episodes.csv` logs each episode's style and times for the reports.
- **Splits:** as for RoQ, 70 / 10 / 20 by time with a 60 s purge (`src/datasets/splits.py`).

### 2.6 Edge-IIoTset — optional
- **Source**: Ferrag et al., IEEE Access, 2022. Cite it, and check the number of attack types and features against the paper and download before quoting them.
- **Use, only if time allows**: run its PCAPs through the window extractor as an extra IoT validation set. The pre-computed CSV features are **not** used for training the window models.

### 2.7 Removed from scope
- **MQTT-IoT-IDS2020**: dropped to keep the 10-week scope realistic. It may be mentioned as future work.

---

## 3. Models

All models are trained on the **RFE-selected window features** (Methodology §5.1) and output probabilities for the 6 classes. P_attack = 1 − P(`BENIGN`).

**Implementation choices made in Phase 3** (not fixed elsewhere in this spec; results in `reports/rfe.md`, `tuning.md`, `fre.md`):
- **RFE forest:** each tree samples 20% of the training windows (`max_samples=0.2`), which makes RFECV about 3× faster. Only the RFE ranking uses it; the trained models do not.
- **Balancing, compared in task 3.2:**
  - class weights (as in §3.1–§3.3);
  - SMOTE, inside the training folds only, raising each attack class to 10% of the benign windows in the fold;
  - none, as a reference.
  The best CV macro-F1 picks each model's balancing.
- **XGBoost feature count:** XGBoost is also run on the top 20 RFE features as well as the chosen subset, because it lost more than 1 pp on the chosen subset. The better CV macro-F1 picks between them.
- **Random search:** DT tries its whole grid (15 draws); RF and XGBoost try 10 draws each. XGBoost's early stopping (20 rounds) uses the validation split, also inside the CV folds, so its validation scores are slightly optimistic.
- **FRE:**
  - The RF reuses the task 3.2 RF settings with class weights rather than being searched again on the augmented input; SMOTE and weights tied in task 3.2.
  - α is chosen on validation from {0.25, 0.5, 0.75}, with ties going to 0.5.
- **Model files:** one per RoQ sensor view: `models/<dt|rf|xgb>_<view>.joblib`, `fre_<view>.joblib`, `mlp_<view>.pt`. The edge runtime uses the same tree models exported to `models/edge_<dt|rf|xgb|fre>_<view>.npz` (task 5.2, `src/models/edge.py`), which predict the same probabilities without scikit-learn.

### 3.1 Decision Tree (CART)
- `criterion='gini'`, `class_weight='balanced'`.
- Tuned: `max_depth` ∈ {8, 12, 16, 24, None}, `min_samples_leaf` ∈ {1, 5, 20}.
- Role: fastest and most interpretable model. Its rules can be exported for the report.

### 3.2 Random Forest
- `max_features='sqrt'`, `class_weight='balanced_subsample'`, `n_jobs=1` at inference (to respect the 1-core cap); training may use all cores.
- Tuned: `n_estimators` ∈ {50, 100, 200}, `max_depth` ∈ {12, 20, None}, `min_samples_leaf` ∈ {1, 5}.
- Role: primary model and RFE base estimator. Tree depth is bounded so that model memory stays predictable.

### 3.3 XGBoost
- `tree_method='hist'`, `objective='multi:softprob'`, `subsample=0.8`, `colsample_bytree=0.8`, `n_jobs=1` at inference. Class imbalance is handled with per-sample weights.
- Tuned: `n_estimators` ∈ {100, 200, 400}, `max_depth` ∈ {3, 6, 8}, `learning_rate` ∈ {0.05, 0.1, 0.2}, with early stopping on the validation split.

### 3.4 FRE hybrid (Fuzzy + Random Forest + Euclidean distance)
| Stage | Configuration |
| :--- | :--- |
| Fuzzification | Inputs E = `h_5tuple_norm`, V = log₁₀(`pkt_count` + 1), B = `subbin_cv`. Low/Medium/High trapezoids with corner points from training percentiles (q₀, q₂₀, q₄₀, q₆₀, q₈₀, q₁₀₀) → 9 degrees |
| Fuzzy inference | 9 Mamdani rules over V × E (Design Spec §5.3); min/max inference; centroid defuzzification → s_fuzzy |
| Random Forest | Same search space as §3.2; input = selected features ‖ 9 degrees ‖ s_fuzzy |
| ED resolution | Triggered if the top-2 margin is < 0.20 or \|s_fuzzy − P_attack\| > 0.50. Prototypes: k-means (k = 5) per class on z-scored selected features. Inverse-distance probabilities blended with RF probabilities (α = 0.5, tuned) |
| Artefact | One `FREModel` object (scaler, corner points, rules, RF, prototypes, feature list) saved with joblib |

The fuzzy and ED stages are implemented in NumPy so that `scikit-fuzzy` is not needed at runtime. `scikit-fuzzy` may be used during development to cross-check the membership functions.

### 3.5 MLP baseline (deep learning)
- **Framework**: PyTorch (CPU build). One framework only; TensorFlow is not used.
- **Architecture**: input of k z-scored features → Dense 128 (ReLU) → Dropout 0.2 → Dense 128 (ReLU) → Dropout 0.2 → Dense 6 (softmax).
- **Training**: Adam (learning rate 1e-3), class-weighted cross-entropy, batch size 256, up to 50 epochs, early stopping on validation macro-F1 (patience 5).
- **Benchmarking**: same windows, same cap, and its own process. Memory includes the PyTorch runtime.
- **Optional stretch**: a BiGRU over sequences of 5 consecutive window vectors per destination, only if the core work is complete.

### 3.6 Optional quick baselines
Gaussian Naive Bayes and LDA (scikit-learn defaults) give a lower bound on performance.

---

## 4. Dataset-to-Model Mapping

| Dataset | Target threats | Feature form | Models evaluated | Key outputs |
| :--- | :--- | :--- | :--- | :--- |
| CIC-IDS2017 PCAPs | Volumetric DoS, slow-HTTP, port scan, brute force | 37 window features (RFE subset) | DT, RF, XGBoost, FRE, MLP | Macro-F1, per-class recall, incident FPR, detection delay |
| LYCOS-IDS2017 flows | Same classes | Corrected flow features | RF, XGBoost | Flow-level baseline, RFE curve, forward-only vs bidirectional |
| Distributed Slowloris traces | Slow-HTTP (distributed) | 37 window features | RF, XGBoost, FRE | Per-environment recall, cross-environment recall |
| RoQ testbed traces | RoQ pulsing | 37 window features | DT, RF, XGBoost, FRE, MLP | Recall per (T, ON), held-out configuration recall, detection delay |
| Port-scan testbed traces | Port scan (7 nmap styles) | 37 window features | DT, RF, XGBoost, FRE, MLP | Extra training data; port-scan recall on CIC-IDS2017 |
| Edge-IIoTset (optional) | IoT attacks | 37 window features | RF, XGBoost | Extra validation |

---

## 5. Benchmark Hardware

All reported resource figures are measured in a Docker container capped with `--cpus=1.0 --memory=512m --memory-swap=512m` on the development machine. The host CPU model and Docker version are recorded with the results. Optional repeats: a 1 vCPU / 512 MB VM, and a Raspberry Pi 4 if one is available.

**Values reported in prior work** (Rios et al., ACM SAC 2024, Tables 4 and 6, DOI 10.1145/3605098.3635919: distributed Slowloris records, desktop quad-core 64-bit CPU with 8 GB RAM; default / optimised hyperparameters; *as reported*):

| Model | Test accuracy | CPU | RAM | Time to classify the test set |
| :--- | :--- | :--- | :--- | :--- |
| DT | 99.29–99.38% | 156–159% | 86–96 MB | 0.40–0.49 s |
| XGBoost | 99.49–99.51% | 138–144% | 89–99 MB | 0.54–0.73 s |
| RF | 99.52–99.54% | 139–145% | 89–99 MB | 0.54–0.79 s |
| FRE | 99.80% | 137–148% | 100.6–112.9 MB | 0.69–0.80 s |
| MLP | 99.24–99.36% | 246–282% | 80–90 MB | 1.73–3.01 s |

An earlier version of this table gave accuracy ranges up to 100% and a "1.9 GHz edge CPU"; neither is in the source (checked in task 5.3).

**How to read these values.** In that source the MLP's RAM was *not* higher than the tree models'; its cost showed up as CPU and time. The source also shows MLP accuracy overlapping with the tree models. The project therefore does **not** claim "95% memory reduction" or "superior accuracy" for tree models. The claims made are about inference latency and CPU under a 1-core cap, as measured.

---

## 6. Week-1 Verification Checklist

Each item is confirmed against the downloaded files or the original paper, and the confirmed value is used in the report. Results: `reports/dataset-verification.md`.
- [x] CIC-IDS2017 PCAP availability and size; victim/attacker topology and attack schedule.
- [x] LYCOS-IDS2017 release: instance counts, feature count (82 or 84), and whether flow identifiers and timestamps are present for the packet–flow join.
- [x] Zenodo Slowloris traces: the four files, their sizes, and the IP of the web server.
- [x] Edge-IIoTset: number of attack types and features, and PCAP availability (only if it is used). Not used.
- [ ] The citation for every number marked *as reported*. Still missing: the source of the prior-work edge figures in §5.
