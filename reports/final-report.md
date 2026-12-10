# AI-Based Cyber-Threat Detection via Unidirectional IP Traffic Analysis

**Final report (task 5.4).** December 2026.

Every number in this report is a **project measurement**, unless it is marked *reported in prior work* and cited (section 7). Each result links to the phase report that holds its full tables, raw output and caveats. The specifications in `docs/` define the targets and methods; `docs/system-design-specification.md` is called the *Design Spec* below.

---

## Abstract

This project builds a passive intrusion detector that sees **only inbound traffic** to a set of protected hosts, never the replies, and reads packet headers only. Every second it summarises the traffic to each protected host in 37 header features, classifies that window into one of six classes (benign, volumetric DoS, slow HTTP, Reduction-of-Quality (RoQ) pulsing, port scan, brute force), and passes the attack probability through a 5-window decision buffer that turns noisy window scores into incidents. It runs live from libpcap and offline from PCAP files with the same code, and shows its alerts on a local web dashboard.

The models were trained and tested on CIC-IDS2017, the distributed Slowloris traces of Zenodo 8316038, and two Docker testbeds built for this project (RoQ pulsing and port scans), with **temporal splits and purge gaps**, never random ones. The deployed decision model, the mean of XGBoost and a fuzzy–random-forest–Euclidean hybrid (FRE), reaches:
- **window macro-F1** 0.956–0.958 on the test split, with recall 0.91–0.93 for slow HTTP and 0.99–1.00 for RoQ;
- **incident level:** 34 of 34 test attack runs detected, a median delay of 3 s, and 0.014–0.032% of clean benign windows in a false incident, against a target of ≤ 0.085%;
- **edge cost**, in a Docker container capped at 1 CPU and 512 MB: 18.8 µs per packet, 25,000 packets/s sustained with no drops, 3.9 ms per batch of 32 windows, and 111 MB for the whole process including the dashboard server.

The main weaknesses are these:
- **Unseen networks.** On an unseen Slowloris network, 21% of benign seconds fall in a false incident in the deployed (edge) view.
- **Port-scan probes.** A probe style of port scan in CIC-IDS2017 is never caught.
- **Easy scans.** Without the easy testbed scans, macro-F1 falls just under the 0.95 target (0.932–0.942).

---

## 1. Introduction

### 1.1 Problem
Most network intrusion detectors build flow records from both directions of a connection. Some sensors cannot see both:
- a one-way tap or a data diode in front of a protected segment;
- asymmetric routing;
- a span port that mirrors one direction only.

Such a sensor never sees a server's replies, handshake completions or error responses. Low-rate attacks are hard for it: Slowloris holds connections open with tiny, slow requests, and RoQ attacks send short bursts that degrade a link without saturating it.

### 1.2 Scope
- **One direction.** The sensor sees only packets travelling towards the protected hosts.
- **Headers only.** No payload inspection and no TLS decryption. Live capture uses a 160-byte snap length.
- **Unit of decision.** One second of traffic to one protected destination (a *window*). It is classified into one of six classes:

| Class | Source labels |
| :--- | :--- |
| `BENIGN` | Benign traffic of every dataset |
| `VOLUMETRIC_DOS` | DoS Hulk, DoS GoldenEye, DDoS (CIC-IDS2017) |
| `SLOW_HTTP` | DoS Slowloris, DoS Slowhttptest, distributed Slowloris traces |
| `ROQ` | RoQ testbed pulsing traces |
| `PORTSCAN` | CIC-IDS2017 PortScan, port-scan testbed |
| `BRUTE_FORCE` | FTP-Patator, SSH-Patator |

Other attacks (web attacks, infiltration, botnet, Heartbleed) are out of scope; their windows are labelled `EXCLUDE` and kept out of training and testing.

### 1.3 Objectives (`docs/project-objectives.md`)
1. **Unidirectional feature engineering:** a 37-feature window extractor, identical offline and live, at ≤ 50 µs per packet; a direction ablation on flow data.
2. **False-alarm suppression:** a 5-window decision buffer with three states; incident FPR ≤ 0.085% of benign windows, ≥ 95% of attack episodes detected, median delay ≤ 5 s.
3. **Low-rate attack detection:** window recall ≥ 0.90 for `SLOW_HTTP` and `ROQ`; recall reported on a Slowloris network not seen in training.
4. **Lightweight models and edge evaluation:** RFE-selected tree models within 1 pp of all 37 features; a benchmark of DT, RF, XGBoost, FRE and an MLP under a 1-CPU / 512 MB cap.
5. **Dashboard:** alerts shown ≤ 1 s after their window closes, with buffer scores, the fuzzy score and evidence features.

---

## 2. System design

### 2.1 Pipeline (`docs/system-architecture-specification.md`)

```
capture thread ──(bounded queue, 65,536; drops counted)──► processing thread
  libpcap (pcapy-ng) or a PCAP file    parse (dpkt) → resegment → WindowAggregator → each closed second:
  snaplen 160 B, BPF on the            batched inference (mean of XGBoost and FRE) → one decision
  protected prefixes                   buffer per destination → alert events → FastAPI / WebSocket
```

- **One feature path.** Live capture and PCAP files go through the same parser, resegmentation and `WindowAggregator`. The training windows were built with them, so the model never sees a feature the live sensor cannot produce. A replay of a whole testbed capture through the live threads reproduced all 3,948 training windows to within 1e-6, except the first 10 s, which differ only because the live run keeps setup traffic in its 10 s memory (`reports/live-pipeline.md`).
- **Resegmentation.** CIC-IDS2017 was captured with NIC offloads on: 24% of its Wednesday packets are merged segments over 1,500 B, which a live sensor with offloads off never sees. Offline, oversized TCP packets are split into MTU-sized segments (`reports/dataset-verification.md` item 7, `reports/eda.md` §4).

### 2.2 Windows and features (Design Spec §3)
- **Windows.** 1 s, tumbling, per protected destination, each split into ten 100 ms sub-bins. A destination with no packets in a second feeds P = 0 to its buffer.
- **37 features**, all from one-way headers:

| Group | Features |
| :--- | :--- |
| Volume and timing | packets, bytes, inter-arrival mean / std / min / max |
| Sizes | mean and variance of IP length; counts of small, medium, large and over-MTU packets |
| TCP flags | SYN, ACK, FIN, RST, PSH, URG counts; SYN-only ratio; small-PSH ratio |
| Dispersion | normalised entropy of 5-tuples and of destination ports; distinct source IPs, source ports, destination ports, 5-tuples |
| Burst shape | coefficient of variation, peak ratio and active fraction of the 10 sub-bins |
| Memory | CV and peak ratio over the last 50 sub-bins (5 s); packets, SYNs, RSTs, destination ports, 5-tuples and small-PSH ratio summed over the last 10 s |

The six 10 s memory features were added after the first baselines. A window of about 10 packets looks the same in a port scan and in normal traffic; the memory raised XGBoost's validation macro-F1 from 0.856 to 0.935 in the victim view (Design Spec §3.2).

### 2.3 Labels (Design Spec §3.3)
- **Packet labels.** Each packet gets a label first. CIC-IDS2017 packets are joined to LYCOS-IDS2017 flows by 5-tuple and time; the ported LYCOS rules reproduce the paper's per-class flow counts exactly (`reports/label-join.md`). Slowloris packets follow the publishers' own rule, and testbed packets their logged schedules.
- **Window labels.** A window takes the attack class if at least half its packets are attack packets, and `BENIGN` if none are. Windows in between are `MIXED`, excluded from training and reported separately. Quiet seconds inside a RoQ episode are labelled `ROQ`.

### 2.4 Models (Design Spec §4–§5)
- **Trees.** Decision tree, random forest and XGBoost on RFE-selected features. P_attack = 1 − P(`BENIGN`); the threat type is the most likely attack class.
- **FRE hybrid.**
  - Three inputs are fuzzified into nine trapezoidal memberships, and a 9-rule Mamdani base gives a suspicion score s_fuzzy.
  - A random forest is trained on the selected features, the memberships and s_fuzzy.
  - Ambiguous predictions are blended with distances to k-means class prototypes.
- **MLP.** The deep-learning baseline (PyTorch, two hidden layers of 128).
- **Deployed decision model.** The mean of the XGBoost and FRE class probabilities (added in task 4.3, section 4.4).
- **Edge runtime.** The trained models are exported once to NumPy arrays and an XGBoost booster file (`src/models/edge.py`). The runtime predicts without scikit-learn or pandas. Predictions match the trained models to within 9e-15 (section 4.6).

### 2.5 Decision buffer (Design Spec §5.5)
For each destination:

S(t) = 0.30·P(t) + 0.25·P(t−1) + 0.20·P(t−2) + 0.15·P(t−3) + 0.10·P(t−4)

- **INCIDENT:** S(t) > θ_I = 0.70 *and* at least 3 of the last 5 windows have P > 0.5.
- **WARNING:** otherwise, if S(t) > θ_W = 0.40.
- **LEGITIMATE:** otherwise.
- **Clear-down:** an incident ends after 3 windows with S(t) < θ_W.

A single high window can raise at most a WARNING, and a sustained attack reaches INCIDENT in its third second. The defaults were checked by a validation sweep (section 4.4).

The fuzzy-only warning of the original design was turned off (task 4.4). s_fuzzy ≥ 0.6 occurs in 12% of benign validation windows but only 5.5% of CIC attack windows, and in 99–100% of RoQ-testbed benign seconds.

### 2.6 Dashboard (task 5.1)
A FastAPI server in the same process as the detector serves:
- a WebSocket event stream and REST endpoints for alerts, telemetry and health;
- a page built with vanilla JavaScript, Chart.js and pre-built Tailwind. Nothing is loaded from a CDN.

The page is written for someone seeing it for the first time, and answers four questions in order (`reports/live-pipeline.md`, "Redesign"):
- **Are we under attack?** A status card in plain words, with icon and colour, at the head of a row of headline numbers (active attacks, machines hit, packets per second, packets lost).
- **Which machines?** One card per machine, showing its state.
- **What happened?** Per-second alerts grouped into attacks: threat in words, start, duration, worst level.
- **Why was it flagged?** A plain explanation of the threat; the threat level over Normal / Warning / Attack zones; the last 5 seconds; and only the evidence features that define the class, each against its normal range from benign training windows.

Each attack names its likely source: per window, sources are ranked by the predicted class's own signature (distinct ports for a scan, connections for slow HTTP and brute force, packets for floods), because ranking by packets hides a scanner. The buffer internals (S(t), s_fuzzy, the prototype step) and the sensor telemetry (CPU, RSS, µs per packet, ms per window, drop rate) are one click away.

The page is laid out as an analyst console in a dark navy and cyan palette, with the IBM Plex fonts served locally. Every text and status colour was checked for contrast (≥ 4.8:1) and colour-blind separation (`reports/live-pipeline.md`, "Console restyle").

---

## 3. Data and evaluation protocol

### 3.1 Datasets (`reports/dataset-verification.md`, `reports/window-datasets.md`)

| Source | What | Windows |
| :--- | :--- | ---: |
| CIC-IDS2017 PCAPs (52.4 GB, 5 days) with LYCOS-IDS2017 flow labels | Office LAN; Hulk, GoldenEye, DDoS, Slowloris, Slowhttptest, PortScan, FTP/SSH-Patator | 638,719 |
| Distributed Slowloris traces (Zenodo 8316038): emulated, LAN, MAN-IF, MAN-Pal | `slowhttptest` from several attackers against one web server | 2,929 |
| RoQ testbed, run 4 (this project) | 10 Mbit/s bottleneck with iperf3 background; 90 pulsing episodes over 9 (period T, burst length ON) settings; 1 or 3 attackers, spoofed or not; two sensors | 6,886 per view |
| Port-scan testbed (this project) | `nmap` in 7 styles against a web server with client traffic | 3,948 (victim view) |

**Two RoQ sensor views.**
- **Victim view (`roq`):** the victim's link, behind the bottleneck.
- **Edge view (`roqedge`):** the router's link, in front of the bottleneck.

Every model is trained and tested once per view; the edge view is the deployed one. Behind the bottleneck a burst replaces background packets instead of adding to them, so the pulse features carry far less signal there (`reports/eda.md` §3).

Both testbeds run on Docker networks declared `internal: true`; no generated traffic left them.

**Verification findings that changed the design.**
- **Held-out network.** The MAN-Pal trace turned out to be 710.5 MB of HTTPS rather than the 23.6 MB the specs assumed. MAN-IF replaced it as the held-out environment, and MAN-Pal stays in training as the only TLS example.
- **Offloads.** The CIC PCAPs contain merged segments (section 2.1).
- **Weak Slowloris signature.** The expected low-volume, small-PSH Slowloris signature is weak in the data (section 4.1).

### 3.2 Splits (Methodology §7.2)
- **No random splits.** Windows are never shuffled. Each CIC-IDS2017 day is cut by time into 70% train, 10% validation and 20% test, with a 60 s purge gap after every change of split. Each attack period is cut 70/10/20 on its own timeline, so every tool appears in train and test.
- **Testbeds and Slowloris traces.** These are split by time the same way. The two testbeds use the same 60 s purge gap. The Slowloris traces use 10 s, because they last only 8.5–13 minutes and a 60 s gap would leave them no validation or test part; 10 s still covers the 10 s memory features. A test checks that no window's features reach into another split.
- **Hold-outs, never trained on:**
  - the whole MAN-IF Slowloris trace, a network not seen in training;
  - the gentlest RoQ setting, T = 4 s with ON = 0.1 s, which cuts goodput by only 3%.
- **Balancing.** SMOTE is applied inside training folds only.

### 3.3 Metrics
- **Headline metrics:** macro-F1 and per-class recall. Accuracy is reported for completeness only: about 98% of test windows are benign, so a model that always says benign scores 97.6%.
- **Incident-level metrics** (Design Spec §6.1):
  - *clean incident FPR*: the share of benign windows in INCIDENT, not counting the 10 s after a real attack, when a true incident is still clearing down;
  - false incidents per host-hour;
  - attack runs detected;
  - delay from attack start to the first INCIDENT window.

---

## 4. Results

### 4.1 Objective 1: unidirectional features
- **Parity.** Live capture and PCAP processing give identical windows (section 2.1). Unit tests cover the parser, the aggregator, labels, splits and the live detector; the suite has 99 tests, all passing.
- **Per-packet cost.** 18.8 µs mean and 63.0 µs p99 in the capped container, against a target of ≤ 50 µs mean and ≤ 200 µs p99 (`reports/edge_benchmark.md`).
- **Which signatures hold** (EDA on the training split, single-feature ROC AUC; `reports/eda.md`):
  - **Slow HTTP** is a connection-count attack, not a quiet one. Distinct source ports and 5-tuple entropy separate it almost perfectly (AUC 0.95 in CIC, 0.99–1.00 in the Zenodo traces). The predicted low volume, low size variance and small-PSH pattern were rejected: Slowloris windows carry *more* packets than benign traffic to the same server.
  - **RoQ pulses** show in front of the bottleneck (edge view: sub-bin CV AUC 0.76, 5 s context CV 0.86) and mostly not behind it (0.60).
  - **Port scan, volumetric DoS and brute force** behave as expected.
- **Direction ablation on LYCOS flows** (`reports/flow-baseline.md`, mean of 3 seeds):
  - Removing every backward-direction feature cost **2.3 pp of macro-F1 with RF and 1.9 pp with XGBoost**.
  - Taking the forward features from the direction that reaches the protected LAN cost 2.0 and 0.9 pp.
  - **The hypothesis of a loss of at most 1 pp is rejected** for the forward-only set the spec defines.
  - Part of the loss comes from 150 slow-HTTP flows that contain no inbound packet at all, which an inbound sensor could never see.

### 4.2 Objective 3: low-rate attacks
Test split, deployed model (victim / edge view; `reports/ensemble-output.txt`):

| | Target | Victim | Edge |
| :--- | :--- | ---: | ---: |
| SLOW_HTTP recall | ≥ 0.90 | 0.906 | 0.925 |
| ROQ recall | ≥ 0.90 | 0.985 | 0.998 |
| MAN-IF (unseen network) SLOW_HTTP recall | ≥ 0.85 (stretch) | 0.862 | 0.879 |
| MAN-IF benign windows flagged | — | 18% | 37% |
| RoQ hold-out (T = 4, ON = 0.1) ROQ recall | — | 0.54 | 0.85 |

- **Recall targets.** Both recall targets are met in both views. The victim-view slow-HTTP recall is close to the limit.
- **The unseen network.** It is detected, but with many false alarms. MAN-IF's benign traffic is a busy server with many short client connections: a median of 15 source ports per second, with RSTs. Busy training benign has about 2 ports and no RSTs. A source classifier on benign windows identifies CIC and RoQ backgrounds almost perfectly (`reports/eda.md` §2), so dataset identity is a real threat to validity (section 6).
- **The gentlest RoQ setting** is detected at window level much better in front of the bottleneck (0.85) than behind it (0.54).

### 4.3 Objective 4: models, feature selection, benchmark
- **RFE** (`reports/rfe.md`):
  - RFECV with grouped 5-fold CV chose 12 features (victim) and 16 (edge), within 1 pp of all 37 in CV.
  - XGBoost lost 1.8–2.3 pp at those subsets on validation, so it uses 20 features.
  - On the test split without the scan run, XGBoost on 20 features is +1.1 pp (victim) and −0.9 pp (edge) against the 37-feature baseline, inside the 1 pp target.
- **Tuning** (`reports/tuning.md`): a randomised search did not beat the baseline settings in CV. SMOTE and class weights tied; balancing matters for XGBoost (1.5–2.2 pp).
- **FRE** (`reports/fre.md`): its stages add little on the main data. s_fuzzy averages 0.40 for benign and 0.48–0.50 for attack windows, and the ambiguity test fires on 25–48% of windows. FRE's value shows on the unseen network, where it flags 1.7% / 9.6% of benign windows against XGBoost's 43% / 46%.
- **MLP** (`reports/mlp.md`): high recall but poor precision. Balanced class weights push its smooth decision surface towards attacks, and it raises 10–20 times more benign false alarms than the trees.

**Test split, edge view** (`reports/evaluation.md`, `reports/results.md` §2; ranges over 3 seeds where run):

| Model | Macro-F1 | Peak RSS (capped) | Inference p50 / p95, 32 windows | Model file | Training time (dev machine) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Decision tree | 0.925 | 72 MB | 0.15 / 0.23 ms | 0.02 MB | 4 s |
| Random forest | 0.950–0.952 | 79 MB | 1.03 / 1.61 ms | 1.7 MB | 39 s |
| XGBoost | 0.958–0.959 | 109 MB | 0.87 / 2.22 ms | 0.4 MB | 78 s |
| FRE | 0.947–0.951 | 76 MB | 1.38 / 2.24 ms | 1.0 MB | 44 s |
| **XGBoost + FRE (deployed)** | **0.956** | **109 MB** | 2.96 / **3.88 ms** | 1.4 MB | both |
| MLP (PyTorch, 1 thread) | 0.801 | 386 MB | 0.50 / 1.01 ms | 0.08 MB | 92 s |

- **The tree models dominate the MLP** on every quality measure. The MLP is the only model over the 200 MB memory target, because of the PyTorch runtime.
- **Live CPU** at 10,000 packets/s is 41–46% of the core for every tree model and the deployed mean, and 58% for the MLP, all without drops (`reports/edge_benchmark.md`). Parsing and windowing take nearly all of it, so the choice of model barely changes CPU; it changes memory.
- **Without the testbed scan run**, which every tree model catches almost entirely, XGBoost scores 0.931–0.945 (victim) and 0.935–0.936 (edge), and the deployed model 0.942 / 0.932: just under the 0.95 target.

### 4.4 Objective 2: decision buffer (`reports/incidents.md`)
**Why the deployed model is a mean.** XGBoost alone is the best window model. On MAN-IF, though, 43–46% of its benign seconds ended in INCIDENT, because it calls the busy server's benign seconds volumetric DoS. Averaging XGBoost with FRE cut this to 3.7% (victim) and 21% (edge) and kept every test detection.

This choice was made after MAN-IF had been inspected, so **MAN-IF is not a blind hold-out for the deployed model**.

**Test split, deployed model, default thresholds:**

| Metric | Target | Victim | Edge |
| :--- | :--- | ---: | ---: |
| Clean incident FPR | ≤ 0.085% | 0.032% | 0.014% |
| False incidents per host-hour | ≤ 3 | 0.00 | 0.00 |
| Attack runs detected | ≥ 95% | 34/34 | 34/34 |
| Delay p50 / p95 | p50 ≤ 5 s | 3 / 24.5 s | 3 / 24.5 s |
| 10 s fragments detected | — | 39/47 | 39/47 |

- **Defaults kept.** A sweep of 66 threshold settings on validation preferred k = 1 persistence (2 s median delay). The defaults were kept because they already meet every validation target, and k = 1 removes the persistence guard. On MAN-IF, k = 1 also raised the deployed model's false-incident rate from 3.7% to 20% (victim) and from 21% to 47% (edge).
- **Slow starts drive the p95.** slowhttptest sends 1 packet/s for about a minute before the attack builds up (73 s delay); two CIC attacks start sparse (17–20 s).
- **The episode definition matters.** Counted per attack-tool run, every run is detected. Counted over 10 s fragments, 83% are. The per-run rule is the one the splits already use for attack periods. It was adopted after the first test result, and both figures are reported.
- **Hold-outs.**
  - RoQ T = 4: 9/10 episodes (victim, median 19 s) and 10/10 (edge, 4.5 s).
  - MAN-IF: 2/2 episodes, but a clean incident FPR of 3.7% (victim) and 21% (edge), far above target.

### 4.5 Objective 5: dashboard (`reports/live-pipeline.md`)
- **Demo setup.** A 180 s slice of the port-scan capture was replayed with `tcpreplay` into an internal Docker network. The capped runtime image captured it live.
- **Alert delay.** Alerts reached a WebSocket client a median 0.07 s and at most 0.26 s after their window closed, against a target of ≤ 1 s.
- **Detections.** The stealth and connect scans each raised one incident run. The UDP scan raised none: its scanner packets are a minority of each second, so its windows are mostly not labelled port scan.
- **Alert content.** Every alert carries the buffer's last 5 probabilities and S(t), s_fuzzy, whether the prototype step was used, the top three sources and the evidence features, as Design Spec §7.3 defines.

### 4.6 Edge benchmark (`reports/edge_benchmark.md`)
All runs were in Docker capped at `--cpus=1.0 --memory=512m --memory-swap=512m`.

| Target (Design Spec §6.1) | Measured |
| :--- | :--- |
| Per packet ≤ 50 µs mean, ≤ 200 µs p99 | 18.8 µs mean, 63.0 µs p99 |
| ≥ 10,000 packets/s with < 0.1% drops | **25,000 packets/s with 0 drops**. At 27,500, 4.2% were dropped, all in the kernel |
| Window inference ≤ 50 ms p95 | 3.9 ms for 32 destinations |
| Peak RSS ≤ 200 MB (stretch ≤ 128 MB) | **111 MB**, the whole server process |
| CPU < 100% at the target rate | 36% at 10,000 packets/s |

**Memory needed a design change.** With the trained scikit-learn models loaded through joblib, every model was over 190 MB, even the 0.02 MB decision tree. The libraries took the memory: scikit-learn imports SciPy's stats and optimisation packages, and pandas adds more, about 100 MB that prediction never uses. After the export to NumPy, the deployed model fell from 223 MB to 109 MB, and inference became 4–10 times faster. A test fails if the runtime path ever imports scikit-learn or pandas again.

### 4.7 Targets at a glance
The full table, with sources, is `reports/results.md` §1. All thirteen §6.1 targets are met on the test split, with these qualifications:
- **Macro-F1** is under 0.95 without the testbed scan run.
- **Cross-environment Slowloris:** recall meets the stretch target, but false alarms are high, and MAN-IF is not blind for the deployed model.
- **Episode detection** relies on the per-run episode rule.

---

## 5. Comparison with prior work

> Values in this section are **reported in prior work** and are not results of this project. They come from other data, splits and hardware. Each was checked against the paper (`reports/results.md` §3).

- **Flow-level accuracy.** Rosay et al. [1] report 99.88–99.96% accuracy for DT and RF on LYCOS-IDS2017 and CIC-IDS2017 (binary). This project's flow baseline, 5 classes on a temporal split, reaches 99.8% accuracy and macro-F1 0.970–0.985; its windows reach 99.74–99.86% accuracy. Accuracy is close, but it hides the classes that matter: 8–9% of slow-HTTP flows are missed.
- **Slowloris and FRE.** Rios et al. [2] report 99.80% test accuracy for FRE on the merged Slowloris traces. Their confusion matrix gives a benign false-positive rate of about 0.18%. Their records are split 75:25 at random, so seconds from the same attack sit in both train and test. With a temporal split and an unseen network, this project's window recall is lower: 0.91 on the test traces and 0.86–0.88 on MAN-IF. The difference is the effect of the protocol, and this report states it as a finding.
- **Resources.** Rios et al. [2] report 86–113 MB of RAM for tree models and 80–90 MB for an MLP at 246–282% CPU, whole-process, on a desktop quad-core. This project's whole detector, with two models, capture and the dashboard, uses 111 MB on one capped core. Its PyTorch MLP needs 386 MB, which is the runtime's cost.
- **Packet cost on the edge.** Asulba et al. [3] report 0.35 ms per packet for flow-feature extraction with `tstat`, and over 3,800 packets/s without drops, on a Raspberry Pi 3B+. This project measured 18.8 µs per packet and 25,000 packets/s, but on an x86 laptop core. No Raspberry Pi run was done, so no speed claim is made against prior work.

Three values the specs once attributed to prior work (99.77% accuracy, an FRE false-positive rate of 0.085%, and 1.27 ms per packet) are in none of these papers. They were removed in task 5.3. The project's 0.085% incident target was kept as its own choice.

---

## 6. Limitations

### 6.1 Out-of-scope attack classes
- **Excluded classes.** Web attacks, infiltration, botnet traffic and Heartbleed are labelled `EXCLUDE`. The detector was never trained or tested on them, and it has no "unknown attack" output: such traffic will be scored as whichever of the six classes it resembles, or as benign.
- **Payload attacks.** Attacks that live in the payload (SQL injection, exploits, malware delivery) and anything inside TLS are out of reach of a header-only sensor by design.
- **Untested inside the six classes:**
  - **SYN floods and spoofed volumetric attacks:** CIC-IDS2017 has no SYN flood, and all its attacks come from one NAT address, so the distinct-source and SYN-flood parts of the volumetric signature are untested.
  - **UDP, version and slow scans:** their scanner packets are a minority of most seconds. UDP and slow-scan windows are mostly `MIXED`; version-scan windows are mostly `BENIGN`, because nmap sends nothing while it waits on its service probes. So they are rarely labelled or detected as port scans.
  - **The CIC probe-style scan** (about 11 packets, no SYN, right after a large sweep) was missed in every one of its 16 test and validation windows.
- **Short attacks.** An attack shorter than 3 seconds cannot raise an INCIDENT under the 3-of-5 persistence rule. Four such "blips" in the test split were not detected.

### 6.2 Packet drops under extreme floods
- **Where drops start.** One core carries about 25,000–27,000 packets/s. Above that, the kernel drops packets before libpcap reads them (4.2% at 27,500 and 6.5% at 30,000 packets/s). Capture and processing share Python's global interpreter lock, so a busy processing thread slows the reader.
- **Effect.** A window that loses packets has distorted features: lower counts, missing sources. A volumetric flood beyond that rate is likely still flagged, but its class, its evidence and the quiet-period features of other hosts become unreliable. Windows with more than 1% drops are flagged `degraded_window` in the alert, so an operator can see it, but nothing corrects them.
- **Destination limit.** At most 1,024 destinations are tracked per second. Traffic to further destinations is only counted as overflow in telemetry.
- **Not tested.** Packet mixes other than the scan capture's (about 70 B per packet) were not measured. A real tap port was not used: live capture ran only on a Docker interface.

### 6.3 Adversarial evasion
Not evaluated. The features are public and simple, so an attacker who knows them can shape traffic to evade them:
- spread a Slowloris attack over fewer connections per second;
- keep RoQ bursts below the sub-bin resolution, or space them beyond the 5 s and 10 s memory;
- pad scan seconds with benign-looking packets so they become `MIXED`;
- keep each burst under 3 seconds to stay below the persistence rule.

Poisoning of training data and attacks on the model itself were also not studied.

### 6.4 Dataset bias and validity threats
- **Dataset identity.** A classifier tells CIC and RoQ benign windows apart almost perfectly from the background alone. Part of what the models learn is "which network is this", not only "is this an attack". Results are therefore reported per source, and the unseen network shows the cost: many benign seconds of a busy server look like an attack.
- **No busy multi-client benign servers in training.** This is the direct cause of the MAN-IF false alarms. Adding such traffic from the testbed would address it; it was not done.
- **Synthetic testbed traffic.** The RoQ and scan testbeds use iperf3, scripted web clients and nmap on Docker networks. Real background traffic is more varied, and the edge view's gains on RoQ may not carry over.
- **CIC-IDS2017 artefacts.**
  - All attacks come from one NAT address.
  - All port scans fall in one Friday afternoon (81 test windows).
  - The data was captured with NIC offloads on; the offline pipeline corrects this.
- **Not fully blind.**
  - The test split was scored once before the memory features were added, and its probe-style scan windows were counted for a diagnosis. Feature design was therefore not fully blind to test errors.
  - The episode rule was adopted after the first test result.
  - The deployed model was chosen after MAN-IF was inspected.
  - Each case is recorded in the phase reports.
- **Small numbers.** CIC-IDS2017 has 37 port-scan windows in validation and 81 in test, the test split 34 attack runs, and MAN-IF 58 slow-HTTP windows. One window or episode moves a rate by 1–5 points. Most results are seed 0; RF, XGBoost and FRE have 3-seed ranges, and FRE in the victim view varied from 0.864 to 0.921.

### 6.5 Hardware
All resource numbers come from one laptop running Docker Desktop. The planned repeats on a 1 vCPU / 512 MB VM and on a Raspberry Pi were not done, so the edge figures show what fits in one capped x86 core, not what an ARM router achieves.

---

## 7. Future work
- **MQTT and IoT traffic.** MQTT-IoT-IDS2020 was dropped to keep the scope to ten weeks. MQTT runs over long-lived TCP connections with small, periodic publishes, so connection-count features behave differently from HTTP. Testing the window features and the buffer there, and adding MQTT-specific header features, is the natural next dataset.
- **BiGRU over window sequences.** The optional stretch model, a bidirectional GRU over the last 5 window vectors of a destination, was not built. It could learn the temporal patterns that the hand-made memory features approximate (RoQ periods over 5 s, slow ramp-ups). It must be judged against the MLP's lesson: under the same cap, the PyTorch MLP needed 386 MB, against 72–109 MB for the tree runtimes.
- **Adaptive thresholds.** The buffer uses one set of thresholds for every host. Per-host baselines would target the main weakness, false alarms on an unseen busy server: the incident threshold, or the expected source-port and RST rates, would adapt to each host's own recent benign traffic. Adaptation must be guarded so an attacker cannot train it slowly upwards.
- **Fix the known gaps.**
  - Add busy multi-client benign servers to the testbed.
  - Generate CIC-style probe scans after large sweeps.
  - Test SYN floods and spoofed distributed floods.
  - Run on a Raspberry Pi and on a real tap port.
- **Capture outside the interpreter lock.** Moving capture into a separate process, or to AF_PACKET with a ring buffer, would lift the 25,000 packets/s ceiling, which today comes from capture and processing sharing one Python interpreter.

---

## 8. Conclusion
A one-way, header-only sensor can detect the six attack classes studied here at window macro-F1 of about 0.956 on the test split. With a 5-window decision buffer it detects every attack run in the test split, with a median delay of 3 s and almost no false incidents. The whole detector, including its dashboard, fits in one CPU core and 111 MB.

Slow HTTP turned out to be visible as connection count rather than quietness. RoQ pulses are visible in front of a bottleneck but hardly behind it.

The hard part is generalisation, not in-distribution accuracy. On a network never seen in training, the detector still finds the attack, but it also raises false incidents, because the training data has no busy benign servers like that network's. Removing the backward direction from flow features costs about 2 pp of macro-F1, which supports the claim that one-way sensing is viable but not free.

---

## Appendix A. Reproducibility
- **Code and tests.** All code is in `src/`, and `pytest -q` runs 99 tests. Phase reports in `reports/` give the command that produced each number; their raw outputs are kept next to them (`*-output.txt`, `*.json`).
- **Steps.**
  1. Build windows: `python -m src.datasets.build_windows cic|slowloris|roq`, then `python -m src.datasets.splits`.
  2. Train and evaluate: `python -m src.models.evaluate`; the deployed mean model: `python -m src.models.ensemble`.
  3. Incident metrics and the threshold sweep: `python -m src.engine.tune_buffer`.
  4. Export the edge models: `python -m src.models.edge`.
  5. Edge benchmark and live tests: `tests/benchmark_edge.py` and `testbed/` (steps in `testbed/README.md`).
- **Not in git.** Datasets, PCAPs, window files and model files are not committed. The window datasets and models are rebuilt with the commands above.
- **Environment.**
  - Windows 11 with Docker Desktop (Engine 29.10.1, WSL 2); Python 3.11.9.
  - Development environment: numpy 2.4.6, pandas 3.1.1, scikit-learn 1.9.1, xgboost-cpu 3.2.0, imbalanced-learn 0.14.2, joblib 1.6.0, dpkt 1.9.8, pyarrow 26.0.1, torch 2.15.0 (CPU), fastapi 0.165.0, uvicorn 0.55.0, psutil 7.2.2, pytest 9.2.0.
  - The runtime image installs `requirements-runtime.txt` (NumPy, xgboost-cpu, dpkt, pcapy-ng, FastAPI, Uvicorn, psutil).

## References
1. A. Rosay, E. Cheval, F. Carlier, P. Leroux. "Network Intrusion Detection: A Comprehensive Analysis of CIC-IDS2017." ICISSP 2022. DOI 10.5220/0010774000003120.
2. V. de Miranda Rios, P. R. M. Inácio, D. Magoni, M. M. Freire. "Detection of Slowloris Attacks using Machine Learning Algorithms." ACM SAC 2024. DOI 10.1145/3605098.3635919.
3. B. Asulba, P. F. Souto, L. Almeida. "Bringing IoT Intrusion Detection to the Edge." ICFNDS 2024. DOI 10.1145/3726122.3726166.
4. I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization." ICISSP 2018. (CIC-IDS2017.)
5. Distributed Slowloris traces. Zenodo record 8316038, DOI 10.5281/zenodo.8316038 (2023); companion to [2].
