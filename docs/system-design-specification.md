# System Design Specification: AI-Based Unidirectional Cyber-Threat Detection & Edge Monitoring Framework

> **Status of this document.** This is the single source of truth for feature definitions, classes, formulas, thresholds, data schemas and project targets. Every other project document uses the values defined here. Numbers marked *reported in prior work* come from the literature and are **not** results of this project. All other numbers are targets that the project will measure.

## 1. Executive Design Overview & Operating Assumptions

Modern networks often give a sensor only partial visibility. Asymmetric routing, optical taps, data diodes and some privacy-preserving designs mean a sensor may see packets travelling in only one direction. Conventional flow-based NIDS tools (e.g. CICFlowMeter-style extractors) reconstruct bidirectional sessions: they match handshakes, time return packets and read server responses. Without the return path their backward-direction features are empty or wrong.

This project designs a detection system that works on **one-way packet headers only**.

**Deployment model**
- A passive network TAP or SPAN port delivers a copy of traffic **inbound to a set of protected hosts** (a configured list of IP prefixes, e.g. a server subnet). Return traffic is never seen.
- Packets are grouped into **tumbling 1-second windows per protected destination IP**. Grouping by destination keeps each victim's traffic separate, so a low-rate attack on one server is not drowned out by unrelated traffic elsewhere on the link, and every alert names the affected host.
- Only per-window aggregates are kept, plus a 50-value history of 100 ms sub-bin counts per destination (used by the context features). No TCP session table or flow table survives beyond a window, so memory is bounded by (active destinations × per-window state). We call this **bounded-state** processing. It is not strictly stateless: entropy and distinct counts need small per-window hash maps.
- Inputs are headers only. Payload content is never inspected; the only payload information used is the TCP payload *length*.

**Out of scope** (cannot be detected reliably from inbound headers alone): web application attacks (SQL injection, XSS), infiltration, botnet C2, and Heartbleed. These classes from CIC-IDS2017 are excluded from training and evaluation, and this is stated as a limitation.

### Objectives Alignment Matrix

| Objective | Title | Subsystem | Primary Technical Mechanism |
| :--- | :--- | :--- | :--- |
| **1** | Unidirectional Feature Engineering | Ingestion & Window Feature Extractor | 37 header-only features per 1 s per-destination window: IAT statistics, size bins, flag counts, normalised entropy, dispersion counts, sub-second burstiness. |
| **2** | False-Alarm Suppression | Temporal Decision Buffer & FRE Engine | M = 5 weighted decision buffer with k-of-M persistence, plus a fuzzy suspicion score and Euclidean-distance resolution of ambiguous predictions. |
| **3** | Stealthy Low-Rate Attack Detection | Classifier + dedicated features | Slow-HTTP: many source ports to a single destination port, small PSH payloads, very regular timing. RoQ: burstiness within the window (coefficient of variation over 10 × 100 ms sub-bins) and across the last 5 s (50 sub-bins). |
| **4** | Lightweight Model Optimisation & Edge Evaluation | Model training & edge benchmark | RFE over the 37 window features; DT / RF / XGBoost / FRE benchmarked against an MLP inside a Docker container capped at 1 CPU core and 512 MB RAM. |
| **5** | Real-Time Monitoring Dashboard | Presentation layer | FastAPI WebSocket stream to a browser dashboard showing alerts, severity, confidence, victim host, top sources and evidence features. |

---

## 2. Component-Level Subsystem Architecture

```
+-----------------------------------------------------------------------------------+
| 1. PACKET INGESTION                                                                |
|    - PCAP file reader (offline, used for all training/evaluation)                 |
|    - libpcap live capture on a passive TAP/SPAN interface (demo mode)             |
|    - Header parser: timestamp, 5-tuple, IP total length, TCP flags, payload length |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| 2. WINDOW FEATURE EXTRACTION                                                       |
|    - Protected-destination filter + per-destination tumbling 1 s windows          |
|    - 37 features: volume, IAT, size, flags, entropy, dispersion, burstiness       |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| 3. CLASSIFICATION                                                                  |
|    - RFE-selected feature subset                                                   |
|    - DT / RF / XGBoost, or the FRE hybrid (fuzzy + RF + Euclidean distance)       |
|    - Output per window: class probabilities, P_attack(t) = 1 - P(BENIGN)          |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| 4. TEMPORAL DECISION BUFFER (one buffer per protected destination)                 |
|    - M = 5 weighted score S(t), k-of-M persistence, hysteresis                    |
|    - States: LEGITIMATE -> WARNING -> INCIDENT                                    |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| 5. MONITORING DASHBOARD & TELEMETRY                                                |
|    - FastAPI WebSocket + REST, browser dashboard (vanilla JS + Chart.js)          |
|    - Alerts, evidence charts, CPU/RAM/latency/drop-rate gauges                    |
+-----------------------------------------------------------------------------------+
```

---

## 3. Window and Feature Specification (Objective 1)

### 3.1 Window rules
- **Window length** ΔT = 1.0 s, tumbling (non-overlapping). Windows are aligned to whole seconds of capture time.
- **Key**: destination IP, for protected destinations only. At most 1,024 destinations are tracked per window; packets for further destinations are counted as `overflow` and reported in telemetry.
- **Sub-bins**: each window is split into 10 sub-bins of 100 ms to capture sub-second burst structure.
- **Packet length** is the **IP total length** field (not the Ethernet frame length). Generic receive offload (GRO), large receive offload (LRO) and GSO must be disabled on the capture NIC so that the capture shows real on-wire packets.
- Windows with zero packets for a destination are not emitted. That destination's buffer receives P = 0 for the window, so its score decays naturally.
- A fixed packet-count window (W = 100 packets) is **not** used. With 100 packets the 5-tuple entropy can never exceed log₂100 ≈ 6.64 bits, and window duration would vary with load.

### 3.2 Feature set (F = 37)

| # | Feature | Definition | Main purpose |
| :-- | :--- | :--- | :--- |
| 1 | `pkt_count` | Packets in window | Volume |
| 2 | `byte_count` | Sum of IP total length | Volume |
| 3–6 | `iat_mean_ms`, `iat_std_ms`, `iat_min_ms`, `iat_max_ms` | Inter-arrival times between consecutive packets to this destination (Welford running mean/variance; 0 if < 2 packets). A packet delivered out of order counts as arriving with the one before it, so gaps are never negative | Timing regularity |
| 7–8 | `len_mean`, `len_var` | Mean and population variance of IP length | Size heterogeneity |
| 9–12 | `bin_small`, `bin_medium`, `bin_large`, `bin_vlarge` | Counts with IP length ≤ 64 B, 65–1024 B, 1025–1500 B, > 1500 B | Size distribution (`bin_vlarge` should be ~0 when offloads are disabled; it acts as a capture-sanity check) |
| 13–18 | `cnt_syn`, `cnt_ack`, `cnt_fin`, `cnt_rst`, `cnt_psh`, `cnt_urg` | TCP flag occurrence counts | Protocol behaviour |
| 19 | `syn_only_ratio` | TCP packets with SYN set and ACK clear ÷ TCP packets | SYN floods, scans |
| 20 | `h_5tuple_norm` | Normalised Shannon entropy of 5-tuples (§5.1) | Flow dispersion |
| 21 | `h_dstport_norm` | Normalised entropy of destination ports | Port targeting vs scanning |
| 22 | `distinct_src_ips` | Unique source IPs | Distributed sources |
| 23 | `distinct_src_ports` | Unique source ports | Many parallel connections (Slowloris) |
| 24 | `distinct_dst_ports` | Unique destination ports | Port scanning |
| 25 | `distinct_5tuples` | Unique 5-tuples | Connection count proxy |
| 26 | `small_psh_ratio` | TCP packets with PSH set and payload length 1–100 B ÷ TCP packets | Slow-HTTP keep-alive headers |
| 27 | `subbin_cv` | Coefficient of variation of packet counts over the 10 sub-bins | Pulsing bursts (RoQ) |
| 28 | `subbin_peak_ratio` | Max sub-bin count ÷ mean sub-bin count | Burst intensity |
| 29 | `subbin_active_frac` | Fraction of sub-bins with ≥ 1 packet | ON/OFF duty cycle |
| 30 | `ctx5_subbin_cv` | Coefficient of variation over this destination's last 50 sub-bins (5 s, including the current window) | Pulses with period > 1 s |
| 31 | `ctx5_peak_ratio` | Max ÷ mean over the same 50 sub-bins | Pulse intensity across windows |
| 32–37 | `ctx10_pkt_count`, `ctx10_cnt_syn`, `ctx10_cnt_rst`, `ctx10_distinct_dst_ports`, `ctx10_distinct_5tuples`, `ctx10_small_psh_ratio` | Sum of features 1, 13, 16, 24, 25 and 26 over this destination's last 10 s (including the current window; quiet seconds count as 0) | Attacks too slow to show in one second |

**Why `ctx10_*` (added 2026-12-05, after the baselines).** A window with about 10 packets often looks the same in a port scan and in normal traffic. On the validation split the six features raised XGBoost's macro-F1 from 0.856 to 0.935 (RoQ victim view) and from 0.884 to 0.949 (edge view), mostly by removing false alarms. A 60 s memory was about as good there and slightly better in cross-validation, but it would leak across the 10 s purge gap of the Slowloris traces.

**Signatures (hypotheses checked in the EDA, `reports/eda.md` §1; not hard-coded rules)**

| Attack | Expected window signature at the victim |
| :--- | :--- |
| Slowloris / Slowhttptest | High `distinct_src_ports` and `h_5tuple_norm` (many parallel connections): confirmed in both sources. One destination port (80/443) holds for the attack, but benign traffic to the same server often has one too, so it separates weakly. Rejected in the EDA: low `pkt_count`, low `len_var` and low `iat_std_ms` relative to its mean (weak in CIC, reversed in the Slowloris traces). High `small_psh_ratio` holds in the Slowloris traces but is reversed in CIC. |
| RoQ (pulsing UDP/TCP floods) | Holds for a sensor **in front of** the bottleneck (EDA, `reports/eda.md` §3). Period ≤ 1 s: high `subbin_cv`; high `subbin_peak_ratio` for short bursts (ON well under half the period). Period > 1 s: quiet windows between bursts still show high `ctx5_subbin_cv`. Behind a saturated bottleneck (a host sensor at the victim) the pulse is mostly invisible, because bursts replace legitimate packets rather than add to them. Rejected in the EDA: `subbin_active_frac` ≈ ON ÷ period (background traffic fills every sub-bin), high `ctx5_peak_ratio` (bursty background has it too), and high `len_var` (bursts use one packet size). |
| Volumetric DoS / DDoS / SYN flood | High `pkt_count` and high `syn_only_ratio` (connection churn): confirmed. Not testable on this data: SYN floods (there are none) and high `distinct_src_ips` for spoofed or distributed sources (all CIC attacks arrive from one NAT address). |
| Port scan | High `distinct_dst_ports` and `h_dstport_norm`; high `syn_only_ratio`; mostly `bin_small`. All confirmed. |
| Brute force (FTP/SSH-Patator) | Many short connections (high `distinct_src_ports`): confirmed. A single destination port (21/22) separates weakly, and repetitive sizes (low `len_var`) do not separate it from benign traffic to the same server. |

Destination-port dispersion is a **scan** indicator. It is **not** a Slowloris indicator, because Slowloris targets a single service port.

### 3.3 Classes and labelling

| Class | Source labels mapped to it |
| :--- | :--- |
| `BENIGN` | BENIGN traffic from all datasets, plus benign background in the testbed |
| `VOLUMETRIC_DOS` | DoS Hulk, DoS GoldenEye, DDoS (CIC-IDS2017) |
| `SLOW_HTTP` | DoS Slowloris, DoS Slowhttptest, distributed Slowloris traces |
| `ROQ` | Testbed RoQ pulsing traces |
| `PORTSCAN` | PortScan |
| `BRUTE_FORCE` | FTP-Patator, SSH-Patator |

**Window labelling rule.** Every packet gets a ground-truth label first.
1. **Preferred:** match the packet to a labelled flow in LYCOS-IDS2017 by 5-tuple (either orientation) with its timestamp inside the flow's start/end time. A packet up to **1 s after a flow's end**, with no newer flow of that 5-tuple started, belongs to that flow. LycoSTand ends a flow at its first FIN/RST, so the rest of the TCP teardown falls just outside it. On Wednesday this was 58% of the Hulk packets, a median of 11 ms after the flow end (Week-3 measurement).
2. **Fallback:** use the attacker IPs and attack time ranges published with the dataset.

For each (window, destination):
- attack-packet fraction ≥ 0.5 → majority attack class
- attack-packet fraction = 0 → `BENIGN`
- attack-packet fraction strictly between 0 and 0.5 → `MIXED`. These windows are excluded from training and reported separately in testing.
- **Quiet windows inside a pulsing attack:** windows with an attack fraction below 0.5 that fall inside an annotated RoQ episode (between the first and last burst) are labelled `ROQ`. This covers quiet windows and windows that catch only part of a burst. The attack is still in progress, and the context features make these windows detectable. A literal "no attack packets" rule would have turned partial-burst windows into `MIXED` while quiet ones became `ROQ`.
- **Out-of-scope traffic:** any window that contains an `EXCLUDE` packet is labelled `EXCLUDE` and kept out of training and testing; its count is reported. `EXCLUDE` covers attacks outside the six classes (web attacks, infiltration, bot, Heartbleed) and traffic that LYCOS-IDS2017 drops, such as all of Thursday afternoon. It also covers traffic from the attacker's address (172.16.0.1) to the main victim (192.168.10.50) that no attack rule claims. LYCOS calls it benign, but it is attack leftovers: attacks that ran on after LYCOS's end times, and UDP and SCTP port scans. On Monday, with no attacks, that address never contacts the victim. These windows must not count as `BENIGN`.
- **Distributed Slowloris traces:** packet labels follow the publishers' rule (`src/labels/slowloris_labels.py`). A packet is an attack packet if it belongs to a TCP connection from a listed attacker to the victim port whose HTTP request never completed; on the HTTPS trace, any attacker connection counts.

---

## 4. Classification & Decision Pipeline (Objectives 2–4)

1. **Primary classifiers**: Decision Tree, Random Forest, XGBoost trained on the RFE-selected subset of the 37 features. The model outputs a probability for each class; the anomaly probability is P_attack(t) = 1 − P(`BENIGN`), and the reported threat type is the most probable non-benign class.
2. **FRE hybrid** (Fuzzy + Random Forest + Euclidean distance), fully specified in §5.2–§5.4:
   - fuzzification of three inputs into 9 membership degrees;
   - a 9-rule Mamdani rule base producing a fuzzy suspicion score s_fuzzy ∈ [0, 1];
   - a Random Forest on [selected features ‖ 9 membership degrees ‖ s_fuzzy];
   - Euclidean-distance prototype matching, used only when the prediction is ambiguous.
3. **Decision input (added in task 4.3)**: the buffer and the reported threat type use the **mean of the XGBoost and FRE class probabilities** (`src/models/ensemble.py`). P_attack and the threat type follow from it as in step 1.
   - **Why:** on the unseen MAN-IF Slowloris network, XGBoost alone calls many busy-server benign seconds VOLUMETRIC_DOS, and 43–46% of benign seconds end up in INCIDENT. FRE seldom flags them. The mean keeps XGBoost's test-split episode detection. See `reports/incidents.md`.
   - **Caveat:** this choice was made after MAN-IF had been inspected, so MAN-IF is no longer a blind hold-out for the deployed model.
   - **Cost:** inference runs both models, and the edge benchmark measures them together.
4. **Temporal decision buffer**: one buffer per protected destination (§5.5).

---

## 5. Mathematical Formulations

### 5.1 Normalised Shannon entropy
For the N packets of a window, with f_i packets carrying unique value i (a 5-tuple or a destination port):

$$H(X) = -\sum_{i} p_i \log_2 p_i, \qquad p_i = \frac{f_i}{N}, \qquad H_{\text{norm}} = \frac{H(X)}{\log_2 N} \in [0,1] \;\; (N \ge 2;\; 0 \text{ otherwise})$$

Raw entropy is bounded by log₂N, so a fixed raw threshold such as "H > 8.5 bits" cannot be reached unless N ≥ 362. Normalisation makes values comparable across windows of different sizes. All entropy thresholds are learned from training data; none are hard-coded.

### 5.2 Trapezoidal membership functions
For input x and corner points a ≤ b ≤ c ≤ d (shoulders allowed, i.e. a = b or c = d):

$$\mu(x;a,b,c,d) = \max\!\left(0,\; \min\!\left(\tfrac{x-a}{b-a},\; 1,\; \tfrac{d-x}{d-c}\right)\right)$$

A ratio whose denominator is zero is taken as 1 for the shoulder side. The shoulders are the outer sides, Low's left and High's right: they stay at 1 beyond the training range, so an input below q₀ is fully Low and one above q₁₀₀ is fully High, and at least one rule always fires. A zero-width side elsewhere (tied percentiles) is a crisp edge.

**Fuzzy inputs**
- E = `h_5tuple_norm`
- V = log₁₀(`pkt_count` + 1)
- B = `subbin_cv`

Corner points are set from percentiles q of the **training split only**:

| Set | Corner points (a, b, c, d) |
| :--- | :--- |
| Low | (q₀, q₀, q₂₀, q₄₀) |
| Medium | (q₂₀, q₄₀, q₆₀, q₈₀) |
| High | (q₆₀, q₈₀, q₁₀₀, q₁₀₀) |

This gives 3 inputs × 3 sets = **9 membership degrees** per window.

### 5.3 Mamdani rule base (9 rules over V × E)

| Volume V \ Entropy E | Low | Medium | High |
| :--- | :--- | :--- | :--- |
| **Low** | Low | Low | Medium |
| **Medium** | Medium | Low | Medium |
| **High** | High | Medium | High |

Reading the table:
- High volume with low entropy suggests a single-source flood.
- High volume with high entropy suggests a spoofed or distributed flood.
- Low volume with high entropy suggests a possible distributed slow attack.
- Medium volume with low entropy is one dominant flow, which may be a bulk transfer.

The output universe is suspicion ∈ [0, 1], with output sets Low (0, 0, 0.2, 0.4), Medium (0.2, 0.4, 0.6, 0.8) and High (0.6, 0.8, 1, 1). Inference uses AND = min and aggregation = max, followed by centroid defuzzification, giving **s_fuzzy**. The rule table is a starting point; it may be revised once, on the validation split only.

### 5.4 Euclidean-distance resolution of ambiguous predictions
A prediction is **ambiguous** if either condition holds:
- (a) the margin between the top two RF class probabilities is < 0.20, or
- (b) |s_fuzzy − P_attack,RF| > 0.50, i.e. the fuzzy rules and the RF disagree.

**Prototypes.** For each class c, k-means (k = 5) is run on the standardised, RFE-selected training features, giving prototypes q_c,1 … q_c,5. For an ambiguous window with standardised vector p:

$$D(p,q) = \sqrt{\sum_{i=1}^{k} (p_i - q_i)^2}, \qquad d_c = \min_j D(p, q_{c,j}), \qquad p^{ED}_c = \frac{1/(d_c+\varepsilon)}{\sum_{c'} 1/(d_{c'}+\varepsilon)}$$

The final probabilities are p_c = α·p_c^RF + (1 − α)·p_c^ED, with α = 0.5 by default (tuned on validation). Features **must** be standardised (z-score fitted on training data) before distances are computed; otherwise large-valued features such as `byte_count` dominate.

### 5.5 Temporal decision buffer and state machine
For each protected destination, the last M = 5 window probabilities are kept as [P(t−4), …, P(t)].

$$S(t) = \sum_{k=0}^{4} w_k\, P(t-k), \qquad w = (0.30,\ 0.25,\ 0.20,\ 0.15,\ 0.10), \qquad \sum_k w_k = 1$$

While fewer than 5 windows are available (warm-up), the available weights are renormalised so they sum to 1.

| Parameter | Default (tuned on the validation split) |
| :--- | :--- |
| Warning threshold θ_W | 0.40 |
| Incident threshold θ_I | 0.70 |
| Persistence | ≥ 3 of the last 5 windows with P > 0.50 |
| Fuzzy-only warning | **off** (s_fuzzy ≥ 0.60 as designed; see below) |
| Incident clear-down | S(t) < θ_W for 3 consecutive windows |

**State logic**
- **INCIDENT** if S(t) > θ_I **and** the persistence condition holds.
- An INCIDENT stays active until S(t) < θ_W for 3 consecutive windows, then returns to LEGITIMATE (hysteresis prevents flapping).
- Otherwise **WARNING** if S(t) > θ_W **or** s_fuzzy ≥ the fuzzy-warning threshold.
- **Fuzzy-only warning turned off (task 4.4).** On validation, s_fuzzy ≥ 0.60 occurs in 12% of benign windows and only 5.5% of CIC-IDS2017 attack windows. On RoQ-testbed benign traffic it occurs in 99–100% of windows. No threshold separates the two: at 0.9 both rates fall to 0. In a live replay of the port-scan run, the rule raised 1,895 LOW warnings in about 3,950 windows. So the validation-tuned setting is "never". s_fuzzy is still computed, feeds FRE's Random Forest and its ambiguity test, and is shown in every alert as an explanation. The LOW severity row is therefore unused.
- Otherwise **LEGITIMATE**.

**Consequences, verified with the reference implementation in Appendix B**
- A single high-probability window, e.g. P = [0.1, 0.1, 0.99, 0.1, 0.1], produces at most a WARNING. It never produces an INCIDENT.
- From a steady benign baseline (P ≈ 0.1), a sustained attack with P ≈ 0.95 reaches INCIDENT in the **3rd** window, so the minimum detection delay is about 3 s. This delay is the price of false-alarm suppression and is reported as a metric.
- RoQ attacks are not suppressed. Sub-second pulses are visible inside each window (`subbin_*`), and longer periods are visible in the 5-second context features (`ctx5_*`), so every window of an ongoing RoQ attack, including quiet ones between bursts, looks anomalous. The buffer suppresses isolated spikes, not periodic attacks.

**Severity mapping**

| Condition | Severity |
| :--- | :--- |
| WARNING (fuzzy-only) | LOW |
| WARNING | MEDIUM |
| INCIDENT | HIGH |
| INCIDENT with S(t) ≥ 0.90 | CRITICAL |

---

## 6. Targets (Project Targets vs. Literature Reference Values)

### 6.1 Project targets (to be measured; evaluation protocol in the Methodology document)

| Metric | Target | Measured on |
| :--- | :--- | :--- |
| Window macro-F1 | ≥ 0.95 | Temporal hold-out test split |
| Recall, `SLOW_HTTP` and `ROQ` | ≥ 0.90 each | Temporal hold-out test split |
| Cross-environment Slowloris recall | ≥ 0.85 (stretch) | Slowloris trace from an unseen environment |
| Incident false-positive rate | ≤ 0.085% of benign windows (≈ ≤ 3 false incidents per host-hour; a project choice, see the note under §6.2) | Held-out benign traffic |
| Attack episodes detected | ≥ 95% | Test split |
| Median detection delay | ≤ 5 s from attack start | Test split |
| Per-packet processing (parse + feature update) | ≤ 50 µs mean, ≤ 200 µs p99 | 1 CPU core |
| Sustained live throughput | ≥ 10,000 packets/s with < 0.1% drops | 1 CPU core |
| Per-window inference (batch of active destinations) | ≤ 50 ms p95 for tree models | 1 CPU core |
| Peak RSS (full detection process, tree models) | ≤ 200 MB (stretch ≤ 128 MB) | Docker cap: 1 CPU / 512 MB |
| CPU | < 100% of one core at the target packet rate (i.e. the system keeps up) | Docker cap |
| RFE subset vs all 37 features | macro-F1 loss ≤ 1 percentage point | Test split |
| Dashboard alert delay | ≤ 1 s after window close | Live demo |

Accuracy is reported for completeness but is **not** a headline metric, because the data is heavily imbalanced towards BENIGN.

**Incident-level measurement (task 4.3; code in `src/engine/incidents.py`)**
- **Replay.** Window P_attack = 1 − P(BENIGN) is replayed through one buffer bank per capture and split, in time order, including MIXED and EXCLUDE windows (the live sensor sees them too). Metrics count labelled windows only.
- **Incident FPR.** The share of BENIGN windows whose destination is in INCIDENT. Every true incident lingers about 4 s after its attack because of the clear-down hysteresis. The target is therefore checked on **clean** BENIGN windows: those with no attack or MIXED window of the same destination in the 10 s before them. The FPR over all BENIGN windows is reported next to it.
- **Attack episode.** One attack run: the attack windows of one class and destination, with at least 3 attack windows.
  - **Testbed traces:** windows are merged across gaps of at most 10 s. Their logged episodes are 20–30 s apart.
  - **CIC-IDS2017:** windows are merged across gaps under 600 s within one attack-tool run, the same rule the splits use for attack periods. CIC attacks pause for 11–40 s and leave stray 1–3-packet seconds, and the test part of each period keeps its tail (the splits never train on it). So a 10 s merge cuts one attack into many fragments.
  - **Fragments:** detection over the 10 s fragments is reported as well.
  - **Blips:** runs shorter than 3 windows cannot raise an incident under the 3-of-5 persistence rule, so they are reported separately. An episode is detected if its destination is in INCIDENT at any window from its start to 5 s after its end.
- **Delay.** End of the first INCIDENT window minus the episode start, in whole seconds. For selection, missed episodes count as an infinite delay.
- **False incident.** A run of INCIDENT windows of one destination with no attack or MIXED window of that destination from 10 s before the run to its end. Per host-hour = false incidents / (BENIGN windows / 3600).
- **Threshold tuning.** θ_W ∈ {0.3, 0.4, 0.5}, θ_I ∈ {0.5, …, 0.9} and the persistence count k ∈ {1, …, 5} (θ_W ≤ θ_I) are swept on the validation split. The chosen point has a clean incident FPR ≤ 0.085% and the lowest median delay, then the highest detection rate, then the lowest FPR. It is scored once on test and on the hold-outs, next to the defaults of §5.5.
- **Deployed operating point.** The §5.5 defaults are kept when they already meet every validation target. They do for XGBoost and for the decision model (the mean of XGBoost and FRE, §4): 100% of validation episodes detected, clean FPR ≤ 0.04%, median delay 3 s. The sweep's point, persistence k = 1, is 1 s faster but removes the persistence guard that §5.5 relies on. See `reports/incidents.md`.

### 6.2 Literature reference values (*reported in prior work*; cite the source paper next to each in the report)

| Reported value | Context in source |
| :--- | :--- |
| Reported value | Context in source | Source |
| :--- | :--- | :--- |
| 99.88–99.96% accuracy, FPR 0.06–0.13% (DT, RF) | Flow-level binary classification, LYCOS-IDS2017 (99.92–99.96%) and the original CIC-IDS2017 CSVs (99.88–99.90%) | A. Rosay, E. Cheval, F. Carlier, P. Leroux, ICISSP 2022, Table 3. DOI 10.5220/0010774000003120 |
| 99.80% test accuracy, FPR ≈ 0.18% (FRE hybrid); DT, XGBoost, RF 99.29–99.54% | Records of 1 s windows from the four distributed Slowloris traces, merged, 75:25 split, 10 repeats | V. de Miranda Rios, P. R. M. Inácio, D. Magoni, M. M. Freire, ACM SAC 2024, Table 4. DOI 10.1145/3605098.3635919. The FPR is derived from the table's confusion matrix (0.90 FP, 494.90 TN); the paper states legitimate recall 99.82% |
| 86–113 MB RAM, 137–159% CPU, 0.40–0.80 s to classify the test set (DT, XGBoost, RF, FRE) | Whole-process figures from GNU `time`, desktop quad-core 64-bit CPU with 8 GB RAM | Rios et al., SAC 2024, Table 6 |
| 80–90 MB RAM, 246–282% CPU, 1.73–3.01 s (MLP) | Same setup | Rios et al., SAC 2024, Table 6 |
| 0.35 ms per packet and 2.43 ms per flow for `tstat` flow-feature extraction, 22 MB USS; one-class SVM 6.59–27.81 ms per flow; over 3,800 packets/s without drops | Raspberry Pi 3B+, EDGE-IIoT data | B. Asulba, P. F. Souto, L. Almeida, ICFNDS 2024, Tables 7, 8 and 11. DOI 10.1145/3726122.3726166 |

**Corrected in task 5.3.** An earlier version of this table listed "99.77%", "FPR 0.085%" and "~1.27 ms/packet". None of the three appears in these papers. They were replaced with the values above, checked against the PDFs. The incident-FPR target in §6.1 (≤ 0.085%) is kept as a project target: it is stricter than the 0.18% the FRE source reports, and it equals about 3 false incidents per host-hour.

These values were obtained on different data, features and hardware, so they are **not directly comparable** with this project's window-level results. They are used only for discussion.

---

## 7. Data Schemas

### 7.1 Parsed packet record (internal)
```json
{
  "ts": 1795511694.124582,
  "src_ip": "203.0.113.24",
  "dst_ip": "192.168.10.50",
  "src_port": 49152,
  "dst_port": 80,
  "proto": 6,
  "ip_len": 68,
  "payload_len": 28,
  "flags": {"syn": 0, "ack": 1, "fin": 0, "rst": 0, "psh": 1, "urg": 0}
}
```

### 7.2 Window feature vector (one per protected destination per second)
Example: a slow-HTTP window, taken from the reference-implementation test.
```json
{
  "window_start": 1795511693.0,
  "dst_ip": "192.168.10.50",
  "pkt_count": 140, "byte_count": 9520,
  "iat_mean_ms": 7.14, "iat_std_ms": 0.00, "iat_min_ms": 7.14, "iat_max_ms": 7.14,
  "len_mean": 68.0, "len_var": 0.0,
  "bin_small": 0, "bin_medium": 140, "bin_large": 0, "bin_vlarge": 0,
  "cnt_syn": 0, "cnt_ack": 140, "cnt_fin": 0, "cnt_rst": 0, "cnt_psh": 140, "cnt_urg": 0,
  "syn_only_ratio": 0.0,
  "h_5tuple_norm": 1.0, "h_dstport_norm": 0.0,
  "distinct_src_ips": 4, "distinct_src_ports": 140, "distinct_dst_ports": 1, "distinct_5tuples": 140,
  "small_psh_ratio": 1.0,
  "subbin_cv": 0.05, "subbin_peak_ratio": 1.07, "subbin_active_frac": 1.0,
  "ctx5_subbin_cv": 0.05, "ctx5_peak_ratio": 1.07,
  "ctx10_pkt_count": 140, "ctx10_cnt_syn": 0, "ctx10_cnt_rst": 0,
  "ctx10_distinct_dst_ports": 1, "ctx10_distinct_5tuples": 140, "ctx10_small_psh_ratio": 1.0
}
```

### 7.3 Alert event payload (WebSocket `/ws/events`)
```json
{
  "event_id": "EVT-20261124-00892",
  "window_start_iso": "2026-11-24T09:14:53Z",
  "timestamp_iso": "2026-11-24T09:14:54Z",
  "dst_ip": "192.168.10.50",
  "top_sources": [
    {"src_ip": "203.0.113.24", "dst_port": 80, "proto": "TCP", "pkt_share": 0.26},
    {"src_ip": "203.0.113.25", "dst_port": 80, "proto": "TCP", "pkt_share": 0.25},
    {"src_ip": "203.0.113.26", "dst_port": 80, "proto": "TCP", "pkt_share": 0.25}
  ],
  "suspects": [
    {"src_ip": "203.0.113.24", "packets": 36, "dst_ports": 1, "connections": 36, "syn": 0, "ranked_by": "connections", "share": 0.26},
    {"src_ip": "203.0.113.25", "packets": 35, "dst_ports": 1, "connections": 35, "syn": 0, "ranked_by": "connections", "share": 0.25},
    {"src_ip": "203.0.113.26", "packets": 35, "dst_ports": 1, "connections": 35, "syn": 0, "ranked_by": "connections", "share": 0.25}
  ],
  "threat_class": "SLOW_HTTP",
  "class_probability": 0.97,
  "p_attack": 0.98,
  "decision_buffer_scores": [0.12, 0.91, 0.95, 0.97, 0.98],
  "aggregated_score": 0.88,
  "fuzzy_suspicion": 0.55,
  "ed_resolution_used": false,
  "system_state": "INCIDENT",
  "severity": "HIGH",
  "degraded_window": false,
  "evidence": {
    "pkt_count": 140,
    "h_5tuple_norm": 1.0,
    "distinct_src_ports": 140,
    "distinct_dst_ports": 1,
    "small_psh_ratio": 1.0,
    "subbin_cv": 0.05,
    "iat_std_ms": 0.0,
    "cnt_syn": 0, "cnt_ack": 140, "cnt_fin": 0, "cnt_rst": 0, "cnt_psh": 140
  },
  "edge_telemetry": {
    "cpu_pct_of_core": 18.4,
    "rss_mb": 161.3,
    "pkt_cost_us_mean": 21.5,
    "window_inference_ms": 3.9,
    "drop_rate": 0.0
  }
}
```
`decision_buffer_scores` are listed oldest → newest. The aggregated score uses the weights in §5.5: 0.30·0.98 + 0.25·0.97 + 0.20·0.95 + 0.15·0.91 + 0.10·0.12 = 0.875 ≈ 0.88 > θ_I, and 4 of 5 windows have P > 0.5, so the state is INCIDENT. Because S(t) < 0.90, the severity is HIGH. `top_sources` replaces a single "flow identifier", because a window aggregates many flows.

**`suspects` (added 2026-12-09).** `top_sources` ranks (source, port, protocol) by packets, so a port scanner, which sends one packet to each of many ports, ranks low behind ordinary clients. In the demo capture the scanner had 1% of the share and two web clients 99%. `suspects` aggregates per source address instead and ranks by the signature of `threat_class`:

| Threat class | Ranked by |
| :--- | :--- |
| PORTSCAN | `dst_ports`, the distinct destination ports |
| SLOW_HTTP, BRUTE_FORCE | `connections`, the distinct source ports |
| VOLUMETRIC_DOS, ROQ | `packets` |

`share` is the source's part of that measure's sum over all sources in the window. Ties are broken by packets, and the top 3 are kept. This is attribution by header evidence, not proof: with spoofed sources it names the spoofed addresses. The per-source counts add about 1 µs per packet (task 5.2 measurement, `reports/live-pipeline.md`).

**Transport (task 4.5, `src/dashboard/server.py`):** `/ws/events` sends each payload as `{"type": "alert", "data": <payload>}`. It also sends `{"type": "telemetry", "data": <edge_telemetry of the last closed window, plus window_start_iso>}` once per second. `GET /api/v1/alerts?since=<ISO time>` returns the bare payloads from a ring buffer of the last 1,000. `GET /api/v1/alerts/export?format=jsonl|csv&since=<ISO time>` downloads them as JSON Lines (one payload per line, the format log shippers such as Filebeat or Wazuh ingest) or CSV (flat fields plus the top suspect).

**Alert history (added 2026-12-11, `src/dashboard/history.py`).** With `--history <file>`, every payload is also stored in SQLite (stdlib `sqlite3`), keyed by (`window_start_iso`, `dst_ip`), so a replayed capture is stored once; `event_id` is not the key because its counter restarts with the process. On start the newest 1,000 refill the ring buffer, so the dashboard shows earlier attacks after a restart, and the export reads the whole history. A failed write is logged and never stops detection. Without the option, behaviour is unchanged (memory only).

**Emission rules (task 4.4, `src/engine/detector.py`):**
- An event is sent for every destination window in WARNING or INCIDENT.
- One more event is sent when a destination returns to LEGITIMATE, with severity `INFO`, so the dashboard can clear it.
- `threat_class` is the most probable non-benign class, even when the state is WARNING.
- `degraded_window` is true when more than 1% of the packets that reached the sensor during that window were dropped at the capture queue (65,536 packets). Packets dropped inside libpcap are not counted yet.
- `edge_telemetry` describes the window just closed:
  - CPU is measured since the previous window;
  - `pkt_cost_us_mean` is the parse + feature cost per packet;
  - `window_inference_ms` covers the model and the buffer.

---

## Appendix A. Reference Window Feature Extractor (Python, tested)

The implementation lives in `src/features/window_features.py`. Its essential properties:
- **Per-packet update (amortised O(1))**: Welford updates for IAT and length statistics, integer bin and flag counters, and hash-map increments for 5-tuples, destination ports, source IPs and source ports.
- **Context history**: each destination keeps a `deque(maxlen=50)` of sub-bin counts. A second `deque(maxlen=10)` keeps the six values that `ctx10_*` sums. Quiet seconds push zeros, and a destination is forgotten after 10 idle seconds.
- **Window close**: entropy is computed over the per-window hash maps in time proportional to the number of distinct values, which is bounded by the packets in the window.
- **Measured cost** (synthetic traffic, excluding packet parsing): about 2 µs per packet in CPython on one core. Header parsing with `dpkt` adds roughly 10–30 µs, so the ≤ 50 µs target leaves headroom.

```python
def norm_entropy(counter, n):
    if n < 2:
        return 0.0
    h = -sum((c / n) * math.log2(c / n) for c in counter.values())
    return max(0.0, h / math.log2(n))

class WindowAggregator:
    """Groups packets by protected destination IP into tumbling 1 s windows."""
    def push(self, pkt):              # pkt = (ts, src, dst, sport, dport, proto, ip_len, flags6, payload_len)
        ...                           # closes elapsed windows, then updates WindowState for pkt's destination
```

## Appendix B. Reference Decision Buffer (Python, tested)

The design-time reference. The deployed default for `FUZZY_WARN` is off (`src/engine/decision_buffer.py`, §5.5).

```python
WEIGHTS = (0.30, 0.25, 0.20, 0.15, 0.10)    # newest first
THETA_W, THETA_I, P_HIGH, K_HIGH, FUZZY_WARN, CLEAR_WINDOWS = 0.40, 0.70, 0.50, 3, 0.60, 3

class DecisionBuffer:
    def __init__(self):
        self.p, self.state, self.calm = deque(maxlen=5), "LEGITIMATE", 0

    def score(self):
        newest = list(reversed(self.p))
        w = WEIGHTS[:len(newest)]
        return sum(a * b for a, b in zip(w, newest)) / sum(w)

    def update(self, p_attack, s_fuzzy=0.0):
        self.p.append(p_attack)
        s = self.score()
        high = sum(x > P_HIGH for x in self.p)
        if s > THETA_I and high >= K_HIGH:
            self.state, self.calm = "INCIDENT", 0
        elif self.state == "INCIDENT":
            self.calm = self.calm + 1 if s < THETA_W else 0
            if self.calm >= CLEAR_WINDOWS:
                self.state = "LEGITIMATE"
        elif s > THETA_W or s_fuzzy >= FUZZY_WARN:
            self.state = "WARNING"
        else:
            self.state = "LEGITIMATE"
        return self.state, s
```
