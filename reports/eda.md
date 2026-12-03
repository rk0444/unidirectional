# EDA of the window datasets (task 2.5)

Run on 2026-12-03 with `python -m src.datasets.eda`, which prints every table below and writes the figures `reports/eda/dist_<source>.png`.
The plan lists an "EDA notebook"; this is a script instead, because Jupyter is not in the tech stack and a script reruns in one command.
- **Data:** training split only (val, test and hold-outs stay unseen), the six classes only (`MIXED` and `EXCLUDE` left out).
- **Baseline for each attack:** `BENIGN` windows of the same source **and the same destination**. All CIC attacks hit 192.168.10.50; each Slowloris trace and RoQ have one victim. This compares the attack with normal traffic to the same server, not with other hosts.
- **Score:** single-feature ROC AUC in the expected direction (0.5 = no separation, 1 = perfect). Confirmed ≥ 0.70, weak 0.55–0.70, rejected below 0.55.
- Every number is a project measurement, not a literature value.

## 1. Expected signatures (Design Spec §3.2)

| Class | Source | Feature | Expected | Attack median | Benign median | AUC | Verdict |
| :--- | :--- | :--- | :---: | ---: | ---: | ---: | :--- |
| SLOW_HTTP | cic | `pkt_count` | lower | 26 | 10 | 0.38 | rejected |
| SLOW_HTTP | slowloris | `pkt_count` | lower | 817 | 75 | 0.02 | rejected |
| SLOW_HTTP | cic | `distinct_dst_ports` | 1 port | 1 | 1 | 0.69 | weak |
| SLOW_HTTP | slowloris | `distinct_dst_ports` | 1 port | 1 | 1 | 0.30 | rejected |
| SLOW_HTTP | cic | `distinct_src_ports` | higher | 18 | 2 | 0.98 | confirmed |
| SLOW_HTTP | slowloris | `distinct_src_ports` | higher | 481 | 11 | 1.00 | confirmed |
| SLOW_HTTP | cic | `h_5tuple_norm` | higher | 0.86 | 0.14 | 0.97 | confirmed |
| SLOW_HTTP | slowloris | `h_5tuple_norm` | higher | 0.88 | 0.46 | 0.99 | confirmed |
| SLOW_HTTP | cic | `small_psh_ratio` | higher | 0.00 | 0.43 | 0.19 | rejected (reversed) |
| SLOW_HTTP | slowloris | `small_psh_ratio` | higher | 0.04 | 0.00 | 0.78 | confirmed |
| SLOW_HTTP | cic | `len_var` | lower | 12,021 | 11,548 | 0.48 | rejected |
| SLOW_HTTP | slowloris | `len_var` | lower | 18,732 | 671 | 0.11 | rejected (reversed) |
| SLOW_HTTP | cic | `iat_std / iat_mean` | lower | 1.44 | 1.97 | 0.61 | weak |
| SLOW_HTTP | slowloris | `iat_std / iat_mean` | lower | 1.72 | 0.43 | 0.06 | rejected (reversed) |
| ROQ | roq | `subbin_cv` | higher | 0.23 | 0.19 | 0.61 | weak |
| ROQ | roq | `subbin_peak_ratio` | higher | 1.40 | 1.41 | 0.53 | rejected |
| ROQ | roq | `ctx5_subbin_cv` | higher | 0.28 | 0.26 | 0.61 | weak |
| ROQ | roq | `ctx5_peak_ratio` | higher | 1.97 | 2.00 | 0.47 | rejected |
| ROQ | roq | `len_var` | higher | 138,701 | 238,433 | 0.39 | rejected (reversed) |
| VOLUMETRIC_DOS | cic | `pkt_count` | higher | 662 | 10 | 0.88 | confirmed |
| VOLUMETRIC_DOS | cic | `syn_only_ratio` | higher | 0.14 | 0.00 | 0.88 | confirmed |
| VOLUMETRIC_DOS | cic | `distinct_src_ips` | higher | 1 | 1 | 0.47 | rejected |
| PORTSCAN | cic | `distinct_dst_ports` | higher | 3 | 1 | 0.72 | confirmed |
| PORTSCAN | cic | `h_dstport_norm` | higher | 0.63 | 0.00 | 0.75 | confirmed |
| PORTSCAN | cic | `syn_only_ratio` | higher | 0.99 | 0.00 | 0.98 | confirmed |
| PORTSCAN | cic | `bin_small / pkt_count` | higher | 1.00 | 0.43 | 0.90 | confirmed |
| BRUTE_FORCE | cic | `distinct_dst_ports` | 1 port | 1 | 1 | 0.65 | weak |
| BRUTE_FORCE | cic | `distinct_src_ports` | higher | 6 | 2 | 0.89 | confirmed |
| BRUTE_FORCE | cic | `len_var` | lower | 576 | 11,548 | 0.54 | rejected |

**What this says:**
- **Port scan, volumetric DoS and brute force** behave as expected on their main features.
- **Slow HTTP is a connection-count attack, not a "quiet" one.** Many source ports and a high 5-tuple entropy separate it almost perfectly in both sources. The "low volume, low `len_var`, small PSH" part of the hypothesis is rejected: compared with the same victim's benign traffic, Slowloris windows carry *more* packets and more varied sizes. `small_psh_ratio` points the wrong way in CIC (benign web traffic to .50 has more small PSH packets) and only weakly the right way in the Zenodo traces. This confirms `reports/dataset-verification.md` item 8.
- **`distinct_src_ips` cannot show distribution in CIC-IDS2017:** all CIC attacks arrive from one NAT address, 172.16.0.1. **`syn_only_ratio` is high for Hulk/GoldenEye/LOIC** from connection churn; there are no SYN floods in the data to test the SYN-flood part.
- **RoQ: the expected pulse signature is mostly absent** (section 3).

**Best single features per class** (AUC, either direction; exploratory):
- BRUTE_FORCE: `ctx5_subbin_cv` lower 0.94, `distinct_src_ports` 0.89, `ctx5_peak_ratio` lower 0.88, `iat_mean_ms` 0.88
- PORTSCAN: `syn_only_ratio` 0.98, `bin_medium` lower 0.86, `small_psh_ratio` lower 0.85, `cnt_rst` 0.85
- ROQ: `distinct_src_ips` 0.82, `h_5tuple_norm` 0.81, `distinct_5tuples` 0.81, `distinct_src_ports` 0.81
- SLOW_HTTP (cic): `distinct_src_ports` 0.98, `h_5tuple_norm` 0.97, `subbin_active_frac` 0.96, `ctx5_subbin_cv` lower 0.96
- SLOW_HTTP (slowloris): `distinct_src_ports` 1.00, `distinct_5tuples` 1.00, `h_5tuple_norm` 0.99, `pkt_count` 0.98
- VOLUMETRIC_DOS: `distinct_src_ports` 0.95, `h_5tuple_norm` 0.94, `distinct_5tuples` 0.94, `cnt_syn` 0.91

## 2. Dataset-identity check (Methodology §7.4)
A random forest (200 trees, balanced class weights) predicts the source of `BENIGN` windows from the 31 features. It is trained on the train split (CIC capped at 20,000 random windows) and scored on test plus hold-out windows.

| Source | Test windows | Recall | Precision |
| :--- | ---: | ---: | ---: |
| cic | 109,442 | 1.000 | 0.997 |
| roq | 1,584 | 0.997 | 1.000 |
| slowloris | 848 | 0.642 | 0.943 |

Macro-F1 0.92. **The source is almost perfectly identifiable for CIC and RoQ benign traffic.** This is a threat to validity, to be stated in the report: a model can tell RoQ windows from CIC windows by their background alone (a saturated 10 Mbit/s link of iperf traffic against an office LAN). Per-source results (Methodology §7.4) are therefore required, and RoQ results must be read against RoQ's own benign windows. Slowloris benign is less distinct; most misses are MAN-IF, the held-out environment, which the model never saw. Top features: `cnt_psh`, `cnt_ack`, `byte_count`, `len_mean`, `bin_large`, `pkt_count`.

## 3. RoQ: the pulses are hidden at the victim
- Victim windows carry about the same traffic with and without the attack: median `pkt_count` 884–953 per config against 937 benign; `subbin_active_frac` is 1.0 for every config and for benign. The spec's "`subbin_active_frac` ≈ ON ÷ T" does not hold.
- **Why:** the sensor sits at the victim, *behind* the 10 Mbit/s bottleneck, and the iperf3 background keeps that link full. A burst does not add packets at the victim; it replaces iperf packets (that is the goodput loss in `reports/roq-testbed.md`). The link delivers about the same packets per sub-bin either way.
- Pulse features only separate the strongest configurations:

  | T (s) | ON (s) | `subbin_cv` AUC | `ctx5_subbin_cv` AUC | `distinct_dst_ports` AUC |
  | ---: | ---: | ---: | ---: | ---: |
  | 1 | 0.1 | 0.56 | 0.57 | 0.98 |
  | 1 | 0.3 | 0.57 | 0.42 | 0.85 |
  | 1 | 0.5 | 0.81 | 0.82 | 0.72 |
  | 2 | 0.1 | 0.54 | 0.54 | 0.76 |
  | 2 | 0.3 | 0.59 | 0.55 | 0.72 |
  | 2 | 0.5 | 0.66 | 0.83 | 0.70 |
  | 4 | 0.3 | 0.49 | 0.37 | 0.63 |
  | 4 | 0.5 | 0.63 | 0.75 | 0.61 |

- What separates RoQ instead is **who and where**: extra source IPs (the attackers, 150 spoofed addresses), extra source ports and the extra destination port 9999. These are properties of this testbed's attack tool, not of a pulsing attack in general. A model trained on them would detect "a new UDP flow to an unused port", not RoQ.
- **Decision needed** (below).

## 4. Offload artefacts (`bin_vlarge` > 0)

| Source | Part | Class | Windows with `bin_vlarge` > 0 |
| :--- | :--- | :--- | ---: |
| cic | each day | BENIGN | 10.1–13.2% (62,540 of 547,647) |
| cic | Wed, Fri | VOLUMETRIC_DOS | 1.2–1.6% (28 of 1,952) |
| cic | Fri | PORTSCAN | 2.0% (8 of 399) |
| cic | Tue / Wed | BRUTE_FORCE / SLOW_HTTP | 0.1% (7 / 3) |
| slowloris | man_pal | BENIGN / SLOW_HTTP | 68.6% / 93.6% |
| slowloris | emulated, lan, man_if | all | 0% |
| roq | run2 | all | 0% |

- Methodology §7.1 says to drop these windows. In CIC that removes 11% of benign windows but almost no attack windows. They are the bulk-transfer windows, so the model would never see a large benign download, and length features would become "large = benign" by construction. In `man_pal` it removes most of the trace, including 94% of its attack windows.
- **Decision needed** (below).

## 5. Other open items
- **ctx5 warm-up:** the aggregator starts every destination's 50-sub-bin history at zero, and an idle destination keeps receiving zero sub-bins. Only the first 4 windows of a destination at the start of a capture have a partly empty history. Live capture behaves the same. No action.
- **`small_psh_ratio`** stays in the feature set (it separates PORTSCAN, AUC 0.85, and Zenodo Slowloris, 0.78); RFE in task 3.1 decides whether it is kept.

## 6. Decisions needed before task 2.6
1. **Offloads.**
   - (a) *Recommended:* when reading the offline PCAPs, split every packet over 1500 B into ⌈len / 1500⌉ MTU-sized packets with the same timestamp, then rebuild the windows. Live capture (offloads off) never sees such packets, so the live path is unchanged. Keeps all windows; costs a rebuild (about 45 min).
   - (b) Drop the windows (Methodology §7.1 as written). Loses most of `man_pal` and biases CIC benign.
   - (c) Keep the windows and drop the length features (`byte_count`, `len_mean`, `len_var`, the four `bin_*`).
2. **RoQ sensor.**
   - (a) *Recommended:* re-run the grid with a second capture on the router's attacker-facing interface (in front of the bottleneck), keeping the victim capture. One run (about 2 h) gives both views; the EDA then shows which one carries the pulse.
   - (b) Keep the current data, and state in the report that RoQ is detected through its attack-flow footprint, not its pulse shape.
