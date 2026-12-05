# EDA of the window datasets (task 2.5)

Run on 2026-12-04, and again on 2026-12-05 after the pre-Phase-3 audit fixed the splits, the late-packet handling and the labels of attack leftovers, with `python -m src.datasets.eda`, which prints every table below and writes the figures `reports/eda/dist_<source>.png`.

The plan lists an "EDA notebook"; this is a script instead, because Jupyter is not in the tech stack and a script reruns in one command.

**Method:**
- **Data:** training split only (val, test and hold-outs stay unseen), and the six classes only (`MIXED` and `EXCLUDE` are left out). Offload-merged packets are already split into MTU-sized segments (§4).
- **Baseline for each attack:** `BENIGN` windows of the same source **and the same destination**. All CIC attacks hit 192.168.10.50; each Slowloris trace and RoQ have one victim. So each attack is compared with normal traffic to the same server, not with other hosts.
- **RoQ has two sensor views of the same run 4** (§3):
  - `roq`: the victim's link, behind the bottleneck;
  - `roqedge`: the router's link, in front of it.
- **Score:** single-feature ROC AUC in the expected direction (0.5 = no separation, 1 = perfect). Confirmed ≥ 0.70, weak 0.55–0.70, rejected below 0.55.
- Every number is a project measurement, not a literature value.

## 1. Expected signatures (Design Spec §3.2)

| Class | Source | Feature | Expected | Attack median | Benign median | AUC | Verdict |
| :--- | :--- | :--- | :---: | ---: | ---: | ---: | :--- |
| SLOW_HTTP | cic | `pkt_count` | lower | 22 | 10 | 0.43 | rejected |
| SLOW_HTTP | slowloris | `pkt_count` | lower | 825 | 75 | 0.02 | rejected |
| SLOW_HTTP | cic | `distinct_dst_ports` | 1 port | 1 | 1 | 0.69 | weak |
| SLOW_HTTP | slowloris | `distinct_dst_ports` | 1 port | 1 | 1 | 0.31 | rejected |
| SLOW_HTTP | cic | `distinct_src_ports` | higher | 16 | 2 | 0.95 | confirmed |
| SLOW_HTTP | slowloris | `distinct_src_ports` | higher | 487 | 11 | 1.00 | confirmed |
| SLOW_HTTP | cic | `h_5tuple_norm` | higher | 0.88 | 0.14 | 0.95 | confirmed |
| SLOW_HTTP | slowloris | `h_5tuple_norm` | higher | 0.89 | 0.46 | 0.99 | confirmed |
| SLOW_HTTP | cic | `small_psh_ratio` | higher | 0.00 | 0.43 | 0.18 | rejected (reversed) |
| SLOW_HTTP | slowloris | `small_psh_ratio` | higher | 0.03 | 0.00 | 0.77 | confirmed |
| SLOW_HTTP | cic | `len_var` | lower | 12,183 | 11,540 | 0.46 | rejected |
| SLOW_HTTP | slowloris | `len_var` | lower | 14,506 | 671 | 0.11 | rejected (reversed) |
| SLOW_HTTP | cic | `iat_std / iat_mean` | lower | 1.29 | 1.99 | 0.66 | weak |
| SLOW_HTTP | slowloris | `iat_std / iat_mean` | lower | 1.77 | 0.43 | 0.07 | rejected (reversed) |
| ROQ | roq (victim) | `subbin_cv` | higher | 0.22 | 0.18 | 0.60 | weak |
| ROQ | roqedge | `subbin_cv` | higher | 0.89 | 0.46 | 0.76 | confirmed |
| ROQ | roq (victim) | `subbin_peak_ratio` | higher | 1.38 | 1.40 | 0.52 | rejected |
| ROQ | roqedge | `subbin_peak_ratio` | higher | 2.69 | 2.08 | 0.63 | weak |
| ROQ | roq (victim) | `ctx5_subbin_cv` | higher | 0.27 | 0.25 | 0.60 | weak |
| ROQ | roqedge | `ctx5_subbin_cv` | higher | 1.08 | 0.78 | 0.86 | confirmed |
| ROQ | roq (victim) | `ctx5_peak_ratio` | higher | 1.93 | 2.00 | 0.42 | rejected |
| ROQ | roqedge | `ctx5_peak_ratio` | higher | 4.20 | 4.56 | 0.43 | rejected |
| ROQ | roq (victim) | `len_var` | higher | 129,627 | 232,180 | 0.38 | rejected (reversed) |
| ROQ | roqedge | `len_var` | higher | 98,020 | 415,432 | 0.28 | rejected (reversed) |
| VOLUMETRIC_DOS | cic | `pkt_count` | higher | 480 | 10 | 0.90 | confirmed |
| VOLUMETRIC_DOS | cic | `syn_only_ratio` | higher | 0.14 | 0.00 | 0.88 | confirmed |
| VOLUMETRIC_DOS | cic | `distinct_src_ips` | higher | 1 | 1 | 0.46 | rejected |
| PORTSCAN | cic | `distinct_dst_ports` | higher | 997 | 1 | 0.78 | confirmed |
| PORTSCAN | cic | `h_dstport_norm` | higher | 1.00 | 0.00 | 0.80 | confirmed |
| PORTSCAN | cic | `syn_only_ratio` | higher | 0.99 | 0.00 | 0.97 | confirmed |
| PORTSCAN | cic | `bin_small / pkt_count` | higher | 1.00 | 0.43 | 0.90 | confirmed |
| BRUTE_FORCE | cic | `distinct_dst_ports` | 1 port | 1 | 1 | 0.65 | weak |
| BRUTE_FORCE | cic | `distinct_src_ports` | higher | 6 | 2 | 0.88 | confirmed |
| BRUTE_FORCE | cic | `len_var` | lower | 576 | 11,540 | 0.55 | rejected |

**What this says:**
- **Port scan, volumetric DoS and brute force** behave as expected on their main features.
- **Slow HTTP is a connection-count attack, not a "quiet" one.**
  - Many source ports and a high 5-tuple entropy separate it almost perfectly in both sources.
  - The "low volume, low `len_var`, small PSH" part of the hypothesis is rejected: compared with the same victim's benign traffic, Slowloris windows carry *more* packets and more varied sizes.
  - `small_psh_ratio` points the wrong way in CIC, where benign web traffic to .50 has more small PSH packets, and only weakly the right way in the Zenodo traces. This confirms `reports/dataset-verification.md` item 8.
- **Two parts of the volumetric hypothesis cannot be tested on CIC-IDS2017:**
  - `distinct_src_ips` cannot show distribution, because all CIC attacks arrive from one NAT address, 172.16.0.1.
  - `syn_only_ratio` is high for Hulk, GoldenEye and LOIC because of connection churn. The data has no SYN floods, so the SYN-flood part is untested.
- **RoQ's pulse signature is confirmed in front of the bottleneck and mostly absent behind it** (§3). `subbin_cv` and `ctx5_subbin_cv` carry it; `subbin_peak_ratio` is weak overall and `ctx5_peak_ratio` is rejected, because the iperf3 background is itself bursty at the edge (benign median 4.6). The "mixed sizes" part is rejected: the bursts are one packet size, while the iperf3 background mixes full-size data with small ACK-sized packets.

**Best single features per class** (AUC, either direction; exploratory):
- BRUTE_FORCE: `ctx5_subbin_cv` lower 0.94, `distinct_src_ports` 0.88, `ctx5_peak_ratio` lower 0.88, `iat_mean_ms` 0.88
- PORTSCAN: `syn_only_ratio` 0.97, `cnt_syn` 0.86, `len_mean` lower 0.86, `cnt_rst` 0.86
- ROQ (victim): `distinct_src_ips` 0.82, `distinct_src_ports` 0.82, `distinct_5tuples` 0.82, `h_5tuple_norm` 0.82
- ROQ (edge): `ctx5_subbin_cv` 0.86, `bin_large` 0.84, `byte_count` 0.83, `distinct_src_ips` 0.82
- SLOW_HTTP (cic): `h_5tuple_norm` 0.95, `distinct_src_ports` 0.95, `ctx5_subbin_cv` lower 0.94, `iat_mean_ms` 0.94
- SLOW_HTTP (slowloris): `distinct_src_ports` 1.00, `distinct_5tuples` 1.00, `h_5tuple_norm` 0.99, `pkt_count` 0.98
- VOLUMETRIC_DOS: `distinct_src_ports` 0.96, `distinct_5tuples` 0.95, `h_5tuple_norm` 0.95, `bin_small` 0.93

## 2. Dataset-identity check (Methodology §7.4)
A random forest (200 trees, balanced class weights) predicts the source of `BENIGN` windows from the 31 features (the six `ctx10_*` features were added later and are not in this EDA).
- It is trained on the train split, with CIC capped at 20,000 random windows, and scored on test plus hold-out windows.
- RoQ uses the victim view; the edge view is a second view of the same traffic, not another dataset.

| Source | Test windows | Recall | Precision |
| :--- | ---: | ---: | ---: |
| cic | 112,521 | 1.000 | 0.997 |
| roq | 1,605 | 0.999 | 1.000 |
| slowloris | 848 | 0.647 | 0.948 |

Macro-F1 is 0.92. **The source is almost perfectly identifiable for CIC and RoQ benign traffic.**
- This is a threat to validity, to be stated in the report. A model can tell RoQ windows from CIC windows by their background alone: a saturated 10 Mbit/s link of iperf traffic against an office LAN.
- Per-source results (Methodology §7.4) are therefore required, and RoQ results must be read against RoQ's own benign windows.
- Slowloris benign traffic is less distinct. Most of its misses are MAN-IF, the held-out environment, which the model never saw.
- Top features: `cnt_psh`, `byte_count`, `len_mean`, `cnt_ack`, `bin_large`, `pkt_count`.

## 3. RoQ: two sensor views
**Victim view (`roq`).** At the victim, windows carry about the same traffic with and without the attack:
- median `pkt_count` is 905–954 per configuration against 937 benign;
- median `subbin_active_frac` is 1.0 for every configuration and for benign.

The reason: the sensor sits *behind* the 10 Mbit/s bottleneck, and the iperf3 background keeps that link full. A burst does not add packets at the victim; it replaces iperf packets, which is the goodput loss in `reports/roq-testbed.md`. What separates RoQ there is mostly *who and where*: the extra attacker source IPs (up to 150 spoofed), extra source ports and the extra destination port 9999. Those are properties of this testbed's attack tool, not of a pulsing attack in general.

**Edge view (`roqedge`, decided 2026-12-04).** A second sensor in the router's namespace records packets for the victim as they arrive, in front of the queue: 14.47 M packets in run 4, against 6.48 M at the victim. Same run, same episodes, and the same 6,886 windows with the same labels. Every victim TCP packet in the data range is also in the edge capture (the only 331 not found arrived while the edge sensor was starting, before the data range). Here the pulse is visible: median `pkt_count` rises from 1,145 benign to 1,343–3,815 under attack.

| T (s) | ON (s) | `subbin_cv` victim / edge | `subbin_peak_ratio` victim / edge | `ctx5_subbin_cv` victim / edge |
| ---: | ---: | :---: | :---: | :---: |
| 1 | 0.1 | 0.54 / **0.93** | 0.51 / **0.91** | 0.55 / **0.87** |
| 1 | 0.3 | 0.56 / **0.94** | 0.48 / **0.70** | 0.37 / **0.88** |
| 1 | 0.5 | **0.78** / **0.81** | 0.51 / 0.49 | **0.74** / 0.65 |
| 2 | 0.1 | 0.55 / **0.73** | 0.54 / **0.73** | 0.61 / **0.84** |
| 2 | 0.3 | 0.57 / **0.73** | 0.52 / 0.60 | 0.51 / **0.92** |
| 2 | 0.5 | 0.67 / 0.66 | 0.55 / 0.50 | **0.83** / **0.90** |
| 4 | 0.3 | 0.54 / 0.63 | 0.52 / 0.56 | 0.51 / **0.92** |
| 4 | 0.5 | 0.58 / 0.59 | 0.51 / 0.51 | 0.66 / **0.92** |

(AUC against the same view's benign windows, train split; bold = confirmed, ≥ 0.70. T = 4 s, ON = 0.1 s is the hold-out and is not shown.)
- **Period ≤ 1 s:** the in-window pulse features confirm the spec for short bursts. As ON grows towards half the period, a 1 s window holds one long burst rather than a spike, and `subbin_peak_ratio` loses its signal (0.49 at ON = 0.5 s); `subbin_cv` holds.
- **Period > 1 s:** `ctx5_subbin_cv` carries the signal (0.84–0.92), as the spec predicts for quiet windows between bursts. `ctx5_peak_ratio` does not (0.43 overall).
- **`subbin_active_frac` does not follow "≈ ON ÷ T".** Its median is 1.0 in both views, for every configuration and for benign: the iperf3 background puts packets in almost every 100 ms sub-bin. Only 9.6% of ROQ windows have any empty sub-bin. ON ÷ T would show only on a link with no other traffic. The spec table is corrected.
- **Correction to the first version of this section (run 3).** Run 3's edge capture wrote straight to the Windows bind mount and missed 21–25% of the TCP packets the victim received (`testbed/README.md`). That loss produced two wrong findings, now withdrawn: that `subbin_active_frac` *falls* with ON (stalled flows), and that 54 seconds had no packet for the victim. With run 4 both views have the same windows, and no second of the data range is empty. Run 3 is kept in `data/raw/roq/run3_lossy_edge/` and not used.
- **Which view trains the models** stays per source: both are kept (`data/windows/roq_run4.parquet`, `roqedge_run4.parquet`), and task 2.6 reports both. The edge view is the one that tests the pulse features. The victim view tests whether RoQ is detectable at a host sensor at all.

## 4. Offload artefacts (`bin_vlarge` > 0)
Before the fix (task 2.4 windows):

| Source | Part | Class | Windows with `bin_vlarge` > 0 |
| :--- | :--- | :--- | ---: |
| cic | each day | BENIGN | 10.1–13.2% (62,540 of 547,647) |
| cic | Wed, Fri | VOLUMETRIC_DOS | 1.2–1.6% (28 of 1,952) |
| cic | Fri | PORTSCAN | 2.0% (8 of 399) |
| cic | Tue / Wed | BRUTE_FORCE / SLOW_HTTP | 0.1% (7 / 3) |
| slowloris | man_pal | BENIGN / SLOW_HTTP | 68.6% / 93.6% |
| slowloris | emulated, lan, man_if | all | 0% |
| roq | run 2 | all | 0% |

Dropping these windows (Methodology §7.1 as first written) would have removed 11% of CIC benign windows but almost no attack windows. Those are the bulk-transfer windows, so the model would never see a large benign download, and length features would become "large = benign" by construction. It would also have removed most of `man_pal`, including 94% of its attack windows.

**Decided (2026-12-04):** each merged TCP packet over 1500 B is split into the MTU-sized segments the wire carried (`resegment` in `src/datasets/build_windows.py`). Headers are repeated, FIN and PSH stay on the last segment, and all segments share the timestamp. Live capture runs with offloads off and never sees such packets.

After rebuilding:
- **No window has `bin_vlarge` > 0.**
- **Window counts are unchanged.** The labels of a few windows moved: one Tuesday `BRUTE_FORCE` and one Wednesday `SLOW_HTTP` window, and `man_pal`'s `SLOW_HTTP` went from 94 to 86 windows. Its attack windows now hold more benign segments, so some fall under the 0.5 fraction.
- **Known side effect:** segments of one merged packet share a timestamp, so they add zero inter-arrival times that the real wire spaced by about 12 µs per 1500 B segment (at 1 Gbit/s; the CIC link speed is not documented). `iat_min_ms` is 0 more often than on the wire.

## 5. Other items
- **ctx5 warm-up:** the aggregator starts every destination's 50-sub-bin history at zero, and an idle destination keeps receiving zero sub-bins. Only the first 4 windows of a destination at the start of a capture have a partly empty history. Live capture behaves the same. No action.
- **`small_psh_ratio`** stays in the feature set: it separates PORTSCAN (AUC 0.85) and Zenodo Slowloris (0.77). RFE in task 3.1 decides whether it is kept.
