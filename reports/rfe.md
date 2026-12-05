# Feature selection: RFECV over the 37 window features (task 3.1)

Run on 2026-12-05 with `python -m src.models.rfe` (about 45 minutes per RoQ view). Full output: `reports/rfe-output.txt`. Curves: `reports/rfe/curve_roq.png` and `reports/rfe/curve_roqedge.png`. Feature lists: `reports/rfe-features.json`. Every number is a project measurement; the test split was not used.

**Method (Methodology §5.1)**
- **Data:** the training split only (394,890 windows: CIC-IDS2017 + Slowloris + RoQ run 4), once per RoQ sensor view.
- **Estimator:** a Random Forest (100 trees, balanced class weights per tree). Each tree samples 20% of the windows, which makes it about 3× faster. The tuned models of task 3.2 use all of them.
- **Curve:** RFECV removes the least important feature one at a time, from 37 down to 5. Each k is scored on macro-F1 with 5-fold `GroupKFold` over 5-minute blocks per day or trace.
- **Order:** one more RFE on the whole training split ranks all 37 features, so every k has a subset (its top k).
- **Choice rule (fixed before the run):** the smallest k in {8, 12, 16, 20} whose CV macro-F1 is within 1 pp of all 37, the RFE target of Design Spec §6.
- **Check:** RF and XGBoost (baseline settings, seed 0) trained on each subset, scored on the validation split.

## Results

| RoQ view | Chosen k | CV macro-F1 at k | CV macro-F1, 37 features | Best CV k |
| :--- | ---: | ---: | ---: | :--- |
| victim (`roq`) | **12** | 0.911 ± 0.033 | 0.917 ± 0.045 | 26 (0.922) |
| edge (`roqedge`) | **16** | 0.925 ± 0.044 | 0.921 ± 0.046 | 25 (0.928) |

The curves rise steeply up to about 10 features, then stay flat. Above 12 features, differences between neighbouring k (up to 0.01) are well inside the spread between folds (± 0.04), so the exact peak is noise.

**Validation macro-F1 per subset**

| RoQ view | Model | k = 8 | k = 12 | k = 16 | k = 20 | all 37 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | RF | 0.857 | **0.920** | 0.912 | 0.915 | 0.928 |
| victim | XGB | 0.871 | **0.908** | 0.922 | 0.929 | 0.931 |
| edge | RF | 0.866 | 0.917 | **0.929** | 0.919 | 0.901 |
| edge | XGB | 0.863 | 0.914 | **0.930** | 0.937 | 0.948 |

(Bold: the chosen k.)

- **RF keeps its score at the chosen k:** −0.9 pp (victim) and +2.9 pp (edge) against all 37.
- **XGBoost does not:** −2.3 pp (victim) and −1.8 pp (edge). With 20 features it loses 0.2 and 1.1 pp. The subsets are ranked by an RF, and XGBoost uses the dropped features better.
- **Validation is small** (37 `PORTSCAN`, 61 `SLOW_HTTP` and 72 `VOLUMETRIC_DOS` windows). One port-scan window moves macro-F1 by about 0.005, so differences below about 1 pp are not meaningful. RF on all 37 in the edge view (0.901) is probably such a fluctuation.

## The selected features

Both views agree: 19 of their top 20 features are the same, and the victim's 12 are all in the edge view's 16.

| Victim rank | Feature | What it measures |
| ---: | :--- | :--- |
| 1 | `len_mean` | Average packet size |
| 2 | `ctx10_small_psh_ratio` | 10 s memory of small pushes (slow HTTP) |
| 3 | `syn_only_ratio` | Connection openings (scans, floods) |
| 4–5 | `ctx10_cnt_syn`, `ctx10_distinct_5tuples` | 10 s memory of openings and connections |
| 6–8 | `bin_large`, `ctx10_cnt_rst`, `byte_count` | Large packets, 10 s memory of resets, volume |
| 9 | `ctx5_subbin_cv` | Pulses across the last 5 s (RoQ) |
| 10–12 | `ctx10_pkt_count`, `small_psh_ratio`, `cnt_psh` | 10 s volume, slow-HTTP keep-alives, pushes |
| edge only | `distinct_src_ports`, `cnt_ack`, `h_dstport_norm`, `len_var` | Parallel connections, acknowledgements, port spread, size spread |

- **Five of the six `ctx10_*` features are in both subsets.** Only `ctx10_distinct_dst_ports` is not (rank 16 victim, 19 edge).
- **Ranked last in both views:** `bin_vlarge`, `cnt_urg`, `cnt_fin`, `subbin_peak_ratio`, `iat_min_ms`, `iat_std_ms` and `iat_max_ms`. `bin_vlarge` and `cnt_urg` are almost always 0 (offloads are undone; URG is rare).
- **RoQ's in-window burst features (`subbin_cv`, `subbin_peak_ratio`) are dropped** even in the edge view, where the EDA confirmed them. `ctx5_subbin_cv` stays and carries the pulse. RoQ validation recall is unchanged (0.97–0.98).

## For task 3.2
- The rule gives **victim k = 12 and edge k = 16**, and those are the subsets task 3.2 starts from.
- **XGBoost should also be tuned on k = 20.** Its validation loss at the chosen k (1.8–2.3 pp) exceeds the 1 pp target, and task 3.2's own cross-validation should decide between 12/16 and 20 for it. This is an open choice, not a change to the rule.
- **Not done here:** Methodology §5.1 also asks for the runtime saved by each subset. Removing a feature only saves time if the extractor stops computing it, so that is measured with the edge benchmark (task 5.2).
