# LYCOS flow baseline and direction ablation (task 2.7)

Run on 2026-12-05 with `python -m src.models.flow_baseline` (about 35 minutes), after the pre-Phase-3 audit changed the splits and excluded attack flows that LYCOS labels benign (`reports/label-join.md`). These numbers replace the first version. Full output: `reports/flow-baseline-output.txt`. Every number is a project measurement unless marked as reported in prior work.

## Setup
- **Data:** LYCOS-IDS2017 flows from CIC-IDS2017, labelled with the rules of `src/labels/flow_join.py`. `EXCLUDE` flows are dropped, leaving 1,833,395. The set has no RoQ, so there are five classes.
- **Split:** the same time intervals as the CIC windows (Methodology §7.2). A flow that starts in one split and ends in another is dropped, so no flow overlaps two splits. Train 1,283,934 flows, test 330,018.
- **Models:** RF and XGBoost with the window baselines' settings. RF uses balanced class weights per tree and XGBoost balanced sample weights.
- **Features:** 75 LYCOS flow features. Addresses, ports, protocol and timestamps are left out, because they identify the hosts and services of this one capture.

| Feature set | Features | Contents |
| :--- | ---: | :--- |
| all | 75 | Every flow feature |
| fwd | 17 | Forward-only, as the spec defines it: no `bwd_*` column, and no `fwd_*` column that also uses backward packets. `fwd_pkt_per_s` (divides by the whole flow's duration), the subflow means (one subflow count for both directions) and the bulk features (may be reset by a backward packet) are dropped. |
| fwd_any | 23 | All `fwd_*` columns, including those |
| inbound | 17 | The `fwd` features, taken from the direction that reaches the protected LAN |

**Why "inbound":** in LYCOS, "forward" means from whoever opened the connection. For every attack flow that is towards the LAN. For 37% of benign flows it is away from it, which an inbound-only sensor does not see. `inbound` is the closest match to this project's sensor.

## Direction ablation
Macro-F1 on the test split (mean of seeds 0, 1 and 2; `fwd_any` is seed 0; the seed range is at most 0.001, except RF `inbound` at 0.961–0.969):

| Feature set | RF | Δ vs all | XGB | Δ vs all |
| :--- | ---: | ---: | ---: | ---: |
| all (75) | 0.985 | | 0.970 | |
| fwd (17) | 0.962 | −2.3 pp | 0.951 | −1.9 pp |
| fwd_any (23) | 0.966 | −2.0 pp | 0.954 | −1.6 pp |
| inbound (17) | 0.965 | −2.0 pp | 0.961 | −0.9 pp |

**Hypothesis (a loss of at most 1 pp): rejected for the forward-only set the spec defines.** The inbound-only set loses 2.0 pp with RF and 0.9 pp with XGBoost, so it does not clearly meet the hypothesis either.

**Where the errors come from.**
- **Flows without inbound packets.** 150 of the 2,106 slow-HTTP test flows have no inbound packet, only server replies, probably left over from a closed connection (median: 2 packets, 5 µs). Every model misses them. The `all` models call them benign; the one-direction models, which see all-zero features, call them brute force and so also lose precision there. An inbound-only sensor would never see these flows.
- **The end of Hulk.** About 395 Hulk flows of its last minute (Wednesday 14:00 UTC) do not look like the rest of it. RF calls them benign and XGBoost calls them slow HTTP, which is why XGBoost's `SLOW_HTTP` precision is only 0.81. They entered the test part with the split fix.

Scored only on test flows with at least one inbound packet (seed 0; added after the first results were seen, so it is a secondary reading):

| Feature set | RF | XGB |
| :--- | ---: | ---: |
| all | 0.995 | 0.978 |
| fwd | 0.981 | 0.968 |
| inbound | 0.982 | 0.976 |

On these flows the inbound-only features lose 1.3 pp with RF and 0.1 pp with XGBoost, and the forward-only set loses 1.4 and 0.9 pp.

## Flow baseline
| Model (all 75) | Macro-F1 | Accuracy | Benign FPR | SLOW_HTTP recall | PORTSCAN recall | BRUTE_FORCE recall | VOLUMETRIC_DOS recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| RF | 0.985 | 99.8% | 0.01% | 0.91 | 1.00 | 0.98 | 0.99 |
| XGB | 0.970 | 99.8% | 0.02% | 0.92 | 1.00 | 0.98 | 0.99 |

- **Prior work reports 99.88–99.96% accuracy** for DT and RF on LYCOS-IDS2017 and CIC-IDS2017 (Rosay et al., ICISSP 2022, Table 3; literature values, not results of this project). Our 99.8% is just below that range, on this project's temporal split, but the test is mostly benign and DoS flows, so accuracy hides the 8–9% of slow-HTTP flows that are missed. Macro-F1 and per-class recall are the headline numbers.
- **Flows score higher than windows.** On CIC test windows, the 2.6 baselines reach macro-F1 0.90–0.94 (`reports/baselines.md`). The two are not directly comparable: a flow record covers a whole connection, up to 120 s, while a window is one second of traffic to one host. LYCOS flow records also exist only after a flow ends, so they cannot give per-second alerts.

## Fewer features (RFE, 75 → 20–50)
RF-based RFE, run on a capped sample of the training split (20,000 flows per class), one feature removed per step. The RF is then refitted on the full training split:

| Features | Macro-F1 | SLOW_HTTP recall |
| ---: | ---: | ---: |
| 75 | 0.986 | 0.91 |
| 50 | 0.984 | 0.91 |
| 40 | 0.985 | 0.92 |
| 30 | 0.983 | 0.90 |
| 20 | 0.978 | 0.91 |

Cutting to 20 features costs 0.8 pp. The best 20 include 8 `bwd_*` features, so the RFE result needs return traffic and does not transfer to this project's sensor. This is RFE with fixed sizes, not the cross-validated RFECV of task 3.1.

## Limits
- The split puts every attack tool in training and test, but leaves little validation data for some (`reports/window-datasets.md`).
- Flows of one attack are near-duplicates, so a high flow score is partly an easy split. The purge gap limits that, but does not remove it.
- The labels are rules on addresses and times, so label noise is shared by training and test.
