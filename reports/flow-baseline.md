# LYCOS flow baseline and direction ablation (task 2.7)

Run on 2026-12-04 with `python -m src.models.flow_baseline` (about 30 minutes). Full output: `reports/flow-baseline-output.txt`. Every number is a project measurement unless marked as reported in prior work.

## Setup
- **Data:** LYCOS-IDS2017 flows from CIC-IDS2017, labelled with the rules of `src/labels/flow_join.py`. `EXCLUDE` flows are dropped, leaving 1,834,719. The set has no RoQ, so there are five classes.
- **Split:** the same time intervals as the CIC windows (Methodology §7.2). A flow that starts in one split and ends in another is dropped, so no flow overlaps two splits. Train 1,289,791 flows, test 316,988.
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
Macro-F1 on the test split (mean of seeds 0, 1 and 2; `fwd_any` is seed 0; the seed range is at most 0.001):

| Feature set | RF | Δ vs all | XGB | Δ vs all |
| :--- | ---: | ---: | ---: | ---: |
| all (75) | 0.985 | | 0.984 | |
| fwd (17) | 0.964 | −2.2 pp | 0.962 | −2.3 pp |
| fwd_any (23) | 0.966 | −2.0 pp | 0.964 | −2.1 pp |
| inbound (17) | 0.976 | −1.0 pp | 0.975 | −1.0 pp |

**Hypothesis (a loss of at most 1 pp): rejected for the forward-only set the spec defines.** The inbound-only set loses 1.0 pp, at the limit.

**Where the loss comes from.** 150 of the 1,374 slow-HTTP test flows have no inbound packet, only server replies, probably left over from a closed connection (median: 2 packets, 5 µs). Every model misses them. The `all` models call them benign; the one-direction models, which see all-zero features, call them brute force and so also lose precision there. An inbound-only sensor would never see these flows.

Scored only on test flows with at least one inbound packet (seed 0; added after the first results were seen, so it is a secondary reading):

| Feature set | RF | XGB |
| :--- | ---: | ---: |
| all | 0.999 | 0.998 |
| fwd | 0.990 | 0.989 |
| inbound | 0.999 | 0.998 |

On these flows the inbound-only features lose nothing, and the forward-only set loses about 0.9 pp.

## Flow baseline
| Model (all 75) | Macro-F1 | Accuracy | Benign FPR | SLOW_HTTP recall | PORTSCAN recall | BRUTE_FORCE recall | VOLUMETRIC_DOS recall |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| RF | 0.985 | 99.9% | 0.01% | 0.89 | 1.00 | 0.99 | 1.00 |
| XGB | 0.984 | 99.9% | 0.02% | 0.89 | 1.00 | 0.99 | 1.00 |

- **Prior work reports 99.77–99.96% accuracy** (literature values, not results of this project). Our accuracy is in the same range, but the test is mostly benign and DoS flows, so accuracy hides the 11% of slow-HTTP flows that are missed. Macro-F1 and per-class recall are the headline numbers.
- **Flows score much higher than windows.** On CIC test windows, the 2.6 baselines reach macro-F1 0.83–0.87 (`reports/baselines.md`). The two are not directly comparable: a flow record covers a whole connection, up to 120 s, while a window is one second of traffic to one host. LYCOS flow records also exist only after a flow ends, so they cannot give per-second alerts.

## Fewer features (RFE, 75 → 20–50)
RF-based RFE, run on a capped sample of the training split (20,000 flows per class), one feature removed per step. The RF is then refitted on the full training split:

| Features | Macro-F1 | SLOW_HTTP recall |
| ---: | ---: | ---: |
| 75 | 0.985 | 0.89 |
| 50 | 0.983 | 0.89 |
| 40 | 0.983 | 0.89 |
| 30 | 0.983 | 0.88 |
| 20 | 0.982 | 0.88 |

Cutting to 20 features costs 0.3 pp. The best 20 include 8 `bwd_*` features, so the RFE result needs return traffic and does not transfer to this project's sensor. This is RFE with fixed sizes, not the cross-validated RFECV of task 3.1.

## Limits
- The split puts every attack tool in training and test, but leaves little validation data for some (`reports/window-datasets.md`).
- Flows of one attack are near-duplicates, so a high flow score is partly an easy split. The purge gap limits that, but does not remove it.
- The labels are rules on addresses and times, so label noise is shared by training and test.
