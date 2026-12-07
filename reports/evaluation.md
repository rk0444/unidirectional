# Test evaluation of all models (task 3.5)

Run on 2026-12-06 with `python -m src.models.evaluate` (about 25 minutes for both RoQ views); seed ranges with `python -m src.models.seeds`. Full output: `reports/evaluation-output.txt`. Numbers, including confusion matrices and per-class precision: `reports/evaluation.json`. Every number is a project measurement at **window level** (Methodology §7.3). Incident-level metrics (after the decision buffer) and resource metrics come in Phases 4 and 5.

**Protocol**
- **Training:** every model is trained once per RoQ sensor view on the same final training split: CIC-IDS2017, Slowloris, RoQ run 4 and the port-scan run. Settings come from tasks 3.1–3.4: RFE subsets, tuned DT/RF/XGBoost with their balancing, FRE with its α, and the MLP as specified.
- **Fixes included:** FRE uses the corrected fuzzy shoulders (commit 257607b).
- **Scoring:** each model is scored once on the test split and the two hold-out sets. Nothing was tuned on these numbers.
- **Models saved:** `models/<dt|rf|xgb|fre>_<view>.joblib` and `models/mlp_<view>.pt`. The task 3.2–3.4 versions are kept in `models/pre35/`.
- **Reproducible:** a second run gave identical results.

## Headline: test macro-F1

| Model | Victim view, full test | Victim view, test without the scan run | Edge view, full test | Edge view, test without the scan run |
| :--- | ---: | ---: | ---: | ---: |
| DT | 0.912 | 0.884 | 0.925 | 0.863 |
| RF | 0.945 | 0.928 | 0.952 | 0.926 |
| **XGBoost** | **0.960** | **0.945** | **0.959** | **0.936** |
| FRE | 0.921 | 0.885 | 0.951 | 0.932 |
| MLP | 0.801 | 0.783 | 0.801 | 0.778 |

**Test split sizes:**
- Full test: 117,679 windows (victim) and 117,646 (edge), of which about 2,800 are attacks.
- Without the scan run: 116,911 windows.
- Of the full test split, 768 (victim) and 735 (edge) windows are the port-scan run, 158 and 130 of them PORTSCAN.

**Read the two columns separately:**
- **The full test split** is the split the spec defines. On it, XGBoost meets the macro-F1 ≥ 0.95 target in both views, and RF and FRE do in the edge view.
- **But the testbed scans are easy:** every tree model catches 98–100% of them. They raise PORTSCAN recall in the pooled number:
  - XGBoost victim view: 0.925 pooled against 0.778 on CIC-IDS2017 alone.
- **Without the scan run,** a test set comparable with `reports/baselines.md`, XGBoost reaches 0.945 (victim) and 0.936 (edge). Both are just under 0.95.
- **Against the 37-feature baselines** (task 2.6, the same test windows; three seeds gave 0.934–0.945 victim, 0.945–0.952 edge), XGBoost moved from 0.934 → 0.945 (victim) and 0.945 → 0.936 (edge).
  - Victim: at the top of the baseline's seed range.
  - Edge: about 1 pp below its lowest seed. Using 20 of the 37 features costs a little there; task 3.1 measured −1.1 pp on validation.

## Seed spread (3 seeds)
RF, XGBoost and FRE were retrained with seeds 0, 1 and 2 on the same data and settings (`python -m src.models.seeds`, output `reports/seeds-output.txt`, `reports/seeds.json`). Seeds change the model's random state, SMOTE and FRE's k-means. Seed 0 is the model above, and it reproduced it exactly. Ranges are min–max over the three seeds.

| View | Model | Full test | Test without scan run | SLOW_HTTP recall | ROQ recall | MAN-IF benign FPR | RoQ hold-out recall |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| victim | RF | 0.943–0.947 | 0.926–0.930 | 0.86 | 0.99 | 7.8–9.1% | 0.70–0.71 |
| victim | XGBoost | **0.954–0.960** | 0.931–0.945 | 0.93–0.94 | 0.98 | 41–43% | 0.57–0.61 |
| victim | FRE | 0.864–0.921 | 0.831–0.885 | 0.81–0.82 | 0.97 | 0.9–1.7% | 0.60–0.64 |
| edge | RF | 0.950–0.952 | 0.926–0.931 | 0.90–0.91 | 1.00 | 24–26% | 0.79–0.82 |
| edge | XGBoost | **0.958–0.959** | 0.935–0.936 | 0.93 | 0.99 | 46–50% | 0.77–0.78 |
| edge | FRE | 0.947–0.951 | 0.924–0.932 | 0.90–0.91 | 1.00 | 8.6–9.5% | 0.90–0.92 |

- **Seed 0 was the best of the three for XGBoost on the victim view.** Seeds 1 and 2 give 0.954–0.955 on the full test split and 0.931–0.932 without the scan run. So the fair victim figures are **0.954–0.960** and **0.931–0.945**; quote ranges, not 0.960 alone.
- **XGBoost on the edge view is stable:** 0.958–0.959.
- **XGBoost stays above 0.95 on the full test split for every seed in both views,** and below it without the scan run.
- **FRE on the victim view is unstable.** Seed 1 drops to 0.864, with benign FPR 0.80% against 0.18%. Its blending step is sensitive to where k-means puts the prototypes. On the edge view it is stable.
- **The hold-out findings hold for every seed:**
  - XGBoost flags 41–50% of MAN-IF benign windows; FRE flags 0.9–9.5%.
  - On the RoQ hold-out, the edge view beats the victim view.

## Target recall (full test split)
The objectives ask for recall ≥ 0.90 on SLOW_HTTP and ROQ.

| Model | Victim SLOW_HTTP | Victim ROQ | Edge SLOW_HTTP | Edge ROQ | Victim benign FPR | Edge benign FPR | Victim PR-AUC | Edge PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| DT | 0.81 | 0.86 | 0.88 | 0.91 | 0.12% | 0.05% | 0.852 | 0.907 |
| RF | 0.86 | 0.99 | 0.91 | 1.00 | 0.13% | 0.09% | 0.981 | 0.991 |
| **XGBoost** | **0.93** | **0.98** | **0.93** | **0.99** | 0.09% | 0.05% | 0.991 | 0.992 |
| FRE | 0.82 | 0.97 | 0.90 | 1.00 | 0.18% | 0.12% | 0.925 | 0.972 |
| MLP | 0.89 | 1.00 | 0.93 | 1.00 | 1.44% | 1.66% | 0.939 | 0.942 |

Only XGBoost meets both recall targets in both views. RF and FRE meet them in the edge view only.

**XGBoost recall per class, full test** (victim / edge):

| Class | Recall |
| :--- | :--- |
| VOLUMETRIC_DOS | 0.91 / 0.91 |
| SLOW_HTTP | 0.93 / 0.93 |
| ROQ | 0.98 / 0.99 |
| PORTSCAN | 0.93 / 0.87 (CIC-IDS2017 only: 0.78 / 0.67) |
| BRUTE_FORCE | 0.99 / 0.99 |

**Errors and precision:**
- Most errors are attack windows predicted BENIGN: 24 VOLUMETRIC_DOS, 25 SLOW_HTTP and 13 PORTSCAN windows in the victim view.
- The biggest benign confusion is 90 benign windows called ROQ, so ROQ precision is 0.86 (victim) and 0.92 (edge).

## Per source (test, XGBoost, victim / edge)

| Source | Macro-F1 | Main recall | Benign FPR |
| :--- | :--- | :--- | :--- |
| CIC-IDS2017 | 0.950 / 0.932 | PORTSCAN 0.78 / 0.67, SLOW_HTTP 0.93 / 0.93 | 0.01% / 0.01% |
| Slowloris (emulated, LAN, MAN-PAL) | – | SLOW_HTTP 0.94 / 0.91 | 0.96% / 0.96% |
| RoQ testbed | – | ROQ 0.98 / 0.99 | 5.8% / 3.2% |
| Port-scan run | – | PORTSCAN 1.00 / 1.00 | 0% / 0% |

**RoQ benign false alarms:** 5.8% / 3.2% of the RoQ testbed's benign windows, mostly the seconds just after an episode while its pulses are still in the 10 s memory. The decision buffer (Phase 4) is meant to absorb these.

**ROQ recall per (T, ON), test, XGBoost:** 0.96–1.00 for every configuration in both views.

## Hold-out sets (never seen in training)

| Model | Slowloris MAN-IF: SLOW_HTTP recall (victim / edge) | MAN-IF: benign FPR | RoQ hold-out T = 4, ON = 0.1: ROQ recall | RoQ hold-out: benign FPR |
| :--- | :--- | :--- | :--- | :--- |
| DT | 0.81 / 0.79 | 5.8% / 22.7% | 0.45 / 0.62 | 16% / 25% |
| RF | 0.81 / 0.81 | 7.8% / 26.1% | 0.70 / 0.79 | 29% / 36% |
| XGBoost | 0.86 / 0.88 | **42.6% / 46.0%** | 0.57 / 0.78 | 22% / 40% |
| FRE | 0.78 / 0.86 | **1.7% / 9.6%** | 0.60 / 0.90 | 42% / 52% |
| MLP | 0.78 / 0.84 | 19.3% / 25.7% | 0.99 / 0.99 | 81% / 87% |

Set sizes: MAN-IF 697 windows (58 SLOW_HTTP). RoQ hold-out 470 windows (370 ROQ).

- **Cross-environment Slowloris is the weak point.**
  - In an environment never trained on, XGBoost still finds 86–88% of the Slowloris seconds. But it also flags 43–46% of that network's benign windows.
  - The 37-feature baseline flagged 20–24%, so the extra training data, features and tuning made this worse.
  - FRE has by far the fewest false alarms there (1.7% / 9.6%) at similar recall. That is the one place where its fuzzy and prototype stages show a clear benefit.
  - This is a dataset-identity effect (Methodology §7.4): MAN-IF's benign traffic looks unlike any training benign.
- **The RoQ configuration held out of training is hard.** T = 4 s with ON = 0.1 s is the gentlest attack: −3% goodput (`reports/roq-testbed.md`).
  - Recall is 0.57–0.78 for XGBoost, against 0.96–1.00 for configurations seen in training.
  - The edge view, in front of the bottleneck, does clearly better than the victim view for every model.
  - The hold-out's "benign" windows are only the 100 seconds right after its episodes, which still carry pulses in the 10 s memory. Their FPR measures how fast the memory clears, not false alarms on quiet traffic.

## Decision model: mean of XGBoost and FRE (added in task 4.3)

The deployed decision model averages the class probabilities of XGBoost and FRE (`src/models/ensemble.py`, Design Spec §4), because XGBoost alone raises too many false alarms on the unseen MAN-IF network. It is reproduced with `python -m src.models.ensemble`, and the output is in `reports/ensemble-output.txt` and `reports/ensemble.json`. Seed 0 only.

| View | Model | Full test | Test without scan run | SLOW_HTTP recall | ROQ recall | MAN-IF benign FPR | RoQ hold-out recall |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| victim | Mean XGB+FRE | 0.958 | 0.942 | 0.91 | 0.99 | 18.5% | 0.54 |
| victim | XGBoost | 0.960 | 0.945 | 0.93 | 0.98 | 42.6% | 0.57 |
| edge | Mean XGB+FRE | 0.956 | 0.932 | 0.93 | 1.00 | 36.9% | 0.85 |
| edge | XGBoost | 0.958 | 0.936 | 0.93 | 0.99 | 46.0% | 0.78 |

- **The mean costs 0.2–0.4 pp of macro-F1.** It still meets the 0.95 macro-F1 target and the 0.90 recall targets. Victim SLOW_HTTP recall is 0.906, close to that limit.
- **At window level, the mean flags fewer of MAN-IF's benign windows.** At incident level the drop is larger, because the buffer filters out the windows the two models disagree on: 43% → 3.7% (victim) and 46% → 21% (edge). See `reports/incidents.md`.
- **MAN-IF is no longer a blind hold-out for the mean.** The mean was chosen after MAN-IF had been inspected.

## Overall
- **Best model: XGBoost.**
  - On the full test split: macro-F1 0.954–0.960 (victim) and 0.958–0.959 (edge) over 3 seeds; SLOW_HTTP recall 0.93, ROQ recall 0.98–0.99, benign FPR ≤ 0.1%.
  - Without the easy testbed scans: 0.931–0.945 (victim) and 0.935–0.936 (edge), just under the 0.95 target.
- **The remaining gaps:**
  - the CIC port-scan probe style (`reports/scan-testbed.md`);
  - unseen Slowloris environments, with high false alarms;
  - the gentlest unseen RoQ configuration.
- **FRE** adds little on the main test set, but it generalises best to the unseen Slowloris network.
- **The MLP** catches nearly everything but raises 10–20× more false alarms than the tree models.

## Caveats
- **This is not a fully blind test.**
  - The test split was used once before: the 31-feature baselines of task 2.6, which motivated the memory features.
  - Its probe-style scan windows were also counted for the scan diagnosis.
  - So the features and the scan run were chosen with some knowledge of the test data. The numbers may be slightly optimistic.
- **RFE and tuning were not redone with the scan run.** RFE (3.1) and the tuning search (3.2) used training data without it; only the final training includes it.
- **Seeds:** RF, XGBoost and FRE have 3-seed ranges (above). DT and the MLP have one seed each.
- **Small classes:** PORTSCAN has 81 CIC test windows, and the MAN-IF hold-out has 58 SLOW_HTTP windows, so one window is worth 1.2–1.7 pp of recall.
