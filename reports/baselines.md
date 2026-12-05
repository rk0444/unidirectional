# Window-level baselines (task 2.6)

Run on 2026-12-05 with `python -m src.models.train` (about 4 minutes). The full output, with per-class precision and confusion matrices, is in `reports/baselines-output.txt`. Every number is a project measurement.

**These numbers replace the earlier versions of this report.** The last one used 31 features; this one adds the six `ctx10_*` memory features (Design Spec §3.2). The earlier changes (per-tool splits, attack tails kept in test, attacker leftovers excluded) are described in `reports/window-datasets.md` and `reports/label-join.md`.

**How the features were chosen:** on the validation split and by cross-validation inside the training split, after the 31-feature test results and their error analysis were known. The test split was scored once, with the final six. The new test scores are therefore slightly optimistic.

**Setup**
- **Models:** DT, RF and XGBoost on all 37 features. Fixed settings are from Datasets & Models Spec §3; the parameters task 3.2 tunes are library defaults. Class weights come from the training split.
- **Data:** CIC-IDS2017 + Slowloris + RoQ run 4. Train 394,890 windows, test 116,911, hold-out 1,167. `MIXED`, `EXCLUDE` and purge windows are not used.
- **RoQ sensor views:** each model is trained twice, once with the victim view (`roq`, behind the bottleneck) and once with the edge view (`roqedge`, in front of it).

## Test split

| RoQ view | Model | Macro-F1 (31 features) | Macro-F1 (37 features) | Benign FPR | PR-AUC (attack vs benign) | Accuracy |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.786 | 0.896 | 0.06% | 0.901 | 0.998 |
| victim | RF | 0.828 | 0.900 | 0.06% | 0.992 | 0.998 |
| victim | XGB | 0.802 | **0.934** | 0.10% | 0.989 | 0.998 |
| edge | DT | 0.825 | 0.901 | 0.04% | 0.917 | 0.998 |
| edge | RF | 0.851 | 0.905 | 0.03% | 0.994 | 0.998 |
| edge | XGB | 0.862 | **0.945** | 0.05% | 0.992 | 0.999 |

Recall per class (test windows in brackets):

| RoQ view | Model | VOLUMETRIC_DOS (351) | SLOW_HTTP (414) | ROQ (583) | PORTSCAN (81) | BRUTE_FORCE (1,207) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.89 | 0.86 | 0.87 | 0.52 | 0.98 |
| victim | RF | 0.90 | 0.88 | 0.92 | 0.46 | 0.98 |
| victim | XGB | 0.91 | 0.94 | 0.99 | 0.72 | 0.99 |
| edge | DT | 0.89 | 0.87 | 0.92 | 0.52 | 0.98 |
| edge | RF | 0.89 | 0.90 | 0.96 | 0.44 | 0.98 |
| edge | XGB | 0.92 | 0.94 | 0.99 | 0.75 | 0.99 |

**Against the targets:** no baseline reliably reaches macro-F1 ≥ 0.95. XGBoost in the edge view is closest (0.945; one seed of three reaches 0.952). XGBoost reaches recall ≥ 0.90 for both `SLOW_HTTP` and `ROQ` in both views; RF does so in the edge view only, and only just.

## Per source (Methodology §7.4)
Benign FPR on each source's own benign test windows:

| RoQ view | Model | cic | slowloris | RoQ testbed |
| :--- | :--- | ---: | ---: | ---: |
| victim | DT | 0.01% | 1.0% | 3.3% |
| victim | RF | 0.00% | 0.0% | 4.1% |
| victim | XGB | 0.01% | 1.0% | 6.4% (was 78.2%) |
| edge | DT | 0.02% | 0.5% | 1.9% |
| edge | RF | 0.00% | 0.0% | 2.3% |
| edge | XGB | 0.01% | 1.0% | 2.9% (was 15.5%) |

All RoQ false alarms are between episodes (8–25% of 399 windows). In the 20-minute benign tail after the last episode (1,146 windows) no model raises one.

## Hold-outs

| RoQ view | Model | RoQ T = 4 s, ON = 0.1 s: recall (370) | Its benign FPR (100) | MAN-IF Slowloris: recall (58) | Its benign FPR (639) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.43 | 21% | 0.90 | 5.5% |
| victim | RF | 0.35 | 6% | 0.83 | 0.2% |
| victim | XGB | 0.67 | 32% | 0.95 | 20% |
| edge | DT | 0.60 | 25% | 0.90 | 11% |
| edge | RF | 0.55 | 19% | 0.84 | 0.2% |
| edge | XGB | 0.84 | 43% | 0.95 | 24% |

- **Unseen environments are still hard.** XGBoost, the best model on test, flags 20–24% of the benign windows in the unseen Slowloris environment. RF flags 0.2%. Task 3.5 should weigh this when choosing a model.
- **Quiet seconds of Slowloris.** In MAN-IF, XGBoost flags 26–32% of the benign windows between the first and last `SLOW_HTTP` window, and 16–19% of those outside. So quiet seconds explain only part of its false alarms.
- **The RoQ hold-out's benign FPR does not describe normal traffic:** all 100 windows are the 10 s after an episode's last burst, when the pulses are still in the `ctx10_*` features.

## Checks
- **Seeds:** the tables use seed 0. Macro-F1 over seeds 0, 1 and 2:

  | RoQ view | DT | RF | XGB |
  | :--- | :---: | :---: | :---: |
  | victim | 0.892–0.896 | 0.896–0.911 | 0.934–0.945 |
  | edge | 0.901–0.903 | 0.896–0.934 | 0.945–0.952 |

- **Leakage:** the history reaches back 10 s and the shortest purge gap is 10 s, so no window's features use packets from another split. A test enforces this.

## Where the errors come from
From the XGBoost confusions on test (both views):
- **PORTSCAN** still limits macro-F1 most: 20–23 of 81 windows are missed, with a median of 8–11 packets.
- **VOLUMETRIC_DOS:** the 28–31 misses are all on Wednesday 14:00–14:30 UTC (the end of Hulk, and GoldenEye), with a median of 7 packets.
- **SLOW_HTTP:** most of the 23 misses are on Wednesday 13:10–13:40 UTC, with a median of 2 packets.

**Class weights and XGBoost (validation split).** With the memory features, balanced weights beat no weights: macro-F1 0.943 against 0.888 (victim) and 0.947 against 0.881 (edge), mostly because `PORTSCAN` recall falls from 0.68 to 0.22–0.30 without them. With 31 features it was the other way round.
