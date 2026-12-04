# Window-level baselines (task 2.6)

Run on 2026-12-05 with `python -m src.models.train` (about 4 minutes). The full output, with per-class precision and confusion matrices, is in `reports/baselines-output.txt`. Every number is a project measurement.

**These numbers replace two earlier versions of this report.**
- The first version (macro-F1 0.74–0.80) had no GoldenEye in training and no CIC Slowloris in test. Task 2.7 fixed that by cutting every attack tool on its own (`reports/window-datasets.md`).
- The second version (0.80–0.86) let the last windows of some attacks train after their own test part. Those tails are now test windows, which are harder (a few leftover packets). Attack traffic that LYCOS labels benign is also excluded now (`reports/label-join.md`). Macro-F1 fell by up to 0.011.

**Setup**
- **Models:** DT, RF and XGBoost on all 31 features. Fixed settings are from Datasets & Models Spec §3; the parameters task 3.2 tunes are library defaults. Class weights come from the training split.
- **Data:** CIC-IDS2017 + Slowloris + RoQ run 4. Train 394,925 windows, test 116,921, hold-out 1,117. `MIXED`, `EXCLUDE` and purge windows are not used.
- **RoQ sensor views:** each model is trained twice, once with the victim view (`roq`, behind the bottleneck) and once with the edge view (`roqedge`, in front of it).

## Test split

| RoQ view | Model | Macro-F1 | Benign FPR | PR-AUC (attack vs benign) | Accuracy |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.786 | 0.38% | 0.780 | 0.994 |
| victim | RF | 0.828 | 0.11% | 0.966 | 0.996 |
| victim | XGB | 0.802 | 1.19% | 0.967 | 0.987 |
| edge | DT | 0.825 | 0.16% | 0.879 | 0.996 |
| edge | RF | 0.851 | 0.11% | 0.982 | 0.997 |
| edge | XGB | 0.862 | 0.33% | 0.987 | 0.996 |

Recall per class (test windows in brackets):

| RoQ view | Model | VOLUMETRIC_DOS (351) | SLOW_HTTP (414) | ROQ (583) | PORTSCAN (81) | BRUTE_FORCE (1,207) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.83 | 0.90 | 0.76 | 0.33 | 0.97 |
| victim | RF | 0.85 | 0.90 | 0.69 | 0.41 | 0.97 |
| victim | XGB | 0.94 | 0.95 | 0.95 | 0.62 | 0.99 |
| edge | DT | 0.84 | 0.90 | 0.89 | 0.32 | 0.97 |
| edge | RF | 0.85 | 0.91 | 0.89 | 0.41 | 0.98 |
| edge | XGB | 0.94 | 0.95 | 0.99 | 0.62 | 0.99 |

**Against the targets:** no baseline reaches macro-F1 ≥ 0.95. Recall ≥ 0.90 is clearly reached for `SLOW_HTTP` and `ROQ` by XGBoost only; for `SLOW_HTTP`, DT and RF sit on the line (0.896–0.906).

## Per source (Methodology §7.4)
Benign FPR on each source's own benign test windows:

| RoQ view | Model | cic | slowloris | RoQ testbed |
| :--- | :--- | ---: | ---: | ---: |
| victim | DT | 0.07% | 1.9% | 22.1% |
| victim | RF | 0.05% | 0.0% | 4.6% |
| victim | XGB | 0.13% | 0.5% | **78.2%** |
| edge | DT | 0.07% | 1.4% | 6.5% |
| edge | RF | 0.05% | 0.0% | 4.5% |
| edge | XGB | 0.12% | 0.5% | 15.5% |

The pooled FPR hides the RoQ testbed, because 98% of the benign test windows are CIC. XGBoost's high `ROQ` recall in the victim view is not detection: it calls most of that testbed's traffic `ROQ`. The class weights are part of the cause (see the last section); the rest is not established. Two candidates are the quiet seconds inside episodes, which are labelled `ROQ` but look benign, and the ease of recognising the testbed itself (`reports/eda.md` §2).

## Hold-outs

| RoQ view | Model | RoQ T = 4 s, ON = 0.1 s: recall (370) | Its benign FPR (50) | MAN-IF Slowloris: recall (58) | Its benign FPR (639) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.44 | 20% | 0.78 | 17% |
| victim | RF | 0.29 | 4% | 0.86 | 1% |
| victim | XGB | 0.83 | 76% | 0.98 | 18% |
| edge | DT | 0.39 | 10% | 0.79 | 20% |
| edge | RF | 0.50 | 22% | 0.86 | 2% |
| edge | XGB | 0.71 | 56% | 0.97 | 29% |

Only RF keeps a low false-positive rate in the unseen Slowloris environment. The held-out RoQ configuration is hard for every model. **Its benign FPR does not describe normal traffic:** all 50 windows are the 5 s after an episode's last burst, when the pulses are still in the `ctx5_*` features.

## Checks
- **Seeds:** the tables use seed 0. Over seeds 0, 1 and 2, macro-F1 moves by less than 0.01:

  | RoQ view | DT | RF | XGB |
  | :--- | :---: | :---: | :---: |
  | victim | 0.786–0.788 | 0.825–0.828 | 0.799–0.802 |
  | edge | 0.821–0.825 | 0.851–0.855 | 0.861–0.866 |

  Each model does better in the edge view than in the victim view on every seed. XGBoost is slightly ahead of RF there; RF is ahead in the victim view.
- **Leakage:** no window is in both train and test, and no feature is NaN or infinite.
- **RoQ benign test windows:** 1,200 of the 1,555 come from the benign tail after the last episode; the rest lie between episodes. In the edge view the false alarms are higher between episodes (12–28%) than in the tail (2–13%), which fits pulses lingering in `ctx5_*`. In the victim view the two are about the same.

## Where the errors come from
From the RF (victim view) confusions on test:
- **PORTSCAN** limits macro-F1 most. RF finds 33 of 81 windows. The 36 it calls benign have a median of about 11 packets. The 49 benign windows it calls `PORTSCAN` are mostly single-packet windows, spread over several days and hosts.
- **VOLUMETRIC_DOS:** the 53 misses are all on Wednesday 13:59–14:20 UTC (the end of Hulk, and GoldenEye), with about 10 packets per window.
- **SLOW_HTTP:** 38 of the 41 windows called benign are on Wednesday 13:10–13:36 UTC; the median of the 41 is 4 packets.
- **ROQ:** recall falls as the period grows: 0.98–0.99 for T = 1 s, 0.58–0.59 for T = 2 s and 0.31–0.42 for T = 4 s.

**Class weights and XGBoost (validation split, victim view, one-off check).** The balanced weights give a `ROQ` window about 180 times the weight of a benign one. Without weights:
- the benign FPR on RoQ's validation windows falls from 81% to 38%;
- `ROQ` recall falls from 0.98 to 0.77;
- validation macro-F1 rises from 0.865 to 0.916.

So the weights are part of the cause, not all of it. Task 3.2 compares SMOTE with class weights; it should include "no weights".
