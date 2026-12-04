# Window-level baselines (task 2.6)

Run on 2026-12-04 with `python -m src.models.train` (about 4 minutes). The full output, with per-class precision and confusion matrices, is in `reports/baselines-output.txt`. Every number is a project measurement.

**These numbers replace the first version of this report.** Task 2.7 found that the split gave GoldenEye no training windows and CIC's Slowloris no test windows; it now cuts every attack tool on its own (`reports/window-datasets.md`). The first version had macro-F1 0.74–0.80.

**Setup**
- **Models:** DT, RF and XGBoost on all 31 features. Fixed settings are from Datasets & Models Spec §3; the parameters task 3.2 tunes are library defaults. Class weights come from the training split.
- **Data:** CIC-IDS2017 + Slowloris + RoQ run 4. Train 398,069 windows, test 112,127, hold-out 1,117. `MIXED`, `EXCLUDE` and purge windows are not used.
- **RoQ sensor views:** each model is trained twice, once with the victim view (`roq`, behind the bottleneck) and once with the edge view (`roqedge`, in front of it).

## Test split

| RoQ view | Model | Macro-F1 | Benign FPR | PR-AUC (attack vs benign) | Accuracy |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.795 | 0.41% | 0.749 | 0.994 |
| victim | RF | 0.839 | 0.10% | 0.967 | 0.996 |
| victim | XGB | 0.803 | 1.22% | 0.968 | 0.987 |
| edge | DT | 0.833 | 0.16% | 0.872 | 0.997 |
| edge | RF | 0.861 | 0.10% | 0.985 | 0.998 |
| edge | XGB | 0.862 | 0.34% | 0.991 | 0.996 |

Recall per class (test windows in brackets):

| RoQ view | Model | VOLUMETRIC_DOS (308) | SLOW_HTTP (313) | ROQ (583) | PORTSCAN (65) | BRUTE_FORCE (936) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.94 | 0.92 | 0.75 | 0.32 | 0.98 |
| victim | RF | 0.92 | 0.94 | 0.68 | 0.43 | 0.98 |
| victim | XGB | 0.97 | 0.96 | 0.95 | 0.66 | 0.99 |
| edge | DT | 0.94 | 0.93 | 0.86 | 0.32 | 0.98 |
| edge | RF | 0.92 | 0.95 | 0.89 | 0.43 | 0.98 |
| edge | XGB | 0.97 | 0.96 | 1.00 | 0.63 | 0.99 |

**Against the targets:** no baseline reaches macro-F1 ≥ 0.95. Recall ≥ 0.90 is reached for `SLOW_HTTP` by every model, and for `ROQ` by XGBoost only.

## Per source (Methodology §7.4)
Benign FPR on each source's own benign test windows:

| RoQ view | Model | cic | slowloris | RoQ testbed |
| :--- | :--- | ---: | ---: | ---: |
| victim | DT | 0.1% | 1.9% | 22.9% |
| victim | RF | 0.1% | 0.0% | 4.1% |
| victim | XGB | 0.1% | 0.0% | **77.2%** |
| edge | DT | 0.1% | 1.9% | 5.8% |
| edge | RF | 0.1% | 0.0% | 3.9% |
| edge | XGB | 0.1% | 0.0% | 15.2% |

The pooled FPR hides the RoQ testbed, because 98% of the benign test windows are CIC. XGBoost's high `ROQ` recall in the victim view is not detection: it calls most of that testbed's traffic `ROQ`. The class weights are part of the cause (see the last section); the rest is not established. Two candidates are the quiet seconds inside episodes, which are labelled `ROQ` but look benign, and the ease of recognising the testbed itself (`reports/eda.md` §2).

## Hold-outs

| RoQ view | Model | RoQ T = 4 s, ON = 0.1 s: recall (370) | Its benign FPR (50) | MAN-IF Slowloris: recall (58) | Its benign FPR (639) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.44 | 22% | 0.78 | 23% |
| victim | RF | 0.29 | 4% | 0.88 | 1% |
| victim | XGB | 0.85 | 72% | 0.97 | 12% |
| edge | DT | 0.38 | 14% | 0.78 | 16% |
| edge | RF | 0.50 | 24% | 0.81 | 1% |
| edge | XGB | 0.70 | 50% | 0.98 | 20% |

Only RF keeps a low false-positive rate in the unseen Slowloris environment. The held-out RoQ configuration is hard for every model. **Its benign FPR does not describe normal traffic:** all 50 windows are the 5 s after an episode's last burst, when the pulses are still in the `ctx5_*` features.

## Checks
- **Seeds:** the tables use seed 0. Over seeds 0, 1 and 2, macro-F1 moves by less than 0.01:

  | RoQ view | DT | RF | XGB |
  | :--- | :---: | :---: | :---: |
  | victim | 0.795–0.797 | 0.834–0.839 | 0.801–0.806 |
  | edge | 0.829–0.834 | 0.859–0.864 | 0.862–0.868 |

  Each model does better in the edge view than in the victim view on every seed. RF and XGBoost are tied there.
- **Leakage:** no window is in both train and test, and no feature is NaN or infinite.
- **RoQ benign test windows:** 1,200 of the 1,555 come from the benign tail after the last episode; the rest lie between episodes. In the edge view the false alarms are higher between episodes (10–27%) than in the tail (2–12%), which fits pulses lingering in `ctx5_*`. In the victim view the two are about the same.

## Where the errors come from
From the RF (victim view) confusions on test:
- **PORTSCAN** limits macro-F1 most. RF finds 28 of 65 windows. The 28 it calls benign have a median of about 11 packets. The 48 benign windows it calls `PORTSCAN` are mostly single-packet windows, spread over several days and hosts.
- **VOLUMETRIC_DOS:** the 26 misses are all on Wednesday 13:59–14:18 UTC (the end of Hulk, and GoldenEye), with about 10 packets per window.
- **SLOW_HTTP:** 14 of the 17 windows called benign are on Wednesday 13:08–13:34 UTC; the median of the 17 is 2 packets.
- **ROQ:** recall falls as the period grows: 0.98–0.99 for T = 1 s, 0.51–0.59 for T = 2 s and 0.32–0.41 for T = 4 s.

**Class weights and XGBoost (validation split, victim view, one-off check).** The balanced weights give a `ROQ` window about 180 times the weight of a benign one. Without weights:
- the benign FPR on RoQ's validation windows falls from 84% to 36%;
- `ROQ` recall falls from 0.97 to 0.79;
- validation macro-F1 rises from 0.854 to 0.895.

So the weights are part of the cause, not all of it. Task 3.2 compares SMOTE with class weights; it should include "no weights".
