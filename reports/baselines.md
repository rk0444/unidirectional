# Window-level baselines (task 2.6)

Run on 2026-12-04 with `python -m src.models.train` (about 4 minutes). The full output, with per-class precision and confusion matrices, is in `reports/baselines-output.txt`. Every number is a project measurement.

**Setup**
- **Models:** DT, RF and XGBoost on all 31 features. Fixed settings are from Datasets & Models Spec §3; the parameters task 3.2 tunes are library defaults. Class weights come from the training split.
- **Data:** CIC-IDS2017 + Slowloris + RoQ run 4. Train 399,581 windows, test 113,368, hold-out 1,117. `MIXED`, `EXCLUDE` and purge windows are not used.
- **RoQ sensor views:** each model is trained twice, once with the victim view (`roq`, behind the bottleneck) and once with the edge view (`roqedge`, in front of it).

## Test split

| RoQ view | Model | Macro-F1 | Benign FPR | PR-AUC (attack vs benign) | Accuracy |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.758 | 0.41% | 0.705 | 0.993 |
| victim | RF | 0.771 | 0.12% | 0.942 | 0.995 |
| victim | XGB | 0.740 | 1.21% | 0.950 | 0.986 |
| edge | DT | 0.801 | 0.19% | 0.828 | 0.996 |
| edge | RF | 0.793 | 0.12% | 0.968 | 0.996 |
| edge | XGB | 0.794 | 0.32% | 0.979 | 0.995 |

Recall per class:

| RoQ view | Model | VOLUMETRIC_DOS (332) | SLOW_HTTP (267) | ROQ (583) | PORTSCAN (46) | BRUTE_FORCE (934) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.73 | 0.64 | 0.75 | 0.59 | 0.97 |
| victim | RF | 0.66 | 0.68 | 0.69 | 0.48 | 0.97 |
| victim | XGB | 0.73 | 0.82 | 0.94 | 0.63 | 0.99 |
| edge | DT | 0.73 | 0.69 | 0.86 | 0.61 | 0.97 |
| edge | RF | 0.65 | 0.69 | 0.88 | 0.50 | 0.97 |
| edge | XGB | 0.69 | 0.82 | 1.00 | 0.61 | 0.98 |

**Against the targets:** no baseline reaches macro-F1 ≥ 0.95. Recall ≥ 0.90 is reached for `ROQ` by XGBoost only, and for `SLOW_HTTP` by none.

## Per source (Methodology §7.4)
Benign FPR on each source's own benign test windows:

| RoQ view | Model | cic | slowloris | RoQ testbed |
| :--- | :--- | ---: | ---: | ---: |
| victim | DT | 0.1% | 1.4% | 21.7% |
| victim | RF | 0.1% | 0.0% | 4.4% |
| victim | XGB | 0.1% | 0.5% | **78.3%** |
| edge | DT | 0.1% | 1.4% | 6.4% |
| edge | RF | 0.1% | 0.0% | 4.2% |
| edge | XGB | 0.1% | 0.5% | 14.7% |

The pooled FPR hides the RoQ testbed, because 98% of the benign test windows are CIC. XGBoost's high `ROQ` recall in the victim view is not detection: it calls most of that testbed's traffic `ROQ`. The class weights are part of the cause (see the last section); the rest is not established. Two candidates are the quiet seconds inside episodes, which are labelled `ROQ` but look benign, and the ease of recognising the testbed itself (`reports/eda.md` §2).

## Hold-outs

| RoQ view | Model | RoQ T = 4 s, ON = 0.1 s: recall (370) | Its benign FPR (50) | MAN-IF Slowloris: recall (58) | Its benign FPR (639) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 0.43 | 22% | 0.78 | 23% |
| victim | RF | 0.30 | 8% | 0.84 | 2% |
| victim | XGB | 0.83 | 72% | 1.00 | 21% |
| edge | DT | 0.39 | 12% | 0.78 | 20% |
| edge | RF | 0.49 | 24% | 0.83 | 3% |
| edge | XGB | 0.70 | 46% | 1.00 | 23% |

Only RF keeps a low false-positive rate in the unseen Slowloris environment. The held-out RoQ configuration is hard for every model. **Its benign FPR does not describe normal traffic:** all 50 windows are the 5 s after an episode's last burst, when the pulses are still in the `ctx5_*` features.

## Checks (2026-12-04)
- **Seeds:** the tables use seed 0. Over seeds 0, 1 and 2, macro-F1 moves by at most 0.01:

  | RoQ view | DT | RF | XGB |
  | :--- | :---: | :---: | :---: |
  | victim | 0.758–0.760 | 0.770–0.776 | 0.732–0.740 |
  | edge | 0.792–0.801 | 0.791–0.794 | 0.793–0.794 |

  In the edge view the three models are therefore tied on macro-F1. Each does better there than in the victim view on every seed.
- **Leakage:** no window is in both train and test, and no feature is NaN or infinite.
- **RoQ benign test windows:** 1,200 of the 1,555 come from the benign tail after the last episode; the rest lie between episodes. In the edge view the false alarms are higher between episodes (11–25%) than in the tail (1–12%), which fits pulses lingering in `ctx5_*`. In the victim view the two are about the same.

## Where the errors come from
From the RF (victim view) confusions on test:
- **PORTSCAN:** the 22 windows it finds hold about 500 probes each. The 24 it misses hold about 11 packets each. The 46 benign windows it calls `PORTSCAN` are mostly single-packet windows, spread over several days and hosts. With 46 true windows in test, this class moves macro-F1 a lot.
- **VOLUMETRIC_DOS:** 112 of the 113 misses are on Wednesday 14:13–14:20 UTC, during GoldenEye. Those windows have a median of about 50 packets and look like normal or slow HTTP.
- **SLOW_HTTP:** 80 of the 85 misses are on Wednesday 13:27–13:35 UTC, with a median of 3 packets per window.
- **ROQ:** recall falls as the period grows: 0.98–0.99 for T = 1 s, 0.54–0.62 for T = 2 s and 0.34–0.42 for T = 4 s.

**Class weights and XGBoost (validation split, victim view, one-off check).** The balanced weights give a `ROQ` window about 180 times the weight of a benign one. Without weights:
- the benign FPR on RoQ's validation windows falls from 82% to 37%;
- `ROQ` recall falls from 0.97 to 0.81;
- validation macro-F1 rises from 0.807 to 0.846.

So the weights are part of the cause, not all of it. Task 3.2 compares SMOTE with class weights; it should include "no weights".
