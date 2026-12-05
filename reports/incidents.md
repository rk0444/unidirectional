# Task 4.3: incident-level metrics and decision-buffer tuning

Code: `src/engine/incidents.py` (replay and metrics), `src/engine/tune_buffer.py` (the sweep). Tests are in `tests/test_incidents.py`. Raw output is in `incidents-output.txt` and `incidents.json`, with plots in `incidents/tradeoff_<view>.png`. The definitions are in Design Spec §6.1, "Incident-level measurement".

The models are the task 3.5 models: seed 0, trained on train only. Every validation, test and hold-out window, including MIXED and EXCLUDE windows, is replayed through the buffer one second at a time and per destination. A second in which a destination sent no traffic counts as P = 0 (task 4.1).

## Decision: keep the §5.5 defaults (θ_W 0.4, θ_I 0.7, 3 of 5 windows with P > 0.5)

The sweep covers 66 points: θ_W ∈ {.3, .4, .5}, θ_I ∈ {.5 … .9} and k ∈ {1 … 5}. For RF and XGBoost in both views it picks **θ_I 0.5, k = 1**. That point gives a median delay of 2 s instead of 3 s, at the same validation FPR and detection.

The defaults are still kept, for three reasons:
- **The defaults already meet every validation target for XGBoost.** Detection is 100%, the clean FPR is 0.019% for the victim view and 0.005% for the edge view, and the median delay is 3 s against the ≤ 5 s target. The sweep's only gain is on a target that is already met.
- **k = 1 removes the persistence guard.** §5.5 rests on the rule that a short burst of high P cannot raise an incident by itself. With k = 1 that protection rests on S(t) alone.
- **On unseen-environment benign traffic, k = 1 raises more false incidents.** On the MAN-IF Slowloris trace (hold-out), the clean incident FPR goes:
  - RF victim: 0.9% → 6.9%;
  - RF edge: 38% → 71%;
  - XGBoost victim: 43% → 50%;
  - XGBoost edge: 46% → 54%.

  This was seen after the sweep, so it is a robustness argument, not a selection criterion. The validation-only reason is the first one.

The sweep's choice is still reported below for comparison.

## Test split (47 episodes of ≥ 3 attack windows; 8 shorter blips counted apart, none detected)

| View | Model | Thresholds | Clean incident FPR | All-benign FPR | False incidents / host-hour | Detected | Delay p50 / p95 (s) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim (`roq`) | XGBoost | **default** | **0.015%** | 0.21% | **0.00** | **41/47 (87%)** | **3 / 8** |
| | XGBoost | k = 1 | 0.017% | 0.21% | 0.03 | 42/47 | 2 / 3 |
| | RF | default | 0.028% | 0.24% | 0.03 | 39/47 | 4 / 7.2 |
| | FRE | default | 1.25% | 1.49% | 0.00 | 37/47 | 3 / 11.6 |
| edge (`roqedge`) | XGBoost | **default** | **0.006%** | 0.18% | **0.00** | **42/47 (89%)** | **3 / 8** |
| | XGBoost | k = 1 | 0.004% | 0.16% | 0.00 | 42/47 | 2 / 3 |
| | RF | default | 0.013% | 0.21% | 0.00 | 39/47 | 3 / 7.2 |
| | FRE | default | 0.034% | 0.24% | 0.00 | 38/47 | 3 / 9.6 |

Against the targets (§6.1), with XGBoost at the defaults:
- **Incident FPR ≤ 0.085%: met** in both views, and false incidents are 0 per host-hour against the ≤ 3 target.
- **Median delay ≤ 5 s: met** (3 s).
- **≥ 95% of episodes detected: not met** (87% and 89%).

The all-benign FPR counts the roughly 4 s of linger after each real incident (clear-down hysteresis) as false alarms; the clean FPR excludes them.

### Detected episodes by class, XGBoost at the defaults (victim / edge)

| Class | Detected |
| :--- | :--- |
| ROQ | 15/15 / 15/15 |
| PORTSCAN | 11/11 / 11/11 |
| VOLUMETRIC_DOS | 8/10 / 9/10 |
| BRUTE_FORCE | 3/4 / 3/4 |
| SLOW_HTTP | 4/7 / 4/7 |

The misses come from the window classifier, not the buffer: those episodes have P_attack near 0. They are short Wednesday CIC-IDS2017 SLOW_HTTP runs of 3–5 windows, one 4-window Tuesday BRUTE_FORCE run, and a 15-window Wednesday VOLUMETRIC_DOS run. No threshold in the grid reaches them without breaking the FPR target. Window-level SLOW_HTTP recall is 0.93 (task 3.5), but the missed windows cluster in a few short episodes, so episode recall is lower.

## Hold-outs (XGBoost, default thresholds)

| Hold-out | Victim | Edge |
| :--- | :--- | :--- |
| RoQ T = 4 s, ON = 0.1 s: episodes detected, delay p50 | 9/10, 11 s | 10/10, 5 s |
| Slowloris MAN-IF: episodes detected, clean incident FPR | 2/2, **43%** | 2/2, **46%** |

- **RoQ hold-out:** detected, but slowly, because the unseen period gives lower window P at the start of each episode.
- **MAN-IF:** the window classifier flags 41–50% of this environment's benign seconds (task 3.5), and the buffer cannot fix that. Sustained false windows are exactly what it is designed to pass through. FRE is the only model that stays quiet there: its clean FPR is 0% in the victim view and 6.2% in the edge view. The cross-environment gap is a model and data problem, recorded in `evaluation.md`.

## Caveats

- **FRE victim view:** the clean FPR is 1.25% but there are 0 false incidents. The ED blend lifts P_attack on benign windows next to attacks, so real incidents linger for a long time. Those windows count in the FPR, but no new incident starts.
- **The episode definition matters.** Short attack runs make up 8 of 55 labelled runs on test. They are counted as blips because the spec's 3-of-5 rule cannot fire on a run of 1–2 windows. Without the 3-window minimum, the detection rate falls to 42/55.
- **The test detection rate (87–89%) is well below validation (100%).** Validation has only 20 episodes, so one or two misses move it 5–10 points.
- **These are single-seed numbers** (seed 0). The window-level spread over 3 seeds is in `evaluation.md`.
