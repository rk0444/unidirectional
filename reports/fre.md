# FRE hybrid and stage ablation (task 3.3)

Run on 2026-12-05 with `python -m src.models.fre` (about 20 minutes for both RoQ views). Full output: `reports/fre-output.txt`. Numbers: `reports/fre.json`. Models: `models/fre_<view>.joblib` (not in git). Every number is a project measurement on the validation split; the test split was not used.

**Implementation (Design Spec §5.2–§5.4, `src/models/fre.py`)**
- **Fuzzification:** three inputs, each rated Low, Medium or High with trapezoids, giving 9 membership degrees:
  - E = `h_5tuple_norm`;
  - V = log₁₀(`pkt_count` + 1);
  - B = `subbin_cv`.
  The corner points are the training-split percentiles q₀, q₂₀, …, q₁₀₀.
- **Rules:** the 9 Mamdani rules over V × E, exactly as in the spec table, with min/max inference and centroid defuzzification on a 101-point grid. The result is s_fuzzy.
- **Random Forest:** trained on the RFE-selected features (victim 12, edge 16), the 9 degrees and s_fuzzy.
  - Settings: the RF settings tuned in task 3.2, with `balanced_subsample` class weights. Task 3.2 found weights and SMOTE tied.
  - The forest is not re-searched. The spec's search space is the same one task 3.2 already searched.
- **Ambiguity:** a window is ambiguous if the top-2 margin is < 0.20, or |s_fuzzy − P_attack| > 0.50. For those windows only, the probabilities are blended with inverse-distance probabilities to k-means prototypes (5 per class) on z-scored selected features.
- **α:** tuned on validation over {0.25, 0.5, 0.75}.
- **Dependencies:** NumPy and scikit-learn only.

## Stage ablation (validation split)

| View | Stage | Macro-F1 | Benign FPR | ROQ recall | PORTSCAN recall | Ambiguous |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | RF alone | **0.918** | 0.09% | 0.91 | 0.49 | – |
| victim | RF + fuzzy | 0.898 | 0.07% | 0.91 | 0.35 | – |
| victim | full FRE, α = 0.25 | 0.907 | 0.16% | 0.95 | 0.51 | 47.9% |
| victim | full FRE, α = 0.5 (spec default) | 0.904 | 0.09% | 0.94 | 0.43 | 47.9% |
| edge | RF alone | 0.893 | 0.23% | 0.98 | 0.57 | – |
| edge | RF + fuzzy | 0.923 | 0.16% | 0.98 | 0.57 | – |
| edge | full FRE, α = 0.75 | **0.924** | 0.15% | 0.98 | 0.57 | 25.1% |
| edge | full FRE, α = 0.5 (spec default) | 0.922 | 0.16% | 0.98 | 0.57 | 25.1% |

VOLUMETRIC_DOS, SLOW_HTTP and BRUTE_FORCE recall are 0.96–1.00 in every row. Per-class recall for every row is in `reports/fre-output.txt`.

For comparison, the tuned models of task 3.2 on the same validation split:

| View | RF (SMOTE) | XGBoost, 20 features (SMOTE) |
| :--- | ---: | ---: |
| victim | 0.923 | 0.930 |
| edge | 0.939 | 0.948 |

## Why the stages add little
- **The fuzzy score barely separates the classes.** On validation, mean s_fuzzy is 0.40 for benign and 0.48–0.50 for attack. The rules see only volume and entropy, while the attacks that are hard to catch here (PORTSCAN, quiet RoQ seconds) depend on the context and flag features.
- **The ambiguity test fires on the wrong windows.**
  - The margin condition fires on only 0.1–0.2% of windows.
  - The disagreement condition fires on 25–48%: mostly benign windows where s_fuzzy > 0.5 while the RF is confident they are benign.
  - The RF is right on 99.8% of those ambiguous windows, so the prototype blend can mostly only add errors.
- **Mixed result for the fuzzy inputs:**
  - Victim view: macro-F1 falls 2.0 pp.
  - Edge view: macro-F1 rises 3.0 pp.
  - Almost all of both changes is PORTSCAN, with 37 validation windows (one window is worth 2.7 pp of recall). These swings are noise of the same size as the gaps.
- **Full FRE trails** the tuned RF of task 3.2 by 1.5–1.6 pp and XGBoost by 2.3–2.4 pp.

## Caveats
- α was picked on validation, so the FRE rows are slightly optimistic.
- The rule table is the spec's starting table. The spec allows one revision on validation, which was not used.
- The "RF alone" row uses class weights. The task 3.2 RF used SMOTE, so the two RF rows differ in balancing (edge: 0.893 against 0.939).

## For the next tasks
- **3.5:** evaluate FRE on the test split alongside the others, as the spec requires, with the saved α.
- **Dashboard:** s_fuzzy can still serve as the explanation the spec intends for the dashboard, even though it adds little accuracy.
- **Possible change (not done):** tighten the disagreement threshold, or revise the rule table once on validation, so the ED stage only fires on genuinely uncertain windows. Either would be a deviation, recorded in the spec.
