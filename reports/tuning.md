# Tuning and class balancing: DT, RF, XGBoost (task 3.2)

Run on 2026-12-05 with `python -m src.models.tune` (about 3 h 50 min for both RoQ views). Full output: `reports/tuning-output.txt`. Numbers: `reports/tuning.json`. Models: `models/<model>_<view>.joblib` (not in git). Every number is a project measurement; the test split was not used.

**Method**
- **Data:** the training split, once per RoQ sensor view. Features from task 3.1: the chosen subset (victim k = 12, edge k = 16), and also k = 20 for XGBoost (`reports/rfe.md` recommended trying it).
- **CV:** the 5-fold `GroupKFold` over 5-minute blocks from task 3.1, scored on macro-F1.
- **A. Balancing:** each model with its baseline settings, three ways:
  - class weights: `balanced` for DT, `balanced_subsample` for RF, balanced sample weights for XGBoost;
  - SMOTE: each attack class raised to 10% of the benign windows in the fold. It runs inside the training folds only, through an imblearn `Pipeline`, so the scored fold is never resampled;
  - none.
  The best CV mean picks each model's balancing, and XGBoost's k.
- **B. Tuning:** `RandomizedSearchCV` over the search spaces in Datasets & Models Spec §3, with that balancing:
  - DT: 15 draws, the whole grid;
  - RF: 10 of 18;
  - XGBoost: 10 of 27, with early stopping (20 rounds) on the validation split.
  The best setting is refit on the whole training split and scored on validation.

## A. Balancing (CV macro-F1, mean of 5 folds; fold sd 0.014–0.048)

| View | Model | k | Weights | SMOTE | None |
| :--- | :--- | ---: | ---: | ---: | ---: |
| victim | DT | 12 | **0.870** | 0.865 | 0.869 |
| victim | RF | 12 | 0.921 | **0.924** | 0.917 |
| victim | XGB | 12 | 0.919 | 0.918 | 0.900 |
| victim | XGB | 20 | 0.934 | **0.938** | 0.915 |
| edge | DT | 16 | **0.899** | 0.886 | 0.895 |
| edge | RF | 16 | 0.933 | **0.940** | 0.935 |
| edge | XGB | 16 | 0.935 | 0.937 | 0.924 |
| edge | XGB | 20 | 0.942 | **0.946** | 0.924 |

- **SMOTE against class weights: a tie.**
  - SMOTE wins for RF and XGBoost by 0.3–0.7 pp, and class weights win for DT by 0.5–1.3 pp.
  - Every gap is far inside the spread between folds (± 3–5 pp).
  - SMOTE makes each fit 40–80% slower.
- **Some balancing matters for XGBoost:** without it, XGBoost loses 1.5–2.2 pp. For DT and RF, "none" is within 1 pp.
- **XGBoost prefers 20 features:** k = 20 beats the chosen subset by 1.0–2.0 pp in both views, so XGBoost is tuned and saved on k = 20.

## B. Tuned models

| View | Model | Balancing | k | Best settings | CV tuned | CV baseline | Val macro-F1 | Val macro-F1, baseline (task 3.1) | Benign FPR |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | weights | 12 | depth none, leaf 1 | 0.870 | 0.870 | 0.876 | – | 0.13% |
| victim | RF | SMOTE | 12 | 200 trees, depth none, leaf 1 | 0.922 | 0.924 | 0.923 | 0.920 | 0.16% |
| victim | XGB | SMOTE | 20 | 200 trees (196 used), depth 3, lr 0.2 | 0.933 | 0.938 | 0.930 | 0.929 | 0.13% |
| edge | DT | weights | 16 | depth none, leaf 1 | 0.899 | 0.899 | 0.888 | – | 0.09% |
| edge | RF | SMOTE | 16 | 100 trees, depth 12, leaf 1 | 0.939 | 0.940 | 0.939 | 0.929 | 0.13% |
| edge | XGB | SMOTE | 20 | 400 trees (347 used), depth 3, lr 0.1 | 0.942 | 0.946 | **0.948** | 0.937 | 0.08% |

Baseline settings: RF has 100 trees and no depth limit; XGBoost uses its library defaults: 100 trees, depth 6 and learning rate 0.3. "Val, baseline" is the task 3.1 check, which used class weights.

**Validation recall per class (tuned)**

| View | Model | VOLUMETRIC_DOS | SLOW_HTTP | ROQ | PORTSCAN | BRUTE_FORCE |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| victim | DT | 0.99 | 0.98 | 0.79 | 0.51 | 0.94 |
| victim | RF | 1.00 | 1.00 | 0.96 | 0.62 | 0.97 |
| victim | XGB | 1.00 | 1.00 | 0.96 | 0.62 | 0.99 |
| edge | DT | 1.00 | 0.97 | 0.90 | 0.41 | 0.97 |
| edge | RF | 1.00 | 1.00 | 0.98 | 0.62 | 0.99 |
| edge | XGB | 1.00 | 1.00 | 0.98 | 0.70 | 1.00 |

BENIGN recall is 1.00 everywhere.

## Findings
- **Tuning did not beat the baseline settings in CV.**
  - The searched settings are 0.0–0.5 pp below the baseline in every case.
  - The baseline settings were not among the random draws. XGBoost's default learning rate (0.3) is outside the spec's search space, and the search does not log whether RF's baseline combination was drawn.
  - The best draws are within noise of the baseline. The defaults were already good; tuning is not where the remaining gap is.
- **Best model:** XGBoost on the edge view, with validation macro-F1 0.948. It's the only model near the 0.95 target. SLOW_HTTP and ROQ recall are both at least 0.96, so they clear the 0.90 recall target in both views.
- **PORTSCAN is the bottleneck:** recall is 0.41–0.70. Validation has only 37 PORTSCAN windows, so one window is worth 2.7 pp of recall. Most of the gap between macro-F1 and 0.95 comes from this class.
- **DT trails by 5–6 pp.** Its ROQ recall on the victim view is 0.79, below the 0.90 target.

## Caveats
- **XGBoost's validation score is slightly optimistic,** because early stopping picked the number of trees on that same split. Task 3.5 scores on the test split, which this does not touch.
- **The validation split is small** (37 PORTSCAN windows), so differences under about 1 pp are noise.
- **"Val, baseline" used class weights and seed 0;** the tuned models use SMOTE. Comparing the two columns mixes the effect of balancing with the effect of settings.
- **Partial search:** RF and XGBoost tried 10 random draws, not the whole grid.

## For the next tasks
- **3.5:** evaluate the saved tuned models (balancing as in the table) on the test split. Use XGBoost on 20 features as the main candidate.
- **Balancing:** SMOTE and class weights are tied. Class weights are cheaper to train, so either is defensible; the saved models use SMOTE because it had the higher CV mean.
