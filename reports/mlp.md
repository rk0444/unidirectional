# MLP baseline (task 3.4)

Run on 2026-12-05 with `python -m src.models.mlp` (about 4 minutes for both RoQ views, 4 CPU threads). Full output: `reports/mlp-output.txt`. Numbers: `reports/mlp.json`. Models: `models/mlp_<view>.pt` (not in git; dev image only). Every number is a project measurement; the test split was not used.

**Configuration (Datasets & Models Spec §3.5, unchanged)**
- **Network:** k z-scored features → Dense 128 (ReLU) → Dropout 0.2 → Dense 128 (ReLU) → Dropout 0.2 → Dense 6 (softmax).
- **Features:** the RFE subsets of task 3.1 (victim 12, edge 16). The scaler is fitted on the training split.
- **Training:**
  - Adam with learning rate 1e-3;
  - cross-entropy weighted by balanced class weights from the training split;
  - batches of 256, reshuffled each epoch within the training split only;
  - up to 50 epochs;
  - early stopping on validation macro-F1 (patience 5), keeping the best epoch's weights;
  - seed 0.
- **Data:** the current training split, including the port-scan testbed run (`reports/scan-testbed.md`).

## Results (validation)
Scored on the validation windows of tasks 3.1–3.3, without the scan run, so the numbers compare directly with the other models.

| View | Best epoch (of run) | Macro-F1 | Benign FPR | Macro-F1, val incl. scan run |
| :--- | ---: | ---: | ---: | ---: |
| victim | 22 (27) | 0.743 | 1.50% | 0.772 |
| edge | 8 (13) | 0.749 | 1.58% | 0.771 |

**Per class, victim view** (the edge view is similar):

| Class | Precision | Recall | F1 | Windows |
| :--- | ---: | ---: | ---: | ---: |
| BENIGN | 1.000 | 0.985 | 0.992 | 42,594 |
| VOLUMETRIC_DOS | 0.780 | 0.986 | 0.871 | 72 |
| SLOW_HTTP | 0.130 | 1.000 | 0.231 | 61 |
| ROQ | 0.791 | 0.984 | 0.877 | 311 |
| PORTSCAN | 0.492 | 0.784 | 0.604 | 37 |
| BRUTE_FORCE | 0.802 | 0.984 | 0.884 | 432 |

For comparison, XGBoost on the same windows and training data (task 3.2 settings) scores 0.941 (victim) and 0.951 (edge), with a benign FPR of 0.13% and 0.08%.

## Reading
- **Very high recall, poor precision.**
  - Every attack class has recall of 0.98–1.00, except PORTSCAN.
  - PORTSCAN reaches 0.78, higher than any tree model (0.59–0.70).
  - But 1.5% of benign windows are flagged, about 640 of 42,594, which outnumber the attack windows of most classes:
    - victim: 407 as SLOW_HTTP, 105 as BRUTE_FORCE, 81 as ROQ;
    - edge: 391 as BRUTE_FORCE, 166 as SLOW_HTTP.
  - SLOW_HTTP precision drops to 0.13 and macro-F1 to about 0.75.
- **Cause:** the balanced class weights. BENIGN outnumbers each attack class by about 110:1 to 500:1 in training, so the loss rewards over-predicting attacks. The tree models use the same weighting but split on hard thresholds; the MLP's smooth decision surface pushes many benign windows across.
- **Unstable training:** validation macro-F1 swings by 5–10 pp from epoch to epoch (0.53–0.77). Most of that is the precision of tiny classes. The early-stopping point is partly luck.
- **Bottom line:** as specified, the MLP is far below the tree models (−19 pp macro-F1) and raises about 12–20× more benign false alarms. On these tabular window features the MLP is the deep-learning baseline, not a candidate.

## Caveats
- **Early stopping chose the epoch on validation,** so these numbers are slightly optimistic. Task 3.5 uses the test split.
- **One seed.** Given the epoch-to-epoch swings, another seed could differ by several pp.
- **Possible improvements, not tried:** milder class weights (for example square-root), no weights with a tuned decision threshold, or a learning-rate schedule. Any of these deviates from Spec §3.5 and would need a spec update.
