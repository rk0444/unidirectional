"""Task 3.1: RFECV over the 37 window features (Methodology §5.1).

Per RoQ sensor view, on the training split only:
- RFECV with an RF, one feature removed per step from 37 down to 5, scored on macro-F1 with 5-fold
  GroupKFold on contiguous 5-minute blocks (Methodology §7.2): the curve of macro-F1 against k;
- RFE to 5 on the whole training split for the elimination order, so every k has its subset;
- the chosen k: the smallest of K whose CV macro-F1 is within 1 pp of all 37 (the RFE target),
  else the curve's best k. RF and XGBoost are then scored on the validation split for each k in K.
The RFE forest samples 20% of the windows per tree (about 3x faster); the models of task 3.2 do not.

Usage (repo root): python -m src.models.rfe      # writes reports/rfe-features.json and reports/rfe/curve_<view>.png
"""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.feature_selection import RFE, RFECV  # noqa: E402
from sklearn.model_selection import GroupKFold  # noqa: E402

from src.features.window_features import FEATURES  # noqa: E402
from src.models.train import fit, models, score, windows  # noqa: E402

K, MIN_K, BLOCK_S, TOL = (8, 12, 16, 20), 5, 300, 0.01
OUT = "reports/rfe"


def blocks(df):
    """Group id of each window: its source, day or trace, and 5-minute block."""
    return df["source"] + "/" + df["part"] + "/" + (df["window_start"] // BLOCK_S).astype(int).astype(str)


def choose(curve, ks=K, tol=TOL):
    """curve: {k: CV macro-F1}. Smallest k in ks within tol of the score with every feature, else the best k."""
    ok = [k for k in sorted(ks) if curve[k] >= curve[max(curve)] - tol]
    return ok[0] if ok else max(curve, key=curve.get)


def rf():
    return RandomForestClassifier(100, class_weight="balanced_subsample", max_samples=0.2, n_jobs=-1, random_state=0)


def main():
    os.makedirs(OUT, exist_ok=True)
    result = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        cv = RFECV(rf(), step=1, min_features_to_select=MIN_K, cv=GroupKFold(5), scoring="f1_macro")
        cv.fit(tr[FEATURES], tr["y"], groups=blocks(tr))
        ks = cv.cv_results_["n_features"]
        curve = dict(zip(ks.tolist(), cv.cv_results_["mean_test_score"].tolist()))
        sd = dict(zip(ks.tolist(), cv.cv_results_["std_test_score"].tolist()))
        order = RFE(rf(), n_features_to_select=1, step=1).fit(tr[FEATURES], tr["y"])
        order = [f for _, f in sorted(zip(order.ranking_, FEATURES))]           # best first
        k = choose(curve)
        print(f"\n# {view}: CV macro-F1 by k (mean ± sd over 5 folds)")
        for n in sorted(curve):
            print(f"  k={n:2d}: {curve[n]:.4f} ± {sd[n]:.4f}" + ("  <- chosen" if n == k else ""))
        print("elimination order, best first:", ", ".join(order))
        print("validation macro-F1 (seed 0):")
        val = {}
        for n in (*K, len(FEATURES)):
            row = {}
            for name in ("RF", "XGB"):
                m = fit(models()[name], tr[order[:n]], tr["y"])
                s = score(va["y"], m.predict_proba(va[order[:n]]))
                row[name] = round(s["macro_f1"], 4)
                row[name + "_recall"] = s["per_class"].query("n > 0")["recall"].round(2).to_dict()
            val[n] = row
            print(f"  k={n:2d}: RF {row['RF']:.4f}  XGB {row['XGB']:.4f}  XGB recall {row['XGB_recall']}", flush=True)
        result[view] = {"chosen_k": k, "features": order[:k], "order": order,
                        "cv_macro_f1": {n: round(v, 4) for n, v in curve.items()}, "val": val}
        fig, ax = plt.subplots(figsize=(7, 4))
        x = np.array(sorted(curve))
        ax.errorbar(x, [curve[n] for n in x], yerr=[sd[n] for n in x], marker="o", ms=3, capsize=2)
        ax.axvline(k, ls="--", c="grey")
        ax.set(xlabel="features kept (k)", ylabel="CV macro-F1 (5 blocked folds)",
               title=f"RFECV, RF, training split, RoQ view {view}: chosen k = {k}")
        fig.tight_layout()
        fig.savefig(f"{OUT}/curve_{view}.png", dpi=100)
        plt.close(fig)
    with open("reports/rfe-features.json", "w") as f:
        json.dump(result, f, indent=1)


if __name__ == "__main__":
    main()
