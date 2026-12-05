"""Task 3.2: tune DT, RF and XGBoost on the RFE subsets; compare SMOTE with class weights.

Per RoQ sensor view, on the training split, with the 5-fold blocked CV of task 3.1 (Methodology §7.2):
A. Balancing: each model with its baseline settings, three ways: class weights, SMOTE, none. SMOTE runs
   inside the training folds only (imblearn Pipeline). XGBoost is also run on k = 20 as well as the
   chosen subset (reports/rfe.md). The best CV macro-F1 picks each model's balancing (and XGBoost's k).
B. Tuning: RandomizedSearchCV over Datasets & Models Spec §3 with that balancing. XGBoost stops early on
   the validation split. The best settings are refit on the whole training split, scored on validation
   and saved to models/<model>_<view>.joblib. The test split is left for task 3.5.

Usage (repo root): python -m src.models.tune      # prints the tables of reports/tuning.md, writes reports/tuning.json
"""
import json
import os
import time

import joblib
import numpy as np
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline
from sklearn.model_selection import GroupKFold, RandomizedSearchCV, cross_val_score
from sklearn.utils.class_weight import compute_sample_weight

from src.models.rfe import blocks
from src.models.train import models, score, windows

STRATEGIES = ("weights", "smote", "none")
SMOTE_SHARE = 0.1          # SMOTE raises each attack class to 10% of the benign windows in the fold
SPACES = {
    "DT": {"max_depth": [8, 12, 16, 24, None], "min_samples_leaf": [1, 5, 20]},
    "RF": {"n_estimators": [50, 100, 200], "max_depth": [12, 20, None], "min_samples_leaf": [1, 5]},
    "XGB": {"n_estimators": [100, 200, 400], "max_depth": [3, 6, 8], "learning_rate": [0.05, 0.1, 0.2]},
}
N_ITER = {"DT": 15, "RF": 10, "XGB": 10}      # DT: the whole grid
CV = GroupKFold(5)


def smote_target(y):
    """Attack classes below SMOTE_SHARE of the benign count are raised to it; others are kept."""
    n = np.bincount(y)
    goal = int(SMOTE_SHARE * n[0])
    return {c: goal for c in range(1, len(n)) if 0 < n[c] < goal}


def make(name, strategy):
    """A Pipeline (optional SMOTE, then the model) and the fit params that apply the strategy."""
    clf = models()[name]
    if strategy != "weights" and name != "XGB":
        clf.set_params(class_weight=None)
    steps = [("smote", SMOTE(sampling_strategy=smote_target, random_state=0))] if strategy == "smote" else []
    return Pipeline(steps + [("clf", clf)])


def fit_params(name, strategy, y, val=None):
    p = {}
    if name == "XGB" and strategy == "weights":
        p["clf__sample_weight"] = compute_sample_weight("balanced", y)     # sliced per fold by sklearn
    if val is not None:
        p["clf__eval_set"] = [val]
        p["clf__verbose"] = False
    return p


def main():
    with open("reports/rfe-features.json") as f:
        rfe = json.load(f)
    os.makedirs("models", exist_ok=True)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        g = blocks(tr)
        sets = {"chosen": rfe[view]["features"], "k20": rfe[view]["order"][:20]}
        print(f"\n# {view}: chosen k = {len(sets['chosen'])}", flush=True)

        print("## A. Balancing (baseline settings, CV macro-F1 mean ± sd)")
        a = {}
        for name in ("DT", "RF", "XGB"):
            for fs in ("chosen", "k20") if name == "XGB" else ("chosen",):
                X = tr[sets[fs]]
                for st in STRATEGIES:
                    t = time.perf_counter()
                    s = cross_val_score(make(name, st), X, tr["y"], groups=g, cv=CV, scoring="f1_macro",
                                        params=fit_params(name, st, tr["y"]))
                    a[(name, fs, st)] = s.mean()
                    print(f"  {name:3s} {fs:6s} {st:7s} {s.mean():.4f} ± {s.std():.4f}  ({time.perf_counter() - t:.0f} s)", flush=True)

        print("## B. Tuning")
        res = {}
        for name in ("DT", "RF", "XGB"):
            fs, st = max(((f_, s_) for (n_, f_, s_) in a if n_ == name), key=lambda k: a[(name, *k)])
            feats = sets[fs]
            est = make(name, st)
            val = None
            if name == "XGB":
                est.set_params(clf__early_stopping_rounds=20)
                val = (va[feats], va["y"])
            space = {"clf__" + k: v for k, v in SPACES[name].items()}
            search = RandomizedSearchCV(est, space, n_iter=N_ITER[name], scoring="f1_macro", cv=CV, refit=True,
                                        random_state=0, n_jobs=-1 if name == "DT" else 1)
            t = time.perf_counter()
            search.fit(tr[feats], tr["y"], groups=g, **fit_params(name, st, tr["y"], val))
            best = {k[5:]: v for k, v in search.best_params_.items()}
            m = score(va["y"], search.predict_proba(va[feats]))
            rec = m["per_class"].query("n > 0")["recall"].round(2).to_dict()
            print(f"  {name}: {st}, k = {len(feats)}, best {best}: CV {search.best_score_:.4f} "
                  f"(baseline {a[(name, fs, st)]:.4f}); val macro-F1 {m['macro_f1']:.4f}, benign FPR {m['benign_fpr']:.4f}, "
                  f"recall {rec} ({time.perf_counter() - t:.0f} s)", flush=True)
            clf = search.best_estimator_.named_steps["clf"]
            if name == "XGB":
                print(f"     trees used after early stopping: {clf.best_iteration + 1}")
            joblib.dump({"model": clf, "features": feats}, f"models/{name.lower()}_{view}.joblib")
            res[name] = {"balancing": st, "features": feats, "params": best, "cv_macro_f1": round(search.best_score_, 4),
                         "cv_baseline": round(a[(name, fs, st)], 4), "val_macro_f1": round(m["macro_f1"], 4),
                         "val_benign_fpr": round(m["benign_fpr"], 5), "val_recall": rec}
        out[view] = {"balancing_cv": {" ".join(k): round(v, 4) for k, v in a.items()}, "tuned": res}
    with open("reports/tuning.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
