"""Task 2.6: DT, RF and XGBoost baselines on all 37 window features.

Fixed settings come from Datasets & Models Spec §3; the parameters task 3.2 tunes stay at library
defaults. Class weights are computed on the training split only. MIXED, EXCLUDE and purge windows
are never used, and val is left for tuning. Each model is trained once per RoQ sensor view
(roq = victim, roqedge = in front of the bottleneck), together with CIC-IDS2017 and Slowloris.

Usage (repo root): python -m src.models.train      # prints the tables in reports/baselines.md
"""
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from src.datasets.splits import load
from src.features.window_features import FEATURES
from src.labels.window_labels import CLASSES


def models():
    return {
        "DT": DecisionTreeClassifier(class_weight="balanced", random_state=0),
        "RF": RandomForestClassifier(class_weight="balanced_subsample", n_jobs=-1, random_state=0),
        "XGB": XGBClassifier(tree_method="hist", objective="multi:softprob", subsample=0.8,
                             colsample_bytree=0.8, n_jobs=-1, random_state=0),
    }


SCAN_VIEW = {"roq": "scan", "roqedge": "scanedge"}     # the port-scan run seen from the same sensor position


def windows(view):
    df = pd.concat([load(s) for s in ("cic", "slowloris", view, SCAN_VIEW[view])], ignore_index=True)
    df = df[df["label"].isin(CLASSES)].reset_index(drop=True)
    df["y"] = df["label"].map(CLASSES.index)
    return df


def fit(model, X, y):
    w = compute_sample_weight("balanced", y) if isinstance(model, XGBClassifier) else None
    return model.fit(X, y, sample_weight=w)


def score(y, proba, classes=CLASSES):
    """Window-level metrics (Methodology §7.3). Macro-F1 covers the classes present in y."""
    y, pred = np.asarray(y), proba.argmax(axis=1)
    present = np.unique(y)
    p, r, f, n = precision_recall_fscore_support(y, pred, labels=range(len(classes)), zero_division=0)
    return {"macro_f1": f1_score(y, pred, labels=present, average="macro", zero_division=0),
            "accuracy": (y == pred).mean(),
            "benign_fpr": (pred[y == 0] != 0).mean() if (y == 0).any() else np.nan,
            "pr_auc": average_precision_score(y != 0, 1 - proba[:, 0]) if len(np.unique(y != 0)) == 2 else np.nan,
            "per_class": pd.DataFrame({"precision": p, "recall": r, "f1": f, "n": n}, index=classes)}


def main():
    pd.set_option("display.width", 200)
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, te, ho = (df[df["split"] == s] for s in ("train", "test", "holdout"))
        print(f"\n# View {view}: train {len(tr):,}, test {len(te):,}, holdout {len(ho):,}")
        for name, model in models().items():
            t = time.perf_counter()
            fit(model, tr[FEATURES], tr["y"])
            secs = time.perf_counter() - t
            P = model.predict_proba(te[FEATURES])
            m = score(te["y"], P)
            print(f"\n## {name} ({view}), fit {secs:.0f} s: macro-F1 {m['macro_f1']:.3f}, benign FPR "
                  f"{m['benign_fpr']:.4f}, PR-AUC {m['pr_auc']:.3f}, accuracy {m['accuracy']:.4f}")
            print(m["per_class"].round(3).to_string())
            print("confusion (rows = true):\n" + pd.DataFrame(
                confusion_matrix(te["y"], P.argmax(axis=1), labels=range(len(CLASSES))), CLASSES, CLASSES).to_string())
            for src in te["source"].unique():
                k = (te["source"] == src).to_numpy()
                s = score(te["y"][k], P[k])
                rec = s["per_class"].query("n > 0")["recall"].round(3).to_dict()
                print(f"  test {src}: macro-F1 {s['macro_f1']:.3f}, benign FPR {s['benign_fpr']:.4f}, recall {rec}")
            pred = model.predict_proba(ho[FEATURES]).argmax(axis=1)
            for (src, lab), i in ho.groupby(["source", "label"]).indices.items():
                print(f"  holdout {src} {lab}: recall {(pred[i] == CLASSES.index(lab)).mean():.3f} (n={len(i)})")
            r = te.assign(ok=P.argmax(axis=1) == te["y"])[lambda d: d["label"] == "ROQ"]
            print("  ROQ test recall by (T, ON):", r.groupby(["T", "ON"])["ok"].mean().round(3).to_dict())


if __name__ == "__main__":
    main()
