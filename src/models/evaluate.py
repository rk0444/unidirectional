"""Task 3.5: every model on the test splits (Methodology §7.3, window level; the buffer comes in Phase 4).

Per RoQ sensor view, every model is trained once on the final training split (CIC-IDS2017 + Slowloris + RoQ +
port-scan run) with the settings chosen in tasks 3.1-3.4, then scored once on:
- test: all sources together, without the port-scan run (comparable with reports/baselines.md), and per
  source (Methodology §7.4);
- holdout: Slowloris MAN-IF (cross-environment) and the RoQ hold-out configuration (T = 4 s, ON = 0.1 s).
Settings: DT / RF / XGBoost from reports/tuning.json (XGBoost stops early on validation), FRE from
reports/fre.json, MLP from Datasets & Models Spec §3.5. Models are saved under their spec names, replacing
the task 3.2-3.4 files: models/<dt|rf|xgb|fre>_<view>.joblib, models/mlp_<view>.pt.

Usage (repo root): python -m src.models.evaluate      # writes reports/evaluation.json
"""
import json
import time

import joblib
import numpy as np
from sklearn.metrics import confusion_matrix

from src.labels.window_labels import CLASSES
from src.models.fre import FREModel
from src.models.train import SCAN_VIEW, score, windows
from src.models.tune import fit_params, make

MODELS = ("DT", "RF", "XGB", "FRE", "MLP")


def train(name, view, tr, va, cfg, seed=0, save=True):
    """Fit one model with its chosen settings; returns (predict_proba(df), path saved to or None).
    seed sets every random state (model, SMOTE, k-means, MLP); 0 gives the saved models."""
    if name in ("DT", "RF", "XGB"):
        t = cfg["tuning"][view]["tuned"][name]
        f = t["features"]
        est = make(name, t["balancing"]).set_params(clf__random_state=seed, **{"clf__" + k: v for k, v in t["params"].items()})
        if "smote" in est.named_steps:
            est.set_params(smote__random_state=seed)
        val = None
        if name == "XGB":
            est.set_params(clf__early_stopping_rounds=20)
            val = (va[f], va["y"])
        est.fit(tr[f], tr["y"], **fit_params(name, t["balancing"], tr["y"], val))
        path = f"models/{name.lower()}_{view}.joblib" if save else None
        if save:
            joblib.dump({"model": est.named_steps["clf"], "features": f}, path)
        return (lambda d: est.predict_proba(d[f])), path
    if name == "FRE":
        r = cfg["fre"][view]
        m = FREModel(r["features"], r["rf_params"], "fre", alpha=r["alpha"], random_state=seed).fit(tr, tr["y"])
        path = f"models/fre_{view}.joblib" if save else None
        if save:
            joblib.dump(m, path)
        return m.predict_proba, path
    from src.models.mlp import MLP                   # PyTorch: dev image only
    m = MLP(cfg["rfe"][view]["features"], seed=seed).fit(tr, tr["y"], va, va["y"], log=lambda s: None)
    path = f"models/mlp_{view}.pt" if save else None
    if save:
        m.save(path)
    return m.predict_proba, path


def metrics(y, P):
    s = score(y, P)
    pc = s["per_class"].query("n > 0")
    return {"n": int(len(y)), "macro_f1": round(s["macro_f1"], 4), "benign_fpr": round(float(s["benign_fpr"]), 5),
            "pr_auc": None if np.isnan(s["pr_auc"]) else round(float(s["pr_auc"]), 4),
            "recall": pc["recall"].round(3).to_dict(), "precision": pc["precision"].round(3).to_dict(),
            "support": pc["n"].astype(int).to_dict()}


def sets(df, view):
    """The evaluation subsets of one view: name -> rows."""
    te, ho = df[df["split"] == "test"], df[df["split"] == "holdout"]
    out = {"test": te, "test/without_scan": te[te["source"] != SCAN_VIEW[view]]}   # comparable with reports/baselines.md
    for src in ("cic", "slowloris", view, SCAN_VIEW[view]):
        out[f"test/{src}"] = te[te["source"] == src]
    out["holdout/slowloris_man_if"] = ho[(ho["source"] == "slowloris") & (ho["part"] == "man_if")]
    out["holdout/roq"] = ho[ho["source"] == view]
    return out


def main():
    cfg = {}
    for k, path in (("tuning", "reports/tuning.json"), ("fre", "reports/fre.json"), ("rfe", "reports/rfe-features.json")):
        with open(path) as f:
            cfg[k] = json.load(f)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        subsets = sets(df, view)
        print(f"\n# {view}: train {len(tr):,}, val {len(va):,}, " + ", ".join(f"{k} {len(v):,}" for k, v in subsets.items()), flush=True)
        res = {}
        for name in MODELS:
            t = time.perf_counter()
            predict, path = train(name, view, tr, va, cfg)
            secs = time.perf_counter() - t
            r = {"model_file": path, "train_s": round(secs)}
            for k, d in subsets.items():
                P = predict(d)
                r[k] = metrics(d["y"], P)
                if k == "test":
                    r["confusion_test"] = confusion_matrix(d["y"], P.argmax(1), labels=range(len(CLASSES))).tolist()
                    roq = d[d["source"] == view]
                    hit = P[(d["source"] == view).to_numpy()].argmax(1) == CLASSES.index("ROQ")
                    r["roq_recall_by_T_ON"] = {f"T={a} ON={b}": round(float(hit[((roq["T"] == a) & (roq["ON"] == b) & (roq["y"] == 3)).to_numpy()].mean()), 3)
                                               for a, b in sorted(roq.loc[roq["y"] == 3, ["T", "ON"]].drop_duplicates().itertuples(index=False))}
            m, h1, h2 = r["test"], r["holdout/slowloris_man_if"], r["holdout/roq"]
            print(f"  {name:3s} ({secs:.0f} s) test macro-F1 {m['macro_f1']:.4f}, benign FPR {m['benign_fpr']:.4f}, "
                  f"PR-AUC {m['pr_auc']}, recall {m['recall']} | MAN-IF SLOW_HTTP recall {h1['recall'].get('SLOW_HTTP')}, "
                  f"FPR {h1['benign_fpr']:.4f} | RoQ hold-out ROQ recall {h2['recall'].get('ROQ')}, FPR {h2['benign_fpr']:.4f}", flush=True)
            res[name] = r
        out[view] = res
    out["classes"] = CLASSES
    with open("reports/evaluation.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
