"""Seed spread of the task 3.5 test results (reports/evaluation.md).

RF, XGBoost and FRE are retrained per RoQ view with seeds 0, 1 and 2 (model, SMOTE and k-means random states;
same settings and data as src/models/evaluate.py; nothing is saved) and scored on the same test and hold-out
sets. Seed 0 reproduces reports/evaluation.json.

Usage (repo root): python -m src.models.seeds      # writes reports/seeds.json
"""
import json

from src.models.evaluate import metrics, sets, train
from src.models.train import windows

SEEDS, MODELS = (0, 1, 2), ("RF", "XGB", "FRE")
KEYS = ("test", "test/without_scan", "holdout/slowloris_man_if", "holdout/roq")


def main():
    cfg = {}
    for k, path in (("tuning", "reports/tuning.json"), ("fre", "reports/fre.json"), ("rfe", "reports/rfe-features.json")):
        with open(path) as f:
            cfg[k] = json.load(f)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        subsets = {k: v for k, v in sets(df, view).items() if k in KEYS}
        out[view] = {}
        for name in MODELS:
            runs = []
            for seed in SEEDS:
                predict, _ = train(name, view, tr, va, cfg, seed=seed, save=False)
                runs.append({k: metrics(d["y"], predict(d)) for k, d in subsets.items()})
                r = runs[-1]
                print(f"  {view} {name} seed {seed}: test {r['test']['macro_f1']:.4f}, without scan "
                      f"{r['test/without_scan']['macro_f1']:.4f}, MAN-IF FPR {r['holdout/slowloris_man_if']['benign_fpr']:.4f}, "
                      f"RoQ hold-out recall {r['holdout/roq']['recall'].get('ROQ')}", flush=True)
            out[view][name] = runs
    with open("reports/seeds.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
