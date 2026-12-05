"""Effect of the port-scan testbed run (reports/scan-testbed.md).

Per RoQ view, RF and XGBoost are retrained with the task 3.2 settings and features (reports/tuning.json) on the
training split, which now includes the scan run (train.windows). Both the task 3.2 models ("before",
models/<rf|xgb>_<view>.joblib) and the new ones ("after", saved as models/<rf|xgb>_<view>_scan.joblib) are
scored on the validation windows of tasks 3.1-3.3 (without the scan run); the scan run's own validation
windows are reported separately.

shortcut: "before" loads the task 3.2 model files, which task 3.5 (src/models/evaluate.py) replaces with models
trained on the scan run too; re-running this after 3.5 compares final against final. Retrain "before" without the
scan windows if it must be re-run.

Usage (repo root): python -m src.models.scan_compare     # writes reports/scan-compare.json
"""
import json

import joblib

from src.models.train import score, windows
from src.models.tune import fit_params, make


def main():
    with open("reports/tuning.json") as f:
        tuned = json.load(f)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df.split == "train"], df[df.split == "val"]
        scan = va.source.str.startswith("scan")
        old, new = va[~scan], va[scan]
        print(f"\n# {view}: train {len(tr):,} (scan PORTSCAN {((tr.source.str.startswith('scan')) & (tr.label == 'PORTSCAN')).sum()}), "
              f"val without scan {len(old):,}, scan val {len(new):,} ({(new.label == 'PORTSCAN').sum()} PORTSCAN)", flush=True)
        for name in ("RF", "XGB"):
            t = tuned[view]["tuned"][name]
            f = t["features"]
            before = joblib.load(f"models/{name.lower()}_{view}.joblib")["model"]
            est = make(name, t["balancing"]).set_params(**{"clf__" + k: v for k, v in t["params"].items()})
            val = None
            if name == "XGB":
                est.set_params(clf__early_stopping_rounds=20)
                val = (va[f], va["y"])
            est.fit(tr[f], tr["y"], **fit_params(name, t["balancing"], tr["y"], val))
            joblib.dump({"model": est.named_steps["clf"], "features": f}, f"models/{name.lower()}_{view}_scan.joblib")
            for tag, m in (("before", before), ("after", est)):
                s = score(old["y"], m.predict_proba(old[f]))
                r = s["per_class"].query("n > 0")["recall"].round(2).to_dict()
                line = f"  {name} {tag:6s} val (as before): macro-F1 {s['macro_f1']:.4f}, benign FPR {s['benign_fpr']:.4f}, recall {r}"
                if len(new):
                    s2 = score(new["y"], m.predict_proba(new[f]))
                    line += f" | scan val: PORTSCAN recall {s2['per_class'].loc['PORTSCAN', 'recall']:.2f}, benign FPR {s2['benign_fpr']:.4f}"
                print(line, flush=True)
                out[f"{view} {name} {tag}"] = {"macro_f1": round(s["macro_f1"], 4), "benign_fpr": round(s["benign_fpr"], 5),
                                                "recall": r}
    with open("reports/scan-compare.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
