"""Task 4.3: tune the decision-buffer thresholds on validation, then report incident metrics on test.

Per RoQ view and model (RF, XGBoost, FRE: the task 3.5 models in models/; and XGB+FRE, the decision model
of src/models/ensemble.py), window probabilities for every
validation, test and hold-out window (MIXED and EXCLUDE included) are replayed through the buffer
(src/engine/incidents.py). On validation the grid GRID is swept; the operating point is the one with clean
incident FPR <= TARGET_FPR and the lowest median delay (misses count as infinite), then the highest detection
rate, then the lowest FPR (none qualifying: the lowest FPR). That point, and the spec defaults for comparison,
are scored once on test and on the two hold-outs.

Usage (repo root): python -m src.engine.tune_buffer   # writes reports/incidents.json, reports/incidents/tradeoff_<view>.png
"""
import itertools
import json
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from src.datasets.splits import load  # noqa: E402
from src.engine.decision_buffer import K_HIGH, THETA_I, THETA_W  # noqa: E402
from src.engine.incidents import metrics, replay  # noqa: E402
from src.models.ensemble import MeanModel  # noqa: E402
from src.models.train import SCAN_VIEW  # noqa: E402

TARGET_FPR = 0.00085                    # Design Spec §6.1 (selection rule there too)
GRID = [dict(theta_w=w, theta_i=i, k_high=k) for w, i, k in
        itertools.product((0.3, 0.4, 0.5), (0.5, 0.6, 0.7, 0.8, 0.9), (1, 2, 3, 4, 5)) if w <= i]
DEFAULT = dict(theta_w=THETA_W, theta_i=THETA_I, k_high=K_HIGH)
MODELS = ("RF", "XGB", "FRE", "XGB+FRE")
OUT = "reports/incidents"


def all_windows(view):
    """Every validation, test and hold-out window of the view's sources, labelled or not."""
    df = pd.concat([load(s) for s in ("cic", "slowloris", view, SCAN_VIEW[view])], ignore_index=True)
    return df[df["split"].isin(["val", "test", "holdout"])].reset_index(drop=True)


def p_attack(name, view, df):
    if name == "XGB+FRE":
        return 1 - MeanModel.load(view).predict_proba(df)[:, 0]
    m = joblib.load(f"models/{name.lower()}_{view}.joblib")
    P = m.predict_proba(df) if name == "FRE" else m["model"].predict_proba(df[m["features"]])
    return 1 - P[:, 0]


def pick(rows):
    ok = [r for r in rows if r["m"]["incident_fpr_clean"] <= TARGET_FPR]
    if not ok:
        return min(rows, key=lambda r: r["m"]["incident_fpr_clean"])
    return min(ok, key=lambda r: (r["m"]["delay_p50"], -r["m"]["detection_rate"], r["m"]["incident_fpr_clean"]))


def short(m):
    return {k: (round(v, 6) if isinstance(v, float) else v) for k, v in m.items()}


def main():
    os.makedirs(OUT, exist_ok=True)
    out = {"grid": GRID, "default": DEFAULT, "target_fpr": TARGET_FPR}
    for view in ("roq", "roqedge"):
        df = all_windows(view)
        parts = {"val": df[df["split"] == "val"], "test": df[df["split"] == "test"],
                 "holdout/slowloris_man_if": df[(df["split"] == "holdout") & (df["source"] == "slowloris")],
                 "holdout/roq": df[(df["split"] == "holdout") & (df["source"] == view)]}
        fig, ax = plt.subplots(figsize=(7, 4.5))
        out[view] = {}
        for name in MODELS:
            p = {k: p_attack(name, view, d) for k, d in parts.items()}
            val = parts["val"]
            rows = [{"params": g, "m": metrics(val, replay(val, p["val"], **g))} for g in GRID]
            best = pick(rows)
            res = {"chosen": best["params"], "val_chosen": short(best["m"]),
                   "val_grid": [{"params": r["params"], **{k: r["m"][k] for k in ("incident_fpr_clean", "detection_rate", "delay_p50_detected")}} for r in rows]}
            for tag, g in (("chosen", best["params"]), ("default", DEFAULT)):
                for k in ("test", "holdout/slowloris_man_if", "holdout/roq"):
                    res[f"{k} {tag}"] = short(metrics(parts[k], replay(parts[k], p[k], **g)))
            out[view][name] = res
            t, d = res["test chosen"], res["test default"]
            print(f"# {view} {name}: chosen {best['params']} (val clean FPR {best['m']['incident_fpr_clean']:.5f}, "
                  f"detection {best['m']['detection_rate']:.2f}, delay p50 {best['m']['delay_p50']})\n"
                  f"   test chosen : clean FPR {t['incident_fpr_clean']:.5f} (all benign {t['incident_fpr']:.5f}), "
                  f"false/host-h {t['false_per_host_hour']:.2f}, detection {t['detected']}/{t['episodes']}, "
                  f"delay p50 {t['delay_p50_detected']} p95 {t['delay_p95_detected']}, blips {t['blips_detected']}/{t['blips']}, by class {t['by_class']}\n"
                  f"   test default: clean FPR {d['incident_fpr_clean']:.5f}, false/host-h {d['false_per_host_hour']:.2f}, "
                  f"detection {d['detected']}/{d['episodes']}, delay p50 {d['delay_p50_detected']}\n"
                  f"   MAN-IF chosen: clean FPR {res['holdout/slowloris_man_if chosen']['incident_fpr_clean']:.4f}, "
                  f"detection {res['holdout/slowloris_man_if chosen']['detected']}/{res['holdout/slowloris_man_if chosen']['episodes']} | "
                  f"RoQ hold-out chosen: detection {res['holdout/roq chosen']['detected']}/{res['holdout/roq chosen']['episodes']}, "
                  f"delay p50 {res['holdout/roq chosen']['delay_p50_detected']}\n"
                  f"   MAN-IF default: clean FPR {res['holdout/slowloris_man_if default']['incident_fpr_clean']:.4f}, "
                  f"detection {res['holdout/slowloris_man_if default']['detected']}/{res['holdout/slowloris_man_if default']['episodes']} | "
                  f"RoQ hold-out default: detection {res['holdout/roq default']['detected']}/{res['holdout/roq default']['episodes']}, "
                  f"delay p50 {res['holdout/roq default']['delay_p50_detected']}", flush=True)
            x = [r["m"]["delay_p50_detected"] for r in rows]
            y = [max(r["m"]["incident_fpr_clean"], 1e-6) * 100 for r in rows]
            ax.scatter(x, y, s=12, alpha=0.6, label=name)
            ax.scatter([best["m"]["delay_p50_detected"]], [max(best["m"]["incident_fpr_clean"], 1e-6) * 100], s=90,
                       marker="*", edgecolors="k")
        ax.axhline(TARGET_FPR * 100, ls="--", c="grey", lw=1)
        ax.set(yscale="log", xlabel="median detection delay, detected episodes (s)", ylabel="incident FPR, clean benign windows (%)",
               title=f"Buffer thresholds on validation, view {view} (star: chosen; dashed: 0.085% target)")
        ax.legend()
        fig.tight_layout()
        fig.savefig(f"{OUT}/tradeoff_{view}.png", dpi=100)
        plt.close(fig)
    with open("reports/incidents.json", "w") as f:
        json.dump(out, f, indent=1, default=float)


if __name__ == "__main__":
    main()
