"""Task 2.7: LYCOS-IDS2017 flow-level baseline and direction ablation (Methodology §2.4, Datasets Spec §2.2).

RF and XGBoost (same settings as the window baselines) on three feature sets:
- all:      the 75 LycoSTand flow features (no addresses, ports, protocol or timestamps);
- fwd:      forward-only: no bwd_* feature and none that uses packets of both directions;
- fwd_any:  every fwd_* column, including the MIXED ones (sensitivity check);
- inbound:  the fwd features, taken from the direction that reaches the protected LAN. "Forward" means
            from the initiator, which for 37% of benign flows is traffic LEAVING the LAN, so fwd is
            not what an inbound-only sensor sees.
Then RFE with an RF from 75 to 20-50 features. Labels are the rules of src/labels/flow_join.py and
splits are the CIC-IDS2017 window splits; a flow that starts and ends in different splits is dropped.

Usage (repo root): python -m src.models.flow_baseline      # prints the tables in reports/flow-baseline.md
"""
import glob
import json
import os
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import RFE

from src.datasets.build_windows import RAW
from src.datasets.splits import SPLITS, assign
from src.labels.flow_join import BENIGN, EXCLUDE, rule_label
from src.labels.window_labels import CLASSES
from src.models.train import fit, models, score

IDS = ["flow_id", "src_addr", "src_port", "dst_addr", "dst_port", "ip_prot", "timestamp", "label"]
FLOW_CLASSES = [c for c in CLASSES if c != "ROQ"]         # CIC-IDS2017 has no RoQ
# fwd_* columns that also use backward packets: the rate divides by the duration of the whole flow, the
# subflow count is shared by both directions, and bulk state may be reset by a backward packet.
MIXED = {"fwd_pkt_per_s", "fwd_subflow_bytes_mean", "fwd_subflow_pkt_mean",
         "fwd_bulk_bytes_mean", "fwd_bulk_pkt_mean", "fwd_bulk_rate_mean"}


def feature_sets(cols):
    feats = [c for c in cols if c not in IDS]
    fwd = [c for c in feats if c.startswith("fwd_")]
    strict = [c for c in fwd if c not in MIXED]
    return {"all": feats, "fwd": strict, "fwd_any": fwd, "inbound": ["in_" + c[4:] for c in strict]}


def flow_split(start_us, end_us, plan):
    """Split of each flow; "purge" if it does not start and end in the same one."""
    a, b = (assign(pd.DataFrame({"window_start": t // 1_000_000}), plan) for t in (start_us, end_us))
    return np.where(a == b, a, "purge")


def flows():
    with open(os.path.join(SPLITS, "cic.json")) as f:
        plans = json.load(f)["parts"]
    out = []
    for day, plan in plans.items():
        path = glob.glob(os.path.join(RAW, "lycos/lycos-ids2017/pcap_lycos", f"{day}-*.pcap_lycos.csv"))[0]
        d = pd.read_csv(path, skipinitialspace=True)
        key = d[["timestamp", "src_addr", "src_port", "dst_addr", "dst_port", "ip_prot"]]
        d["y_label"] = [rule_label(*k) or BENIGN for k in key.itertuples(index=False, name=None)]
        d["split"] = flow_split(d["timestamp"], d["timestamp"] + d["flow_duration"], plan)
        d["fwd_in"] = d["dst_addr"].str.startswith("192.168.10.")       # forward packets reach the protected LAN
        d = d[d["y_label"] != EXCLUDE]
        sets = feature_sets(d.columns.drop(["y_label", "split", "fwd_in"]))
        feats = sets["all"]
        d[feats] = d[feats].astype("float32")
        d = pd.concat([d, pd.DataFrame({c: d["fwd_" + c[3:]].where(d["fwd_in"], d["bwd_" + c[3:]])
                                        for c in sets["inbound"]})], axis=1)
        out.append(d[feats + sets["inbound"] + ["y_label", "split", "fwd_in", "timestamp", "dst_port"]])
    df = pd.concat(out, ignore_index=True)
    df["y"] = df["y_label"].map(FLOW_CLASSES.index)
    return df, feats


def rfe_order(tr, feats, seed=0):
    """Features, best first, from RFE (RF, one feature per step) on a capped sample of the training split."""
    s = tr.sample(frac=1, random_state=seed).groupby("y").head(20_000)
    rf = RandomForestClassifier(50, class_weight="balanced_subsample", n_jobs=-1, random_state=seed)
    r = RFE(rf, n_features_to_select=20, step=1).fit(s[feats], s["y"])
    return [f for _, f in sorted(zip(r.ranking_, feats))]


def run(name, model, tr, te, feats, tag):
    t = time.perf_counter()
    fit(model, tr[feats], tr["y"])
    P = model.predict_proba(te[feats])
    m = score(te["y"], P, FLOW_CLASSES)
    seen = (te["in_pkt_cnt"] > 0).to_numpy()        # flows with at least one packet an inbound sensor can see
    m["macro_f1_seen"] = score(te["y"][seen], P[seen], FLOW_CLASSES)["macro_f1"]
    rec = m["per_class"]["recall"].round(3).to_dict()
    print(f"{name:3s} {tag:8s} {len(feats):2d} features: macro-F1 {m['macro_f1']:.4f} (seen inbound {m['macro_f1_seen']:.4f}), benign FPR {m['benign_fpr']:.4f}, "
          f"accuracy {m['accuracy']:.4f}, recall {rec} ({time.perf_counter() - t:.0f} s)", flush=True)
    return m


def main():
    df, feats = flows()
    print(pd.crosstab(df["y_label"], df["split"], margins=True).to_string())
    print("share of flows whose forward direction reaches the LAN:", df.groupby("y_label")["fwd_in"].mean().round(3).to_dict())
    tr, te = df[df["split"] == "train"], df[df["split"] == "test"]
    sets = feature_sets(feats)
    for name in ("RF", "XGB"):
        for tag, fs in sets.items():
            f1 = []
            for seed in (0, 1, 2) if tag != "fwd_any" else (0,):
                m = run(name, models()[name].set_params(random_state=seed), tr, te, fs, tag)
                f1.append(m["macro_f1"])
                if seed == 0:
                    print(m["per_class"].round(3).to_string())
            print(f"=> {name} {tag}: mean macro-F1 {np.mean(f1):.4f}, range {min(f1):.4f}-{max(f1):.4f}", flush=True)
    order = rfe_order(tr, feats)
    print("\nRFE, best 20:", ", ".join(sorted(order[:20])))
    for k in (20, 30, 40, 50):
        run("RF", models()["RF"], tr, te, order[:k], "rfe")


if __name__ == "__main__":
    main()
