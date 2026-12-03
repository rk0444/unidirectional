"""Task 2.5: EDA on the window datasets (training split only, so val/test stay unseen).

1. Per-class feature distributions -> reports/eda/dist_<source>.png
2. Design Spec §3.2 expected signatures, each tested as a single-feature ROC AUC of the attack
   class against BENIGN windows of the same source and destination (all attacks hit one victim,
   so this compares like with like). Verdict: AUC >= 0.7 in the expected direction = confirmed,
   0.55-0.7 = weak, otherwise rejected.
3. Dataset-identity check (Methodology §7.4): a random forest predicts the source of BENIGN windows.
4. Offload artefacts: share of windows with bin_vlarge > 0 per part and class.

Usage (repo root): python -m src.datasets.eda      # prints the tables in reports/eda.md
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import classification_report, f1_score, roc_auc_score  # noqa: E402

from src.datasets.splits import load  # noqa: E402
from src.features.window_features import FEATURES  # noqa: E402

OUT = "reports/eda"
CLASSES = ["BENIGN", "VOLUMETRIC_DOS", "SLOW_HTTP", "ROQ", "PORTSCAN", "BRUTE_FORCE"]

# (class, feature, expected direction vs benign, note). ">" = higher than benign.
SIGNATURES = [
    ("SLOW_HTTP", "pkt_count", "<", "low-moderate volume"),
    ("SLOW_HTTP", "distinct_dst_ports", "<", "one service port"),
    ("SLOW_HTTP", "distinct_src_ports", ">", "many parallel connections"),
    ("SLOW_HTTP", "h_5tuple_norm", ">", ""),
    ("SLOW_HTTP", "small_psh_ratio", ">", "keep-alive headers"),
    ("SLOW_HTTP", "len_var", "<", ""),
    ("SLOW_HTTP", "iat_cv", "<", "iat_std_ms / iat_mean_ms"),
    ("ROQ", "subbin_cv", ">", ""),
    ("ROQ", "subbin_peak_ratio", ">", ""),
    ("ROQ", "ctx5_subbin_cv", ">", "pulses across windows"),
    ("ROQ", "ctx5_peak_ratio", ">", ""),
    ("ROQ", "len_var", ">", "mixed sizes"),
    ("VOLUMETRIC_DOS", "pkt_count", ">", ""),
    ("VOLUMETRIC_DOS", "syn_only_ratio", ">", "SYN floods only"),
    ("VOLUMETRIC_DOS", "distinct_src_ips", ">", "distributed sources"),
    ("PORTSCAN", "distinct_dst_ports", ">", ""),
    ("PORTSCAN", "h_dstport_norm", ">", ""),
    ("PORTSCAN", "syn_only_ratio", ">", ""),
    ("PORTSCAN", "small_frac", ">", "bin_small / pkt_count"),
    ("BRUTE_FORCE", "distinct_dst_ports", "<", "one port (21/22)"),
    ("BRUTE_FORCE", "distinct_src_ports", ">", "many short connections"),
    ("BRUTE_FORCE", "len_var", "<", "repetitive sizes"),
]


def all_windows():
    df = pd.concat([load(s) for s in ("cic", "slowloris", "roq", "roqedge")], ignore_index=True)
    df["iat_cv"] = np.where(df["iat_mean_ms"] > 0, df["iat_std_ms"] / df["iat_mean_ms"].where(df["iat_mean_ms"] > 0), 0.0)
    df["small_frac"] = df["bin_small"] / df["pkt_count"]
    return df


def auc(att, ben, direction):
    y = np.r_[np.ones(len(att)), np.zeros(len(ben))]
    a = roc_auc_score(y, np.r_[att, ben])
    return a if direction == ">" else 1 - a


def verdict(a):
    return "confirmed" if a >= 0.7 else "weak" if a >= 0.55 else "rejected"


def signatures(tr):
    rows = []
    for cls, feat, d, note in SIGNATURES:
        for src, g in tr[tr["label"] == cls].groupby("source"):
            ben = tr[(tr["source"] == src) & (tr["label"] == "BENIGN") & tr["dst"].isin(g["dst"].unique())]
            a = auc(g[feat].to_numpy(), ben[feat].to_numpy(), d)
            rows.append({"class": cls, "source": src, "feature": feat, "expected": d,
                         "attack_median": g[feat].median(), "benign_median": ben[feat].median(),
                         "auc": round(a, 3), "verdict": verdict(a), "note": note,
                         "n_attack": len(g), "n_benign": len(ben)})
    return pd.DataFrame(rows)


def best_features(tr, k=6):
    """Exploratory: the k features that best separate each class from same-source, same-victim benign."""
    out = {}
    for (cls, src), g in tr[tr["label"] != "BENIGN"].groupby(["label", "source"]):
        ben = tr[(tr["source"] == src) & (tr["label"] == "BENIGN") & tr["dst"].isin(g["dst"].unique())]
        a = pd.Series({f: auc(g[f].to_numpy(), ben[f].to_numpy(), ">") for f in FEATURES})
        top = (a - 0.5).abs().sort_values(ascending=False).head(k).index
        out[f"{cls} ({src})"] = ", ".join(f"{f} {'>' if a[f] > 0.5 else '<'} {max(a[f], 1 - a[f]):.2f}" for f in top)
    return pd.Series(out)


def roq_by_config(tr, feats=("subbin_cv", "subbin_peak_ratio", "ctx5_subbin_cv", "pkt_count", "distinct_dst_ports")):
    """Per sensor view (roq = victim, roqedge = in front of the bottleneck) and (T, ON)."""
    rows = []
    for (src, T, on), g in tr[tr["label"] == "ROQ"].groupby(["source", "T", "ON"]):
        ben = tr[(tr["source"] == src) & (tr["label"] == "BENIGN")]
        rows.append({"view": src, "T": T, "ON": on, "n": len(g),
                     **{f: round(auc(g[f].to_numpy(), ben[f].to_numpy(), ">"), 3) for f in feats}})
    return pd.DataFrame(rows)


def roq_active_frac(tr):
    """Spec: for period <= 1 s, subbin_active_frac ~ ON / T."""
    r = tr[(tr["label"] == "ROQ") & (tr["T"] == 1.0)]
    return r.groupby(["source", "ON"])["subbin_active_frac"].median()


def identity(df):
    """Predict the source dataset of BENIGN windows; train on train, score on test + holdout."""
    b = df[(df["label"] == "BENIGN") & (df["source"] != "roqedge")].assign(who=lambda d: d["source"])   # one view per dataset
    tr = b[b["split"] == "train"]
    tr = tr.sample(frac=1, random_state=0).groupby("who").head(20_000)       # cap CIC's 387k windows
    te = b[b["split"].isin(["test", "holdout"])]
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=0)
    rf.fit(tr[FEATURES], tr["who"])
    pred = rf.predict(te[FEATURES])
    imp = pd.Series(rf.feature_importances_, FEATURES).sort_values(ascending=False)
    return (f1_score(te["who"], pred, average="macro"), classification_report(te["who"], pred, digits=3),
            imp.head(8), tr["who"].value_counts(), te["who"].value_counts())


def offloads(df):
    d = df[df["label"].isin(CLASSES)].assign(vlarge=df["bin_vlarge"] > 0)
    t = d.groupby(["source", "part", "label"])["vlarge"].agg(["mean", "sum", "size"])
    t["mean"] = (100 * t["mean"]).round(1)
    return t.rename(columns={"mean": "% windows", "sum": "windows", "size": "of"})


def plot(tr):
    os.makedirs(OUT, exist_ok=True)
    for src, g in tr.groupby("source"):
        cls = [c for c in CLASSES if c in set(g["label"])]
        fig, axes = plt.subplots(6, 6, figsize=(22, 20))
        for ax, f in zip(axes.flat, FEATURES):
            data = [np.log10(1 + np.abs(g.loc[g["label"] == c, f].to_numpy())) for c in cls]
            ax.boxplot(data, showfliers=False)
            ax.set_xticks(range(1, len(cls) + 1), [c[:6] for c in cls], fontsize=7)
            ax.set_title(f, fontsize=9)
        for ax in axes.flat[len(FEATURES):]:
            ax.axis("off")
        fig.suptitle(f"{src}: per-class feature distributions, train split, log10(1 + |x|), no outliers")
        fig.tight_layout(rect=(0, 0, 1, 0.97))
        fig.savefig(f"{OUT}/dist_{src}.png", dpi=80)
        plt.close(fig)


if __name__ == "__main__":
    pd.set_option("display.width", 200)
    df = all_windows()
    tr = df[(df["split"] == "train") & df["label"].isin(CLASSES)]
    plot(tr)
    s = signatures(tr)
    print(s.drop(columns="note").to_string(index=False))
    print("\nBest single features (AUC vs benign):")
    for k, v in best_features(tr).items():
        print(f"  {k}: {v}")
    print("\nROQ per config, AUC '>' vs benign:\n" + roq_by_config(tr).to_string(index=False))
    print("\nROQ T=1 s, median subbin_active_frac by ON:\n", roq_active_frac(tr).to_string())
    f1, rep, imp, ntr, nte = identity(df)
    print(f"\nIdentity macro-F1 {f1:.3f}\ntrain n:\n{ntr.to_string()}\ntest n:\n{nte.to_string()}\n{rep}\n{imp.to_string()}")
    print("\nbin_vlarge > 0:\n", offloads(df).to_string())
