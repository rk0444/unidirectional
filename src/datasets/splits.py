"""Task 2.4: temporal train / val / test splits with purge gaps (Methodology §7.2).

Per capture day or trace:
- the usable timeline (first to last non-EXCLUDE window) is cut 70 / 10 / 20 (train / val / test);
- every attack period (windows of one attack tool merged across gaps < 10 min, at least MIN_PERIOD
  long; overlapping periods of different classes are joined) is cut 70 / 10 / 20 on its own timeline
  instead, so each attack tool is in train and test. Tools of one class can run minutes apart (Hulk and
  GoldenEye: 3 min), so a period also ends where the labelling rules start a new tool. Stray packets
  stretch a CIC period for minutes after the attack, so it is cut 70 / 10 / 20 up to the 95th percentile
  of its windows, and its test part runs on to the last one (nothing trains on an attack's tail);
- windows in the PURGE s after every change of split are "purge" and never used. PURGE is 60 s
  (spec); the short Slowloris traces use 10 s and MIN_PERIOD 60 s (see PARAMS);
- "holdout" windows (Slowloris MAN-IF; the RoQ hold-out configuration and the 10 s after each of
  its episodes, while its pulses are still in the ctx10 history) are test-only.
The plan (time intervals) is stored in data/splits/<source>.json; load() applies it.

Usage (repo root): python -m src.datasets.splits      # after build_windows, writes all plans
"""
import glob
import json
import os
from bisect import bisect_right

import numpy as np
import pandas as pd

from src.features.window_features import MEM_S
from src.labels.flow_join import EXCLUDE, RULES

WIN, SPLITS = "data/windows", "data/splits"
FRAC, MERGE_GAP = (0.7, 0.1, 0.2), 600
# source -> (purge s, min attack period s, end quantile). Slowloris traces last 8.5-13 min with 3.5-9 min attacks:
# a 60 s purge would leave them no val/test part. 10 s still covers the 10 s ctx10 history, the
# longest reach across windows. CIC's 300 s lets the 9-minute GoldenEye attack form a period.
PARAMS = {"cic": (60, 300, 0.95), "roq": (60, 600, 1), "roqedge": (60, 600, 1),
          "scan": (60, 600, 1), "scanedge": (60, 600, 1), "slowloris": (10, 60, 1)}
TOOL_STARTS = sorted(r[1] / 1e6 for r in RULES if r[0] != EXCLUDE)     # epoch s, one per CIC attack tool
NOT_ATTACK = {"BENIGN", "MIXED", "EXCLUDE"}
SLOW_HOLDOUT = "man_if"                 # Datasets Spec §2.3
ROQ_HOLDOUT = (4.0, 0.1)                # (T, ON), Datasets Spec §2.4


def cut(a, b):
    l1, l2 = round(a + FRAC[0] * (b - a)), round(a + (FRAC[0] + FRAC[1]) * (b - a))   # windows are whole seconds
    return [[a, l1, "train"], [l1, l2, "val"], [l2, b, "test"]]


def attack_periods(df, min_period=600, end_q=1):
    """(start, end for the 70/10/20 cut, end of the last window) of every attack period."""
    runs = []
    for cls in sorted(set(df["label"]) - NOT_ATTACK):        # per class: Hulk must not swallow Slowloris
        out, xs = [], np.unique(df.loc[df["label"] == cls, "window_start"].to_numpy())
        for x in xs:
            if out and x - out[-1][1] < MERGE_GAP and bisect_right(TOOL_STARTS, x) == bisect_right(TOOL_STARTS, out[-1][0]):
                out[-1][1] = x + 1
            else:
                out.append([x, x + 1])
        runs += [[a, np.floor(np.quantile(xs[(xs >= a) & (xs < b)], end_q)) + 1, b] for a, b in out if b - a >= min_period]
    joined = []
    for a, b, last in sorted(runs):                            # join overlaps across classes
        if joined and a < joined[-1][1]:
            joined[-1][1:] = max(joined[-1][1], b), max(joined[-1][2], last)
        else:
            joined.append([a, b, last])
    return joined


def overlay(iv, new):
    a, b = new[0][0], new[-1][1]
    out = [[x, min(y, a), s] for x, y, s in iv if x < a] + [[max(x, b), y, s] for x, y, s in iv if y > b]
    return sorted(out + new)


def plan(df, holdout=(), purge_s=60, min_period=600, end_q=1):
    use = df[df["label"] != "EXCLUDE"]                 # cut the usable timeline: Thursday afternoon is all EXCLUDE
    use = use if len(use) else df
    t0, t1 = float(use["window_start"].min()), float(use["window_start"].max()) + 1
    iv = cut(t0, t1)
    for a, b, last in attack_periods(df, min_period, end_q):
        new = cut(float(a), float(b))
        new[-1][1] = float(last)
        iv = overlay(iv, new)
    purge = [[x, x + purge_s] for (_, _, s0), (x, _, s1) in zip(iv, iv[1:]) if s0 != s1]
    return {"intervals": iv, "purge": purge, "holdout": [list(map(float, h)) for h in holdout]}


def assign(df, p):
    """Split name per window (holdout > purge > interval)."""
    t = df["window_start"].to_numpy(dtype=float)
    starts = [x for x, _, _ in p["intervals"]]
    split = np.array([p["intervals"][max(bisect_right(starts, x) - 1, 0)][2] for x in t], dtype=object)
    for a, b in p["purge"]:
        split[(t >= a) & (t < b)] = "purge"
    for a, b in p["holdout"]:
        split[(t >= a) & (t < b)] = "holdout"
    return split


def roq_holdout(df):
    hold = df[(df["T"] == ROQ_HOLDOUT[0]) & (df["ON"] == ROQ_HOLDOUT[1])]
    g = hold.groupby("episode")["window_start"]
    return [(a, b + 1 + MEM_S) for a, b in zip(g.min(), g.max())]


def parts(source):
    return {os.path.basename(f)[len(source) + 1:-8]: pd.read_parquet(f)
            for f in sorted(glob.glob(os.path.join(WIN, f"{source}_*.parquet")))}


def make(source):
    plans = {}
    for part, df in parts(source).items():
        hold = ()
        if source == "slowloris" and part == SLOW_HOLDOUT:
            hold = [(df["window_start"].min(), df["window_start"].max() + 1)]
        elif source in ("roq", "roqedge"):
            hold = roq_holdout(df)
        plans[part] = plan(df, hold, *PARAMS[source])
    with open(os.path.join(SPLITS, f"{source}.json"), "w") as f:
        json.dump({"frac": FRAC, "purge_s": PARAMS[source][0], "min_period_s": PARAMS[source][1],
                   "end_quantile": PARAMS[source][2],
                   "merge_gap_s": MERGE_GAP,
                   "parts": plans}, f, indent=1)
    return plans


def load(source):
    """All windows of a source with a 'split' column from data/splits/<source>.json."""
    with open(os.path.join(SPLITS, f"{source}.json")) as f:
        plans = json.load(f)["parts"]
    out = []
    for part, df in parts(source).items():
        df["split"] = assign(df, plans[part])
        out.append(df)
    return pd.concat(out, ignore_index=True)


if __name__ == "__main__":
    os.makedirs(SPLITS, exist_ok=True)
    for source in PARAMS:
        if not parts(source):
            continue
        make(source)
        df = load(source)
        print(f"\n## {source}\n")
        print(pd.crosstab(df["label"], df["split"], margins=True).to_string())
        for part, d in df.groupby("part"):
            for cls in sorted(set(d["label"]) - NOT_ATTACK):
                missing = {"train", "val", "test"} - set(d.loc[d["label"] == cls, "split"])
                if missing and part != SLOW_HOLDOUT:
                    print(f"  note: {part} {cls} has no windows in {sorted(missing)}")
