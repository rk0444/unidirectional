"""Task 4.3: replay window probabilities through the decision buffer; incident-level metrics (Methodology §7.3).

Definitions (recorded in Design Spec §6.1, "Incident-level measurement"):
- Replay: per capture (source, part) and split, every window of that split in time order, including MIXED
  and EXCLUDE windows (the live sensor sees them too), goes through one BufferBank. Metrics count labelled
  windows only. P_attack = 1 - P(BENIGN); s_fuzzy only drives warnings, so it is 0 here.
- Incident FPR: share of BENIGN windows whose destination is in INCIDENT. Every incident lingers about 4 s
  after its attack (the clear-down hysteresis), so the target is checked on the FPR of BENIGN windows with no
  attack or MIXED window of the same destination in the TAIL s before them ("clean"); both are reported.
- Attack episode: the attack windows of one class and destination, with at least MIN_EP attack windows,
  merged across gaps of at most EP_GAP s (testbed traces, whose logged episodes are 20-30 s apart) or, for
  CIC-IDS2017, across gaps < MERGE_GAP within one attack-tool run (the splits' attack-period rule): CIC
  attacks pause for 11-40 s and leave stray packets, which a 10 s merge cuts into fragments. The 10 s
  fragment count is reported too ("fragments"). Shorter runs ("blips", mostly stray seconds at the edges of CIC-IDS2017
  attacks) cannot raise an incident under the spec's 3-of-5 persistence and are counted separately.
  Detected if the destination is in INCIDENT at any window from its start to LATE s after its end.
  Delay = end of the first INCIDENT window - episode start (whole seconds; at least 1).
- False incident: a run of INCIDENT windows of one destination with no attack or MIXED window of that
  destination from TAIL s before the run to its end (a run just after an attack is its tail, not false).
  Per host-hour: false incidents / (BENIGN windows / 3600).
"""
from collections import defaultdict

import numpy as np
import pandas as pd

from src.datasets.splits import MERGE_GAP, TOOL_STARTS
from src.engine.decision_buffer import INCIDENT, BufferBank

EP_GAP, LATE, TAIL, MIN_EP = 10, 5, 10, 3
NOT_ATTACK = {"BENIGN", "MIXED", "EXCLUDE"}


def replay(df, p, **params):
    """df: windows (source, part, split, dst, window_start); p: P_attack per row. Returns the state per row."""
    state = np.empty(len(df), dtype=object)
    order = df.assign(_p=p, _i=np.arange(len(df))).sort_values("window_start", kind="stable")
    for _, g in order.groupby(["source", "part", "split"], sort=False):
        bank = BufferBank(**params)
        t, d, q, i = (g[c].to_numpy() for c in ("window_start", "dst", "_p", "_i"))
        cut = np.r_[0, np.flatnonzero(np.diff(t)) + 1, len(t)]
        for a, b in zip(cut[:-1], cut[1:]):                   # one second at a time
            out = bank.step(t[a], {x: (y, 0.0) for x, y in zip(d[a:b], q[a:b])})
            state[i[a:b]] = [out[x][0] for x in d[a:b]]
    return state


def episodes(df, per_run=True):
    """One row per attack episode: source, part, split, dst, label, start, end (last window start).
    per_run: a CIC episode is one attack-tool run (the splits' attack-period rule); else EP_GAP everywhere."""
    att = df[~df["label"].isin(NOT_ATTACK)]
    rows = []
    for key, g in att.groupby(["source", "part", "split", "dst", "label"]):
        t = np.sort(g["window_start"].to_numpy())
        if per_run and key[0] == "cic":
            tool = np.searchsorted(TOOL_STARTS, t, side="right")
            new = (np.diff(t) >= MERGE_GAP) | (np.diff(tool) != 0)
        else:
            new = np.diff(t) > EP_GAP
        cut = np.r_[0, np.flatnonzero(new) + 1, len(t)]
        rows += [(*key, t[a], t[b - 1], b - a) for a, b in zip(cut[:-1], cut[1:])]
    return pd.DataFrame(rows, columns=["source", "part", "split", "dst", "label", "start", "end", "windows"])


def metrics(df, state):
    """Incident-level metrics of one replay."""
    inc = state == INCIDENT
    benign = (df["label"] == "BENIGN").to_numpy()
    times = defaultdict(list)                  # (source, part, split, dst) -> incident window starts
    for k, t in zip(map(tuple, df.loc[inc, ["source", "part", "split", "dst"]].to_numpy()), df.loc[inc, "window_start"]):
        times[k].append(t)
    def delays(ep):
        out = []
        for r in ep.itertuples(index=False):
            t = np.asarray(times.get((r.source, r.part, r.split, r.dst), []))
            hit = t[(t >= r.start) & (t <= r.end + LATE)]
            out.append(hit.min() + 1 - r.start if len(hit) else np.inf)
        return ep.assign(delay=out)
    ep = delays(episodes(df))
    blips, ep = ep[ep["windows"] < MIN_EP], ep[ep["windows"] >= MIN_EP]
    frag = delays(episodes(df, per_run=False))
    frag = frag[frag["windows"] >= MIN_EP]
    attack = defaultdict(list)                 # attack or MIXED window starts per destination
    for k, t in zip(map(tuple, df.loc[df["label"] != "BENIGN", ["source", "part", "split", "dst"]].to_numpy()),
                    df.loc[df["label"] != "BENIGN", "window_start"]):
        attack[k].append(t)
    tail = np.zeros(len(df), bool)              # BENIGN windows within TAIL s after an attack/MIXED window
    for k, idx in df.groupby(["source", "part", "split", "dst"]).indices.items():
        a = np.sort(attack.get(k, []))
        if len(a):
            t = df["window_start"].to_numpy()[idx]
            j = np.searchsorted(a, t, side="right") - 1                 # last attack window at or before t
            tail[idx] = (j >= 0) & (t - a[np.maximum(j, 0)] <= TAIL)
    clean = benign & ~tail
    false = 0
    for k, t in times.items():
        t, a = np.sort(t), np.sort(attack.get(k, []))
        for run in np.split(t, np.flatnonzero(np.diff(t) > 1) + 1):
            lo, hi = run[0] - TAIL, run[-1]
            if not ((a >= lo) & (a <= hi)).any():
                false += 1
    d = ep["delay"].to_numpy()
    found = d[np.isfinite(d)]
    host_h = benign.sum() / 3600
    return {"incident_fpr": float(inc[benign].mean()) if benign.any() else float("nan"),
            "incident_fpr_clean": float(inc[clean].mean()) if clean.any() else float("nan"),
            "false_incidents": false, "false_per_host_hour": false / host_h if host_h else float("nan"),
            "episodes": len(ep), "detected": int(len(found)),
            "blips": len(blips), "blips_detected": int(np.isfinite(blips["delay"]).sum()),
            "fragments": len(frag), "fragments_detected": int(np.isfinite(frag["delay"]).sum()),
            "detection_rate": len(found) / len(ep) if len(ep) else float("nan"),
            "delay_p50": float(np.median(d)) if len(d) else float("nan"),         # misses count as infinite
            "delay_p50_detected": float(np.median(found)) if len(found) else float("nan"),
            "delay_p95_detected": float(np.percentile(found, 95)) if len(found) else float("nan"),
            "by_class": ep.assign(hit=np.isfinite(d)).groupby("label")["hit"].agg(["sum", "count"]).astype(int).to_dict("index")}
