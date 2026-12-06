"""Task 2.4: labelled window datasets, one parquet per capture day or trace (Design Spec §3).

The same WindowAggregator as the live pipeline turns each PCAP into (window, destination) rows of
the 37 features; each row is labelled from its packets' labels with the §3.3 window rule.
MIXED and EXCLUDE rows are kept (with their label) so their counts can be reported; training
code filters them out.

Usage (repo root):
  python -m src.datasets.build_windows cic [Monday Tuesday ...]
  python -m src.datasets.build_windows slowloris [emulated lan man_if man_pal]
  python -m src.datasets.build_windows roq [roq roqedge]
  python -m src.datasets.build_windows scan [scan scanedge]
"""
import glob
import os
import sys
from collections import Counter, defaultdict

from src.capture.parser import parse
from src.capture.pcap_reader import iter_pcap
from src.features.window_features import FEATURES, WindowAggregator
from src.labels import flow_join, roq_labels, scan_labels, slowloris_labels
from src.labels.window_labels import window_label

RAW, OUT = "data/raw", "data/windows"
MTU = 1500
CIC_DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]


def resegment(p, mtu=MTU):
    """Split a TCP packet merged by NIC offloads (IP length > MTU) into the MTU-sized segments the
    wire carried: each repeats the IP+TCP headers, FIN and PSH stay on the last one, all share the
    timestamp. Other packets pass unchanged. Live capture runs with offloads off, so this only
    changes the offline datasets (CIC-IDS2017, man_pal); see reports/eda.md §4."""
    ts, src, dst, sport, dport, proto, ip_len, flags, payload_len = p
    hdr = ip_len - payload_len
    if proto != 6 or ip_len <= mtu or hdr >= mtu:
        return [p]
    mss = mtu - hdr
    n = -(-payload_len // mss)
    mid = (flags[0], flags[1], 0, flags[3], 0, flags[5])
    return [(ts, src, dst, sport, dport, proto, hdr + min(mss, payload_len - i * mss),
             flags if i == n - 1 else mid, min(mss, payload_len - i * mss)) for i in range(n)]


def windows(pcap, is_protected, label, episodes=None, t_min=None):
    """Yield one dict per emitted (window, destination): window_start, dst, FEATURES, label.

    label(p) gives a packet's class; it is called on counted packets only, in capture order.
    episodes (RoQ): windows overlapping an episode get its id, T and ON, and the in-episode rule.
    t_min: packets before it are skipped (RoQ setup period).
    """
    agg = WindowAggregator(is_protected)
    counts = defaultdict(Counter)

    def rows(out):
        for w, dst, vec in out:
            ep = episodes.overlap(w, w + 1) if episodes else None
            row = {"window_start": w, "dst": dst, **dict(zip(FEATURES, vec)),
                   "label": window_label(counts.pop((w, dst)), ep is not None)}
            if episodes:
                row.update(episode=int(ep["episode"]) if ep else -1,
                           T=float(ep["T"]) if ep else float("nan"),
                           ON=float(ep["ON"]) if ep else float("nan"))
            yield row

    for _, ts, buf, lt in iter_pcap(pcap):
        if t_min is not None and ts < t_min:
            continue
        p = parse(ts, buf, lt)
        if p is None:
            continue
        lab = None
        for q in resegment(p):
            yield from rows(agg.push(q))
            if q[2] in agg.states:              # counted (protected, not overflow)
                lab = lab or label(p)           # once per captured packet: labellers keep state
                counts[(agg.t0, q[2])][lab] += 1
    yield from rows(agg.flush())
    if agg.overflow:
        print(f"  overflow packets (> {agg.max_dsts} destinations): {agg.overflow:,}")


def save(rows, source, part):
    import pandas as pd                              # lazy: the edge runtime imports resegment, not pandas
    df = pd.DataFrame(rows)
    df.insert(0, "part", part)
    df.insert(0, "source", source)
    path = os.path.join(OUT, f"{source}_{part}.parquet")
    df.to_parquet(path, index=False)
    print(f"{path}: {len(df):,} windows", dict(Counter(df["label"])), flush=True)


def build_cic(day):
    pcap = glob.glob(os.path.join(RAW, "cicids2017", f"{day}-*orkingHours.pcap"))[0]
    index = flow_join.FlowIndex(os.path.join(RAW, "lycos/lycos-ids2017/pcap_lycos", f"{day}-WorkingHours.pcap_lycos.csv"))
    save(windows(pcap, flow_join.is_protected, lambda p: flow_join.label_packet(index, p)[0]), "cic", day)


def build_slowloris(name):
    victim, port, https, attackers = slowloris_labels.TRACES[name]
    pcap = os.path.join(RAW, "slowloris", f"{name}.pcap")
    lab = slowloris_labels.SlowlorisLabeller(pcap, victim, port, https, attackers)
    save(windows(pcap, lambda d: d == victim, lab.label), "slowloris", name)   # the victim is the protected host


# RoQ sensor views (reports/eda.md §3): roq = the victim's link, behind the bottleneck;
# roqedge = the router's link, in front of it. Same episodes, same labels.
ROQ_VIEWS = {"roq": "roq_*.pcap", "roqedge": "edge_*.pcap"}
ROQ_RUN = "run4"


def build_roq(view="roq"):
    d = os.path.join(RAW, "roq")
    eps = roq_labels.Episodes(d)
    pcap = sorted(glob.glob(os.path.join(d, ROQ_VIEWS[view])))[-1]
    save(windows(pcap, lambda x: x == roq_labels.VICTIM, roq_labels.packet_label, eps, eps.run_start), view, ROQ_RUN)


# Port-scan testbed run (Datasets & Models Spec §2.5), the same two sensor positions as RoQ.
SCAN_VIEWS = {"scan": "scan_*.pcap", "scanedge": "scanedge_*.pcap"}
SCAN_RUN = "run1"


def build_scan(view="scan"):
    d = os.path.join(RAW, "scan")
    pcap = sorted(glob.glob(os.path.join(d, SCAN_VIEWS[view])))[-1]
    save(windows(pcap, lambda x: x == scan_labels.VICTIM, scan_labels.packet_label, t_min=scan_labels.run_start(d)),
         view, SCAN_RUN)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    kind, names = sys.argv[1], sys.argv[2:]
    if kind == "cic":
        for day in names or CIC_DAYS:
            build_cic(day)
    elif kind == "slowloris":
        for name in names or list(slowloris_labels.TRACES):
            build_slowloris(name)
    elif kind == "roq":
        for view in names or list(ROQ_VIEWS):
            build_roq(view)
    elif kind == "scan":
        for view in names or list(SCAN_VIEWS):
            build_scan(view)
