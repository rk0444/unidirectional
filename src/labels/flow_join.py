"""Task 2.1: ground-truth label for every inbound packet (Design Spec §3.3).

1. Preferred: the LYCOS-IDS2017 flow with the same 5-tuple (either orientation)
   whose [start, start + duration] contains the packet's timestamp, or which ended
   at most 1 s before it with no newer flow of that 5-tuple started ("flow_tail").
2. Fallback: the attacker-IP / time-range rules, applied to the packet itself.

LYCOS ships its flows unlabelled; its labelling.py labels them with the rules in
RULES below (ported in the same order, last match wins), so flows and the
fallback use one rule set. The first rule is ours: LYCOS calls attacker traffic to
the victim benign when it falls outside an attack's times, port or protocol.
Times are epoch microseconds (UTC).

Usage: python -m src.labels.flow_join <day.pcap> <day.pcap_lycos.csv> <spot_check.csv>
"""
import bisect
import csv
import random
import sys
from collections import Counter
from datetime import datetime, timezone

from src.capture.parser import parse
from src.capture.pcap_reader import iter_pcap

BENIGN = "BENIGN"
EXCLUDE = "EXCLUDE"   # out-of-scope attacks and flows LYCOS drops; not usable as BENIGN
ATT, VIC = "172.16.0.1", "192.168.10.50"   # attacker as seen inside the NAT, main victim
FRI = 1499385600000000                      # Fri 7 Jul 2017 00:00 UTC (LYCOS applies its Friday drops only there)
TAIL_US = 1_000_000                         # teardown packets up to 1 s after a flow's end still belong to it

# (class, t0_us, t1_us, src, sport, dst, dport, proto); None = any. Comment = LYCOS label.
RULES = [
    (EXCLUDE, None, None, ATT, None, VIC, None, None),   # attack leftovers: on Monday, with no attacks, ATT never contacts VIC
    ("BRUTE_FORCE", 1499170620000000, 1499175000000000, ATT, None, VIC, None, None),   # ftp_patator
    ("BRUTE_FORCE", 1499188140000000, 1499191860000000, ATT, None, VIC, None, None),   # ssh_patator
    (EXCLUDE, None, None, ATT, 45022, "192.168.10.51", 444, None),                      # heartbleed
    ("SLOW_HTTP", 1499256060000000, 1499260260000000, ATT, None, VIC, 80, None),       # dos_slowloris
    ("SLOW_HTTP", 1499275440000000, 1499275500000000, ATT, None, VIC, 80, None),       # dos_slowloris
    ("SLOW_HTTP", 1499260500000000, 1499261820000000, ATT, None, VIC, 80, None),       # dos_slowhttptest
    ("VOLUMETRIC_DOS", 1499262180000000, 1499263620000000, ATT, None, VIC, 80, None),  # dos_hulk
    ("VOLUMETRIC_DOS", 1499263800000000, 1499264340000000, ATT, None, VIC, 80, None),  # dos_goldeneye
    (EXCLUDE, 1499343300000000, 1499346000000000, ATT, None, VIC, None, 6),             # webattack_bruteforce
    (EXCLUDE, 1499346935000000, 1499348100000000, ATT, None, VIC, None, 6),             # webattack_xss
    (EXCLUDE, 1499348400000000, 1499348576000000, ATT, None, VIC, None, 6),             # webattack_sql_injection
    # LYCOS drops all of Thursday afternoon (infiltration + overlapping scans); bound at Friday 00:00 UTC
    (EXCLUDE, 1499353200000000, FRI, None, None, None, None, None),
    (EXCLUDE, 1499436193000001, None, None, None, "205.174.165.73", None, None),        # dropped: mislabelled
    (EXCLUDE, 1499430840000000, 1499436122000000, None, None, "205.174.165.73", None, None),  # bot
    (EXCLUDE, FRI, None, None, None, "52.6.13.28", None, None),                         # dropped: possible C&C
    (EXCLUDE, FRI, None, None, None, "52.7.235.158", None, None),                       # dropped: possible C&C
    ("VOLUMETRIC_DOS", 1499453791000000, 1499454973000000, ATT, None, VIC, None, 6),   # ddos
    ("PORTSCAN", 1499443530000000, 1499451842000000, ATT, None, VIC, None, 6),         # portscan
]


def rule_label(ts_us, src, sport, dst, dport, proto):
    """Class of the last matching rule for this direction, or None."""
    out = None
    for cls, t0, t1, rs, rsp, rd, rdp, rp in RULES:
        if ((t0 is None or ts_us >= t0) and (t1 is None or ts_us <= t1)
                and (rs is None or rs == src) and (rsp is None or rsp == sport)
                and (rd is None or rd == dst) and (rdp is None or rdp == dport)
                and (rp is None or rp == proto)):
            out = cls
    return out


def canon(src, sport, dst, dport, proto):
    a, b = (src, sport), (dst, dport)
    return (a, b, proto) if a <= b else (b, a, proto)


def is_protected(dst):
    """CIC-IDS2017 victim LAN 192.168.10.0/24, without its broadcast address."""
    return dst.startswith("192.168.10.") and dst != "192.168.10.255"


class FlowIndex:
    """LYCOS flows of one day, labelled with RULES, indexed by orientation-free 5-tuple."""

    COLS = ["src_addr", "src_port", "dst_addr", "dst_port", "ip_prot", "timestamp", "flow_duration"]

    def __init__(self, csv_path):
        import pandas as pd                          # lazy: the edge runtime imports this module, not pandas
        df = pd.read_csv(csv_path, usecols=self.COLS).sort_values("timestamp", kind="stable")
        self.flows = {}
        self.counts = Counter()
        for s, sp, d, dp, p, t, dur in df.itertuples(index=False, name=None):
            lab = rule_label(t, s, sp, d, dp, p) or BENIGN
            self.counts[lab] += 1
            e = self.flows.setdefault(canon(s, sp, d, dp, p), ([], [], []))
            e[0].append(t)
            e[1].append(t + dur)
            e[2].append(lab)

    def lookup(self, ts_us, src, sport, dst, dport, proto):
        e = self.flows.get(canon(src, sport, dst, dport, proto))
        if e is None:
            return None
        i = bisect.bisect_right(e[0], ts_us) - 1    # same-5-tuple flows never overlap (checked on LYCOS)
        if i < 0:
            return None
        if ts_us <= e[1][i]:
            return e[2][i], "flow"
        # LycoSTand ends a flow at the first FIN/RST, so the closing ACK/FIN/RST packets land just after it
        return (e[2][i], "flow_tail") if ts_us - e[1][i] <= TAIL_US else None


def label_packet(index, pkt):
    """pkt = parser record. Returns (class, how), how in {"flow", "flow_tail", "fallback", "none"}."""
    ts, src, dst, sport, dport, proto = pkt[:6]
    ts_us = round(ts * 1e6)
    hit = index.lookup(ts_us, src, sport, dst, dport, proto)
    if hit is not None:
        return hit
    lab = rule_label(ts_us, src, sport, dst, dport, proto) or rule_label(ts_us, dst, dport, src, sport, proto)
    return (lab, "fallback") if lab else (BENIGN, "none")


def main(pcap_path, csv_path, out_csv, per_class=100, seed=0):
    index = FlowIndex(csv_path)
    print("LYCOS flows by class:", dict(index.counts))
    rng = random.Random(seed)
    counts, seen, sample = Counter(), Counter(), {}
    for frame, ts, buf, lt in iter_pcap(pcap_path):
        p = parse(ts, buf, lt)
        if p is None or not is_protected(p[2]):
            continue
        lab, how = label_packet(index, p)
        counts[(lab, how)] += 1
        seen[lab] += 1
        row = [frame, datetime.fromtimestamp(ts, timezone.utc).isoformat(), *p[1:6], lab, how,
               f"frame.number == {frame}"]
        s = sample.setdefault(lab, [])
        if len(s) < per_class:                       # reservoir sample per class
            s.append(row)
        elif (j := rng.randrange(seen[lab])) < per_class:
            s[j] = row
    total = sum(counts.values())
    print(f"inbound packets to protected hosts: {total:,}")
    for (lab, how), n in sorted(counts.items()):
        print(f"  {lab:15s} {how:8s} {n:>12,}  {n / total:.4%}")
    with open(out_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["frame", "ts_utc", "src", "dst", "sport", "dport", "proto", "label", "how",
                    "wireshark_filter", "checked_ok"])
        for lab in sorted(sample):
            w.writerows(sorted(sample[lab]))


if __name__ == "__main__":
    main(*sys.argv[1:4])
