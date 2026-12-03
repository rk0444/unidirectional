"""Ground truth for the RoQ testbed (Datasets & Models Spec §2.4).

Attack packets are the UDP bursts to the victim's port 9999; no benign traffic uses UDP there, so
spoofed sources are labelled correctly too. An episode runs from its first burst start to its last
burst end plus DRAIN, taken from the attackers' own burst logs (bursts_attacker<N>.csv). DRAIN
covers packets still in the router queue and netem delay when hping3 exits (measured: <= 11 ms).
"""
import bisect
import csv
import glob
import os

VICTIM, ATTACK_PORT = "10.10.0.10", 9999
ROQ, BENIGN = "ROQ", "BENIGN"
DRAIN = 0.05
BASELINE = 300.0   # make_schedule.sh default; the run starts this long before the first episode


def packet_label(p):
    return ROQ if p[5] == 17 and p[4] == ATTACK_PORT else BENIGN


class Episodes:
    def __init__(self, capture_dir):
        with open(os.path.join(capture_dir, "schedule.csv")) as f:
            plan = {r["episode"]: r for r in csv.DictReader(f)}
        span = {}
        for path in glob.glob(os.path.join(capture_dir, "bursts_attacker*.csv")):
            with open(path) as f:
                for r in csv.DictReader(f):
                    s, e = float(r["burst_start"]), float(r["burst_end"])
                    lo, hi = span.get(r["episode"], (s, e))
                    span[r["episode"]] = (min(lo, s), max(hi, e))
        self.rows = sorted((lo, hi + DRAIN, plan[ep]) for ep, (lo, hi) in span.items())
        self.starts = [r[0] for r in self.rows]
        # Before this: container start-up and manual checks (may include test attack packets). Not data.
        self.run_start = self.starts[0] - BASELINE

    def at(self, ts):
        """The schedule row of the episode covering ts, or None."""
        i = bisect.bisect_right(self.starts, ts) - 1
        return self.rows[i][2] if i >= 0 and ts <= self.rows[i][1] else None

    def overlap(self, t0, t1):
        """The schedule row of the episode overlapping [t0, t1), or None (episodes never overlap)."""
        i = bisect.bisect_left(self.starts, t1) - 1          # last episode starting before t1
        return self.rows[i][2] if i >= 0 and self.rows[i][1] >= t0 else None
