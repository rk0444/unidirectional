"""Effect check for the RoQ testbed: legitimate iperf3 goodput at the victim with and without attack.

Goodput = TCP payload bytes per second arriving at the victim on the iperf3 ports, read from the
sensor capture (the same inbound view the detector has). "No attack" = the baseline before the first
episode plus each gap after its first SETTLE s (TCP needs a moment to recover from the last burst).

Usage (repo root): python -m testbed.throughput data/raw/roq/<capture>.pcap data/raw/roq
"""
import sys
from collections import defaultdict

from src.capture.parser import parse
from src.capture.pcap_reader import iter_pcap
from src.labels.roq_labels import VICTIM, Episodes, packet_label

IPERF_PORTS, SETTLE = (5201, 5202), 5.0


def main(pcap, capture_dir):
    eps = Episodes(capture_dir)
    last_end = None
    per_sec = defaultdict(int)                 # whole second -> iperf3 payload bytes
    attack_pkts = defaultdict(int)             # episode -> ROQ packets that got past the bottleneck
    seconds_state = {}
    for _, ts, buf, lt in iter_pcap(pcap):
        p = parse(ts, buf, lt)
        if p is None or p[2] != VICTIM or ts < eps.run_start:
            continue
        row = eps.at(ts)
        sec = int(ts)
        if row is not None:
            seconds_state[sec] = (row["T"], row["ON"])
        elif sec not in seconds_state:
            seconds_state[sec] = None
        if packet_label(p) == "ROQ" and row is not None:
            attack_pkts[row["episode"]] += 1
        if p[5] == 6 and p[4] in IPERF_PORTS:
            per_sec[sec] += p[8]
    ends = [r[1] for r in eps.rows]
    first = eps.starts[0]

    def quiet(sec):                            # benign second: before the first episode, or SETTLE s past an episode end
        if sec + 1 <= first:
            return True
        prev = [e for e in ends if e <= sec]
        return bool(prev) and seconds_state.get(sec) is None and sec - max(prev) >= SETTLE

    secs = sorted(seconds_state)[1:-1]         # drop partial first/last seconds
    base = [per_sec[s] * 8 / 1e3 for s in secs if quiet(s)]
    by_cfg = defaultdict(list)
    for s in secs:
        if seconds_state[s] is not None:
            by_cfg[seconds_state[s]].append(per_sec[s] * 8 / 1e3)
    mean = lambda v: sum(v) / len(v) if v else float("nan")  # noqa: E731
    b = mean(base)
    print(f"no attack: {b:,.0f} kbit/s over {len(base)} s")
    print("| T (s) | ON (s) | Seconds | Goodput (kbit/s) | vs no attack |")
    print("| ---: | ---: | ---: | ---: | ---: |")
    for (T, ON), v in sorted(by_cfg.items(), key=lambda kv: (float(kv[0][0]), float(kv[0][1]))):
        print(f"| {T} | {ON} | {len(v)} | {mean(v):,.0f} | {mean(v) / b - 1:+.0%} |")
    print(f"attack packets past the bottleneck per episode: min {min(attack_pkts.values(), default=0):,}, "
          f"max {max(attack_pkts.values(), default=0):,}; episodes with none: "
          f"{sum(1 for r in eps.rows if attack_pkts[r[2]['episode']] == 0)}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
