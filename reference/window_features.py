"""Reference implementation: per-destination 1-second window features (F = 37).

Bounded state: one WindowState per active protected destination, cleared at
every window boundary, plus a 50-value sub-bin history and 10 s of window totals per destination.
No session/flow table survives a window.
"""
import math
from collections import Counter, deque
from dataclasses import dataclass, field

WINDOW_S = 1.0
SUBBINS = 10                      # 10 x 100 ms sub-bins per window
SMALL, MEDIUM, LARGE = 64, 1024, 1500   # IP total length thresholds (bytes)

FEATURES = [
    "pkt_count", "byte_count",
    "iat_mean_ms", "iat_std_ms", "iat_min_ms", "iat_max_ms",
    "len_mean", "len_var", "bin_small", "bin_medium", "bin_large", "bin_vlarge",
    "cnt_syn", "cnt_ack", "cnt_fin", "cnt_rst", "cnt_psh", "cnt_urg", "syn_only_ratio",
    "h_5tuple_norm", "h_dstport_norm",
    "distinct_src_ips", "distinct_src_ports", "distinct_dst_ports", "distinct_5tuples",
    "small_psh_ratio",
    "subbin_cv", "subbin_peak_ratio", "subbin_active_frac",
    "ctx5_subbin_cv", "ctx5_peak_ratio",
]
# Features also summed over the destination's last 10 s, this window included (ctx10_*)
MEM = ["pkt_count", "cnt_syn", "cnt_rst", "distinct_dst_ports", "distinct_5tuples", "small_psh_ratio"]
MEM_I = [FEATURES.index(f) for f in MEM]
FEATURES += [f"ctx10_{f}" for f in MEM]
MEM_S = 10                        # must not exceed the shortest purge gap (src/datasets/splits.py)
CTX = 5 * SUBBINS                 # 5 s history of sub-bin counts per destination


def norm_entropy(counter: Counter, n: int) -> float:
    """Shannon entropy / log2(n). Bounded to [0, 1]; 0 when n < 2."""
    if n < 2:
        return 0.0
    h = -sum((c / n) * math.log2(c / n) for c in counter.values())
    return max(0.0, h / math.log2(n))


@dataclass
class WindowState:
    t0: float
    n: int = 0
    nbytes: int = 0
    last_ts: float | None = None
    iat_n: int = 0
    iat_mean: float = 0.0      # Welford running mean / M2
    iat_m2: float = 0.0
    iat_min: float = math.inf
    iat_max: float = 0.0
    len_mean: float = 0.0
    len_m2: float = 0.0
    bins: list = field(default_factory=lambda: [0, 0, 0, 0])
    flags: list = field(default_factory=lambda: [0] * 6)   # SYN ACK FIN RST PSH URG
    tcp_n: int = 0
    syn_only: int = 0
    small_psh: int = 0
    tuples: Counter = field(default_factory=Counter)
    dports: Counter = field(default_factory=Counter)
    src_ips: set = field(default_factory=set)
    src_ports: set = field(default_factory=set)
    sub: list = field(default_factory=lambda: [0] * SUBBINS)

    def add(self, ts, src, dst, sport, dport, proto, ip_len, flags, payload_len):
        """O(1) amortised update per packet."""
        ts = max(ts, self.t0 if self.last_ts is None else self.last_ts)   # late packets: never go back in time
        self.n += 1
        self.nbytes += ip_len
        if self.last_ts is not None:
            iat = (ts - self.last_ts) * 1000.0
            self.iat_n += 1
            d = iat - self.iat_mean
            self.iat_mean += d / self.iat_n
            self.iat_m2 += d * (iat - self.iat_mean)
            self.iat_min = min(self.iat_min, iat)
            self.iat_max = max(self.iat_max, iat)
        self.last_ts = ts
        d = ip_len - self.len_mean
        self.len_mean += d / self.n
        self.len_m2 += d * (ip_len - self.len_mean)
        b = 0 if ip_len <= SMALL else 1 if ip_len <= MEDIUM else 2 if ip_len <= LARGE else 3
        self.bins[b] += 1
        if proto == 6:
            self.tcp_n += 1
            for i in range(6):
                self.flags[i] += flags[i]
            if flags[0] and not flags[1]:
                self.syn_only += 1
            if flags[4] and 0 < payload_len <= 100:
                self.small_psh += 1
        self.tuples[(src, dst, sport, dport, proto)] += 1
        self.dports[dport] += 1
        self.src_ips.add(src)
        self.src_ports.add(sport)
        k = min(int((ts - self.t0) / (WINDOW_S / SUBBINS)), SUBBINS - 1)
        self.sub[k] += 1

    def vector(self, hist=None) -> list:
        n = self.n
        iat_std = math.sqrt(self.iat_m2 / self.iat_n) if self.iat_n else 0.0
        mean_sub = sum(self.sub) / SUBBINS
        sd_sub = math.sqrt(sum((x - mean_sub) ** 2 for x in self.sub) / SUBBINS)
        tcp = max(self.tcp_n, 1)
        return [
            n, self.nbytes,
            self.iat_mean, iat_std, (0.0 if self.iat_min == math.inf else self.iat_min), self.iat_max,
            self.len_mean, (self.len_m2 / n if n else 0.0), *self.bins,
            *self.flags, self.syn_only / tcp,
            norm_entropy(self.tuples, n), norm_entropy(self.dports, n),
            len(self.src_ips), len(self.src_ports), len(self.dports), len(self.tuples),
            self.small_psh / tcp,
            (sd_sub / mean_sub if mean_sub else 0.0),
            (max(self.sub) / mean_sub if mean_sub else 0.0),
            sum(1 for x in self.sub if x) / SUBBINS,
            *ctx_stats(hist if hist is not None else self.sub),
        ]


def ctx_stats(h):
    """CV and peak ratio over the last 5 s of 100 ms sub-bins (catches pulse periods > 1 s)."""
    m = sum(h) / len(h)
    if not m:
        return [0.0, 0.0]
    sd = math.sqrt(sum((x - m) ** 2 for x in h) / len(h))
    return [sd / m, max(h) / m]


class WindowAggregator:
    """Groups packets by protected destination IP into tumbling 1 s windows."""

    def __init__(self, is_protected, max_dsts=1024):
        self.is_protected = is_protected
        self.max_dsts = max_dsts
        self.t0 = None
        self.states: dict = {}
        self.hist: dict = {}       # dst -> deque of last CTX sub-bin counts
        self.mem: dict = {}        # dst -> deque of the MEM values of its last MEM_S seconds
        self.overflow = 0          # packets for destinations beyond max_dsts

    def push(self, pkt):
        """pkt = (ts, src, dst, sport, dport, proto, ip_len, flags6, payload_len).
        Returns a list of (window_start, dst, vector) when a window closes."""
        ts, dst = pkt[0], pkt[2]
        out = []
        if self.t0 is None:
            self.t0 = math.floor(ts)
        while ts >= self.t0 + WINDOW_S:
            out.extend(self.flush())
            self.t0 += WINDOW_S
        if not self.is_protected(dst):
            return out
        st = self.states.get(dst)
        if st is None:
            if len(self.states) >= self.max_dsts:
                self.overflow += 1
                return out
            st = self.states[dst] = WindowState(self.t0)
        st.add(*pkt)
        return out

    def flush(self):
        res = []
        for d in set(self.hist) | set(self.states):
            h = self.hist.setdefault(d, deque([0] * CTX, maxlen=CTX))
            st = self.states.get(d)
            h.extend(st.sub if st else [0] * SUBBINS)   # quiet seconds still advance the history
            m = self.mem.setdefault(d, deque(maxlen=MEM_S))
            if st:
                v = st.vector(list(h))
                m.append([v[i] for i in MEM_I])
                res.append((self.t0, d, v + [sum(c) for c in zip(*m)]))
            else:
                m.append([0] * len(MEM))
                if not any(x[0] for x in m):            # idle for 10 s: forget destination
                    del self.hist[d], self.mem[d]
        self.states = {}
        return res
