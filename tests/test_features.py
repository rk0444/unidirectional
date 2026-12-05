"""Phase 1 task 1.5: hand-computed checks for the 37 window features."""
import socket
from collections import Counter

import dpkt
import pytest

from src.capture.parser import parse
from src.features.window_features import FEATURES, MEM_S, WindowAggregator, WindowState, norm_entropy

T0 = 100.0
F = {name: i for i, name in enumerate(FEATURES)}
NOFL = (0, 0, 0, 0, 0, 0)
DST = "10.0.0.1"


def pkt(ts, src="1.1.1.1", sport=1000, dport=80, proto=6, ip_len=60, flags=NOFL, payload=0, dst=DST):
    return (ts, src, dst, sport, dport, proto, ip_len, flags, payload)


def window(pkts):
    """Run packets through one aggregator; return the vector(s) of the first window."""
    agg = WindowAggregator(lambda d: d.startswith("10."))
    out = []
    for p in pkts:
        out += agg.push(p)
    out += agg.flush()
    assert out, "no window emitted"
    return out


def one(pkts):
    (w0, dst, v), *_ = window(pkts)
    assert len(v) == len(FEATURES) == 37
    return dict(zip(FEATURES, v))


def test_iat_stats():
    v = one([pkt(T0), pkt(T0 + 0.1), pkt(T0 + 0.3)])   # IATs 100 ms and 200 ms
    assert v["pkt_count"] == 3
    assert v["iat_mean_ms"] == pytest.approx(150.0)
    assert v["iat_std_ms"] == pytest.approx(50.0)       # population std
    assert v["iat_min_ms"] == pytest.approx(100.0)
    assert v["iat_max_ms"] == pytest.approx(200.0)


def test_iat_single_packet_is_zero():
    v = one([pkt(T0)])
    assert [v[k] for k in ("iat_mean_ms", "iat_std_ms", "iat_min_ms", "iat_max_ms")] == [0, 0, 0, 0]


def test_size_bins_and_length_stats():
    lens = [64, 65, 1024, 1025, 1500, 1501]              # each side of every threshold
    v = one([pkt(T0 + i * 0.01, ip_len=n) for i, n in enumerate(lens)])
    assert [v["bin_small"], v["bin_medium"], v["bin_large"], v["bin_vlarge"]] == [1, 2, 2, 1]
    assert v["byte_count"] == sum(lens)
    mean = sum(lens) / 6
    assert v["len_mean"] == pytest.approx(mean)
    assert v["len_var"] == pytest.approx(sum((x - mean) ** 2 for x in lens) / 6)


def test_flag_counts_and_ratios():
    SYN, SYNACK = (1, 0, 0, 0, 0, 0), (1, 1, 0, 0, 0, 0)
    PSHACK, FINACK = (0, 1, 0, 0, 1, 0), (0, 1, 1, 0, 0, 0)
    RST, URG = (0, 0, 0, 1, 0, 0), (0, 0, 0, 0, 0, 1)
    ps = [pkt(T0, flags=SYN), pkt(T0, flags=SYNACK),
          pkt(T0, flags=PSHACK, payload=50),              # small PSH
          pkt(T0, flags=PSHACK, payload=200),             # PSH but not small
          pkt(T0, flags=FINACK), pkt(T0, flags=RST), pkt(T0, flags=URG),
          pkt(T0, proto=17, flags=SYN)]                   # UDP: flags ignored, not a TCP packet
    v = one(ps)
    assert [v[f"cnt_{k}"] for k in ("syn", "ack", "fin", "rst", "psh", "urg")] == [2, 4, 1, 1, 2, 1]
    assert v["syn_only_ratio"] == pytest.approx(1 / 7)
    assert v["small_psh_ratio"] == pytest.approx(1 / 7)


def test_norm_entropy_bounds():
    assert norm_entropy(Counter({"a": 8}), 8) == 0.0
    assert norm_entropy(Counter({i: 1 for i in range(8)}), 8) == pytest.approx(1.0)
    assert norm_entropy(Counter({"a": 1}), 1) == 0.0


def test_entropy_and_dispersion_in_window():
    same = one([pkt(T0 + i * 0.01) for i in range(10)])
    assert same["h_5tuple_norm"] == 0.0 and same["h_dstport_norm"] == 0.0
    assert same["distinct_5tuples"] == 1
    distinct = one([pkt(T0 + i * 0.01, src=f"2.2.2.{i}", sport=2000 + i, dport=i + 1) for i in range(10)])
    assert distinct["h_5tuple_norm"] == pytest.approx(1.0)
    assert distinct["h_dstport_norm"] == pytest.approx(1.0)
    assert [distinct[k] for k in ("distinct_src_ips", "distinct_src_ports",
                                  "distinct_dst_ports", "distinct_5tuples")] == [10, 10, 10, 10]


def test_window_boundaries_and_filter():
    agg = WindowAggregator(lambda d: d.startswith("10."))
    assert agg.push(pkt(T0 + 0.2)) == []
    assert agg.push(pkt(T0 + 0.99)) == []
    assert agg.push(pkt(T0 + 0.5, dst="8.8.8.8")) == []   # unprotected: ignored
    out = agg.push(pkt(T0 + 1.0))                        # exactly on the boundary -> next window
    assert [(w, d, v[F["pkt_count"]]) for w, d, v in out] == [(T0, DST, 2)]
    out = agg.push(pkt(T0 + 3.5))                        # closes 101; 102 is empty and not emitted
    assert [(w, v[F["pkt_count"]]) for w, d, v in out] == [(T0 + 1, 1)]
    assert [(w, v[F["pkt_count"]]) for w, d, v in agg.flush()] == [(T0 + 3, 1)]


def test_per_destination_split_and_cap():
    agg = WindowAggregator(lambda d: True, max_dsts=2)
    for d in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
        agg.push(pkt(T0, dst=d))
    assert agg.overflow == 1
    assert sorted(d for _, d, _ in agg.flush()) == ["10.0.0.1", "10.0.0.2"]


def test_subbin_burst():
    v = one([pkt(T0 + i * 0.005) for i in range(10)])    # 10 packets in the first 100 ms
    # sub-bins [10,0,...,0]: mean 1, std 3
    assert v["subbin_cv"] == pytest.approx(3.0)
    assert v["subbin_peak_ratio"] == pytest.approx(10.0)
    assert v["subbin_active_frac"] == pytest.approx(0.1)
    # 50-bin context: 40 zeros then the window -> mean 0.2, std 1.4
    assert v["ctx5_subbin_cv"] == pytest.approx(7.0)
    assert v["ctx5_peak_ratio"] == pytest.approx(50.0)


def test_subbin_steady():
    v = one([pkt(T0 + 0.05 + i * 0.1) for i in range(10)])  # one packet per sub-bin
    assert v["subbin_cv"] == pytest.approx(0.0)
    assert v["subbin_peak_ratio"] == pytest.approx(1.0)
    assert v["subbin_active_frac"] == pytest.approx(1.0)


def test_ctx5_catches_pulse_period_over_1s():
    # 2 s period: a 100 ms burst in every even second, quiet odd seconds
    ps = [pkt(T0 + s + i * 0.01) for s in range(0, 6, 2) for i in range(10)]
    agg = WindowAggregator(lambda d: True)
    out = []
    for p in ps:
        out += agg.push(p)
    out += agg.flush()
    last = dict(zip(FEATURES, out[-1][2]))
    assert last["ctx5_subbin_cv"] > 2.0                  # spec: about 2.6 for a 2 s period


def test_ctx10_sums_the_last_10_seconds():
    SYN = (1, 0, 0, 0, 0, 0)
    agg = WindowAggregator(lambda d: True)
    out = []
    # a slow scan: 2 new ports at 0 s, 3 s, 9 s and 10 s; then nothing until 30 s
    for s in (0, 3, 9, 10, 30):
        for i in range(2):
            out += agg.push(pkt(T0 + s + i * 0.1, dport=s * 10 + i, flags=SYN))
    out += agg.push(pkt(T0 + 50, dst="10.0.0.2"))          # another destination has its own memory
    assert set(agg.mem) == set(agg.hist) == set()          # idle for 10 s: forgotten
    out += agg.flush()
    got = [[dict(zip(FEATURES, v))[f"ctx10_{f}"] for f in ("pkt_count", "cnt_syn", "distinct_dst_ports")]
           for _, _, v in out]
    assert got == [[2, 2, 2], [4, 4, 4], [6, 6, 6], [6, 6, 6], [2, 2, 2], [1, 0, 1]]   # at 10 s, second 0 has left


def test_purge_gaps_cover_the_memory():
    from src.datasets.splits import PARAMS
    assert min(purge for purge, *_ in PARAMS.values()) >= MEM_S


def _frame(i):
    src, sport = f"192.0.2.{i % 5 + 1}", 40000 + i
    flags = dpkt.tcp.TH_SYN if i % 3 == 0 else dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH
    tcp = dpkt.tcp.TCP(sport=sport, dport=80, flags=flags, off=5, data=b"x" * (i % 7) * 10)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(DST), p=6, data=tcp)
    ip.len = 20 + len(tcp)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def test_pcap_and_live_paths_match(tmp_path):
    frames = [(T0 + i * 0.037, _frame(i)) for i in range(120)]   # spans 5 windows
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf in frames:
            w.writepkt(buf, ts)

    def run(source):
        agg = WindowAggregator(lambda d: d.startswith("10."))
        out = []
        for ts, buf in source:
            p = parse(ts, buf)
            if p:
                out += agg.push(p)
        return out + agg.flush()

    with open(path, "rb") as f:
        from_pcap = run(dpkt.pcap.Reader(f))
    live = run(frames)                                   # same (ts, bytes) a pcapy loop hands over
    assert len(live) == 5 and len(from_pcap) == len(live)
    for (wa, da, va), (wb, db, vb) in zip(from_pcap, live):
        assert (wa, da) == (wb, db)
        assert va == pytest.approx(vb, rel=1e-6, abs=1e-6)  # pcap stores µs timestamps


def test_late_packets_never_go_back_in_time():
    """Captures deliver some packets out of order: no negative gap, wrong sub-bin or crash."""
    def push(*times):
        agg = WindowAggregator(lambda d: True)
        for t in times:
            agg.push((t, "a", "v", 1, 80, 17, 100, (0,) * 6, 72))
        (_, _, v), = agg.flush()
        return dict(zip(FEATURES, v))
    f = push(100.5, 100.494, 100.6)                  # 6 ms late, as in the RoQ captures
    assert f["iat_min_ms"] == 0 and abs(f["iat_max_ms"] - 100) < 1e-3
    assert abs(f["iat_mean_ms"] - 50) < 1e-3         # span / gaps
    f = push(100.0, 101.0, 101.02, 98.5)             # 2.5 s late: clock stepped back
    assert f["pkt_count"] == 3 and f["subbin_active_frac"] == 0.1


def test_late_first_packet_of_a_window():
    st = WindowState(101.0)
    st.add(99.0, "a", "v", 1, 80, 17, 100, (0,) * 6, 72)
    assert st.sub[0] == 1
