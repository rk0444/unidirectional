"""Window dataset builder: features from the shared aggregator, window labels from packet labels."""
import socket

import dpkt

from src.datasets.build_windows import windows
from src.labels.roq_labels import Episodes

VIC = "10.0.0.1"


def write_pcap(path, pkts):
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, src, dst, dport in pkts:
            udp = dpkt.udp.UDP(sport=4000, dport=dport, data=b"x" * 20)
            udp.ulen = len(udp)
            ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=17, data=udp)
            ip.len = len(ip)
            w.writepkt(bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip)), ts)


def test_window_rows_and_labels(tmp_path):
    pcap = tmp_path / "t.pcap"
    write_pcap(pcap, [
        (100.1, "1.1.1.1", VIC, 9999), (100.2, "1.1.1.2", VIC, 9999), (100.3, "1.1.1.3", VIC, 53),
        (100.4, "1.1.1.1", "10.0.0.2", 9999),               # not protected: not counted
        (101.5, "1.1.1.1", VIC, 53),
        (102.5, "1.1.1.1", VIC, 9999), (102.6, "1.1.1.1", VIC, 53), (102.7, "1.1.1.1", VIC, 53),
        (102.8, "1.1.1.1", VIC, 53),
    ])
    lab = lambda p: "VOLUMETRIC_DOS" if p[4] == 9999 else "BENIGN"   # noqa: E731
    rows = list(windows(str(pcap), lambda d: d == VIC, lab))
    assert [(r["window_start"], r["dst"], r["pkt_count"], r["label"]) for r in rows] == [
        (100, VIC, 3, "VOLUMETRIC_DOS"),     # 2 of 3 attack packets
        (101, VIC, 1, "BENIGN"),
        (102, VIC, 4, "MIXED"),              # 1 of 4
    ]
    assert rows[0]["distinct_src_ips"] == 3


def test_roq_episode_columns(tmp_path):
    (tmp_path / "schedule.csv").write_text("episode,round,T,ON,attackers,spoof,start,end\n7,0,2,0.3,1,0,100,104\n")
    (tmp_path / "bursts_attacker1.csv").write_text("episode,burst_start,burst_end\n7,100.0,100.3\n7,102.0,102.3\n")
    pcap = tmp_path / "t.pcap"
    write_pcap(pcap, [(100.1, "1.1.1.1", VIC, 9999), (100.2, "1.1.1.1", VIC, 5201),
                      (101.5, "1.1.1.1", VIC, 5201),           # quiet second inside the episode
                      (103.5, "1.1.1.1", VIC, 5201)])          # after the episode
    lab = lambda p: "ROQ" if p[4] == 9999 else "BENIGN"   # noqa: E731
    rows = list(windows(str(pcap), lambda d: d == VIC, lab, Episodes(tmp_path)))
    assert [(r["window_start"], r["label"], r["episode"], r["T"]) for r in rows[:2]] == [
        (100, "ROQ", 7, 2.0), (101, "ROQ", 7, 2.0)]
    assert rows[2]["label"] == "BENIGN" and rows[2]["episode"] == -1


def test_resegment_offload_packet():
    from src.datasets.build_windows import resegment
    p = (1.0, "a", "b", 1, 80, 6, 4380, (0, 1, 1, 0, 1, 0), 4380 - 52)   # 3 merged segments, 52 B headers
    segs = resegment(p)
    assert [s[6] for s in segs] == [1500, 1500, 1484] and sum(s[8] for s in segs) == p[8]
    assert [s[7] for s in segs] == [(0, 1, 0, 0, 0, 0)] * 2 + [p[7]]      # FIN/PSH on the last only
    assert resegment(p[:6] + (1500,) + p[7:]) == [p[:6] + (1500,) + p[7:]]
    assert resegment(p[:5] + (17,) + p[6:]) == [p[:5] + (17,) + p[6:]]    # not TCP: unchanged
