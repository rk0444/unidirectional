"""Task 2.1: packet -> flow label join and the attacker-IP / time-range fallback."""
import socket

import dpkt

from src.capture.pcap_reader import iter_pcap
from src.labels.flow_join import ATT, BENIGN, EXCLUDE, VIC, FlowIndex, is_protected, label_packet, rule_label

FTP = 1499170620_000000          # Tue FTP-Patator window start (us)
NOFL = (0, 0, 0, 0, 0, 0)


def pkt(ts_us, src, sport, dst, dport, proto=6):
    return (ts_us / 1e6, src, dst, sport, dport, proto, 60, NOFL, 0)


def test_rules():
    assert rule_label(FTP + 1, ATT, 5000, VIC, 21, 6) == "BRUTE_FORCE"
    assert rule_label(FTP - 1, ATT, 5000, VIC, 21, 6) == EXCLUDE         # before the window: never benign
    assert rule_label(FTP + 1, "192.168.10.9", 5000, VIC, 21, 6) is None  # not the attacker
    assert rule_label(1499256060_000000, ATT, 5000, VIC, 80, 6) == "SLOW_HTTP"
    assert rule_label(1499256060_000000, ATT, 5000, VIC, 443, 6) == EXCLUDE  # slowloris rule is port 80 only
    assert rule_label(1499264341_000000, ATT, 5000, VIC, 80, 6) == EXCLUDE   # GoldenEye goes on after LYCOS's end time
    assert rule_label(1499264341_000000, ATT, 5000, "192.168.10.51", 80, 6) is None
    assert rule_label(1499353200_000000 + 5, "192.168.10.8", 1, "8.8.8.8", 53, 17) == EXCLUDE  # Thu afternoon
    assert rule_label(1499443530_000000, ATT, 1, VIC, 22, 6) == "PORTSCAN"
    # LYCOS drops the possible C&C hosts on Friday only
    assert rule_label(1499436200_000000, "192.168.10.5", 1, "52.6.13.28", 443, 6) == EXCLUDE
    assert rule_label(1499170000_000000, "192.168.10.5", 1, "52.6.13.28", 443, 6) is None


def test_protected():
    assert is_protected("192.168.10.50") and not is_protected("192.168.10.255")
    assert not is_protected("172.16.0.1") and not is_protected("192.168.100.5")


def _index(tmp_path, rows):
    f = tmp_path / "flows.csv"
    f.write_text("src_addr,src_port,dst_addr,dst_port,ip_prot,timestamp,flow_duration\n"
                 + "\n".join(",".join(map(str, r)) for r in rows))
    return FlowIndex(f)


def test_join_prefers_flow_then_falls_back(tmp_path):
    ix = _index(tmp_path, [
        (ATT, 4000, VIC, 21, 6, FTP + 100, 1000),           # attack flow, labelled by the rules
        (ATT, 4001, VIC, 21, 6, FTP - 5000, 10_000),        # started before the window
        (ATT, 4001, VIC, 21, 6, FTP + 50_000, 1000),        # same 5-tuple, later flow (attack)
    ])
    assert ix.counts == {"BRUTE_FORCE": 2, EXCLUDE: 1}
    assert label_packet(ix, pkt(FTP + 600, ATT, 4000, VIC, 21)) == ("BRUTE_FORCE", "flow")
    assert label_packet(ix, pkt(FTP + 600, VIC, 21, ATT, 4000)) == ("BRUTE_FORCE", "flow")  # reverse direction
    # inside the attack window, but the matching flow started before it: the flow wins
    assert label_packet(ix, pkt(FTP + 10, ATT, 4001, VIC, 21)) == (EXCLUDE, "flow")
    # 1 ms after that 4001 flow ended (its FIN/RST teardown): still that flow
    assert label_packet(ix, pkt(FTP + 6000, ATT, 4001, VIC, 21)) == (EXCLUDE, "flow_tail")
    # more than 1 s after any flow of this 5-tuple, inside the attack window -> fallback rule
    ix2 = _index(tmp_path, [(ATT, 4002, VIC, 21, 6, FTP - 5000, 1000)])
    assert label_packet(ix2, pkt(FTP + 2_000_000, ATT, 4002, VIC, 21)) == ("BRUTE_FORCE", "fallback")
    assert label_packet(ix, pkt(FTP + 50_500, ATT, 4001, VIC, 21)) == ("BRUTE_FORCE", "flow")
    # unknown 5-tuple outside any attack window
    assert label_packet(ix, pkt(FTP - 10**9, "192.168.10.9", 1, VIC, 80)) == (BENIGN, "none")


def _frames(n):
    tcp = dpkt.tcp.TCP(sport=1, dport=80, off=5)
    ip = dpkt.ip.IP(src=socket.inet_aton("1.1.1.1"), dst=socket.inet_aton("10.0.0.1"), p=6, data=tcp)
    ip.len = 40
    return [(100.0 + i, bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))) for i in range(n)]


def test_iter_pcap_reads_pcap_and_pcapng_and_truncated_tail(tmp_path):
    for name, writer in (("a.pcap", dpkt.pcap.Writer), ("a.pcapng", dpkt.pcapng.Writer)):
        path = tmp_path / name
        with open(path, "wb") as f:
            w = writer(f)
            for ts, buf in _frames(3):
                w.writepkt(buf, ts)
        got = list(iter_pcap(path))
        assert [g[0] for g in got] == [1, 2, 3] and got[0][3] == 1 and got[2][1] == 102.0
    (tmp_path / "a.pcap").write_bytes((tmp_path / "a.pcap").read_bytes() + b"\x00" * 11)   # cut-off record header
    assert len(list(iter_pcap(tmp_path / "a.pcap"))) == 3
