"""Labels for the Zenodo Slowloris traces: the authors' attack-connection rule."""
import socket

import dpkt

from src.capture.parser import parse
from src.labels.slowloris_labels import SLOW_HTTP, BENIGN, SlowlorisLabeller, request_complete

VIC, ATK, USER = "10.0.0.5", "6.6.6.6", "7.7.7.7"
SYN, PSHACK = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH


def test_request_complete():
    assert not request_complete(b"GET / HTTP/1.1\r\nHost: x\r\nX-a: 1\r\n")          # slow header
    assert request_complete(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert not request_complete(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc")  # slow body
    assert request_complete(b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc")


def frame(src, sport, flags, data=b""):
    tcp = dpkt.tcp.TCP(sport=sport, dport=80, off=5, flags=flags, data=data)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(VIC), p=6, data=tcp)
    ip.len = 20 + len(tcp)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def test_labeller(tmp_path):
    frames = [
        frame(ATK, 1000, SYN), frame(ATK, 1000, SYN),                                         # SYN retransmitted
        frame(ATK, 1000, PSHACK, b"GET / HTTP/1.1\r\nX-a: b\r\n"),                            # slowloris
        frame(ATK, 2000, SYN), frame(ATK, 2000, PSHACK, b"GET / HTTP/1.1\r\n\r\n"),          # attacker, completed
        frame(ATK, 1000, SYN), frame(ATK, 1000, PSHACK, b"GET / HTTP/1.1\r\n\r\n"),          # port reused, completed
        frame(USER, 3000, SYN), frame(USER, 3000, PSHACK, b"GET / HTTP/1.1\r\nX\r\n"),       # not an attacker
    ]
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for i, b in enumerate(frames):
            w.writepkt(b, 100.0 + i)
    lab = SlowlorisLabeller(path, VIC, 80, False, {ATK})
    got = [lab.label(parse(100.0 + i, b)) for i, b in enumerate(frames)]
    assert got == [SLOW_HTTP] * 3 + [BENIGN] * 6
    assert lab.n_conns == 3 and len(lab.attack) == 1
    https = SlowlorisLabeller(path, VIC, 80, True, {ATK})        # HTTPS: every attacker connection
    assert [https.label(parse(100.0 + i, b)) for i, b in enumerate(frames)][:7] == [SLOW_HTTP] * 7
