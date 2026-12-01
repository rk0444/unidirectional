"""Phase 1 task 1.3: dpkt header parser."""
import socket

import dpkt

from src.capture.parser import DLT_RAW, parse

A = socket.inet_aton


def ip_pkt(l4, p, offset=0, src="203.0.113.24", dst="192.168.10.50"):
    ip = dpkt.ip.IP(src=A(src), dst=A(dst), p=p, data=l4)
    ip.offset = offset
    ip.len = 20 + len(bytes(l4) if not isinstance(l4, bytes) else l4)
    return ip


def eth(ip, **kw):
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip, **kw))


def test_tcp_record_matches_spec_example():
    tcp = dpkt.tcp.TCP(sport=49152, dport=80, off=5,
                       flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=b"y" * 28)
    rec = parse(1.5, eth(ip_pkt(tcp, 6)))
    assert rec == (1.5, "203.0.113.24", "192.168.10.50", 49152, 80, 6, 68, (0, 1, 0, 0, 1, 0), 28)


def test_payload_len_uses_headers_when_truncated():
    tcp = dpkt.tcp.TCP(sport=1, dport=80, off=5, flags=dpkt.tcp.TH_SYN, data=b"z" * 500)
    buf = eth(ip_pkt(tcp, 6))[:14 + 20 + 20]             # snaplen cut after the TCP header
    rec = parse(0.0, buf)
    assert rec[6] == 540 and rec[8] == 500 and rec[7] == (1, 0, 0, 0, 0, 0)


def test_udp_and_raw_linktype():
    udp = dpkt.udp.UDP(sport=53, dport=5353, data=b"q" * 12)
    udp.ulen = 8 + 12
    ip = ip_pkt(udp, 17)
    rec = parse(0.0, bytes(ip), linktype=DLT_RAW[1])
    assert rec[3:9] == (53, 5353, 17, 40, (0,) * 6, 12)


def test_vlan_tagged_frame():
    tcp = dpkt.tcp.TCP(sport=5, dport=22, off=5, flags=dpkt.tcp.TH_SYN)
    ip = ip_pkt(tcp, 6)
    tag = dpkt.ethernet.VLANtag8021Q(id=10)
    buf = bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_8021Q, vlan_tags=[tag], data=ip))
    assert parse(0.0, buf)[3:5] == (5, 22)


def test_non_first_fragment_has_zero_ports():
    frag = ip_pkt(b"\x00" * 80, 6, offset=1480)          # 185*8 bytes, no transport header
    rec = parse(0.0, eth(frag))
    assert rec[3:9] == (0, 0, 6, 100, (0,) * 6, 0)


def test_non_ip_and_garbage_return_none():
    arp = bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_ARP, data=dpkt.arp.ARP()))
    assert parse(0.0, arp) is None
    assert parse(0.0, b"\x00" * 5) is None


def test_mutated_frames_never_raise():
    # parse() sees untrusted bytes: malformed input must give None or a sane record, never an exception
    import random
    rng = random.Random(1)
    tcp = dpkt.tcp.TCP(sport=1, dport=80, off=5, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=b"a" * 40)
    good = eth(ip_pkt(tcp, 6))
    for _ in range(20000):
        b = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        b = bytes(b[:rng.randint(0, len(b))])
        for rec in (parse(0.0, b), parse(0.0, b[14:], DLT_RAW[1])):
            if rec is not None:
                assert 0 <= rec[3] < 65536 and 0 <= rec[4] < 65536 and rec[6] >= 0 and rec[8] >= 0
