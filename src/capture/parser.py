"""Header-only packet parser (dpkt), shared by the PCAP and live-capture paths.

parse() turns one captured frame into the record WindowAggregator.push expects:
    (ts, src, dst, sport, dport, proto, ip_len, flags6, payload_len)
flags6 = (SYN, ACK, FIN, RST, PSH, URG) as 0/1. Payload bytes are never read.
"""
import socket

import dpkt

DLT_EN10MB = 1
DLT_RAW = (12, 101)          # raw IPv4/IPv6; the numeric value differs by platform
NO_FLAGS = (0, 0, 0, 0, 0, 0)


def parse(ts: float, buf: bytes, linktype: int = DLT_EN10MB):
    """Return the packet record, or None for non-IPv4 / malformed frames.

    Fragments: a non-first fragment (offset > 0) is counted, with ports 0, no
    flags and payload_len 0, since its transport header is in the first fragment.
    A first fragment too short to hold the transport header gets the same treatment.
    """
    try:
        if linktype == DLT_EN10MB:
            ip = dpkt.ethernet.Ethernet(buf).data      # dpkt strips 802.1Q tags
        elif linktype in DLT_RAW:
            ip = dpkt.ip.IP(buf)
        else:
            raise ValueError(f"unsupported linktype {linktype}")
    except (dpkt.UnpackError, dpkt.NeedData):
        return None
    # shortcut: IPv4 only (CIC-IDS2017 and the testbed are IPv4); add dpkt.ip6 if IPv6 targets appear.
    if not isinstance(ip, dpkt.ip.IP):
        return None

    # IP total length from the header; 0 only with TSO, which the spec disables, so fall back.
    ip_len = ip.len or len(ip)
    hdr = ip.hl * 4
    l4 = ip.data
    sport = dport = payload_len = 0
    flags = NO_FLAGS
    if isinstance(l4, dpkt.tcp.TCP):
        sport, dport = l4.sport, l4.dport
        f = l4.flags
        flags = (
            (f >> 1) & 1,  # SYN
            (f >> 4) & 1,  # ACK
            f & 1,         # FIN
            (f >> 2) & 1,  # RST
            (f >> 3) & 1,  # PSH
            (f >> 5) & 1,  # URG
        )
        # From header lengths, so it stays correct when the snaplen truncates the payload.
        payload_len = max(0, ip_len - hdr - l4.off * 4)
    elif isinstance(l4, dpkt.udp.UDP):
        sport, dport = l4.sport, l4.dport
        payload_len = max(0, ip_len - hdr - 8)
    elif ip.offset == 0 and not isinstance(l4, bytes):
        payload_len = max(0, ip_len - hdr)            # ICMP and other protocols
    return (ts, socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst),
            sport, dport, ip.p, ip_len, flags, payload_len)
