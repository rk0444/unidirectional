"""Ground-truth packet labels for the distributed Slowloris traces (Zenodo 10.5281/zenodo.8316038).

The traces ship without labels. The authors' generator (gerar_base_v4.py in Zenodo
record 23602955) defines an attack connection as: a TCP connection from a listed
attacker address to the victim port whose HTTP request never completed (header
end "\\r\\n\\r\\n" plus a body reaching Content-Length); on the HTTPS trace, every
attacker connection. That rule is ported here. Connections are split at each
client SYN, like Wireshark's tcp.stream.

Payload is read only in this offline labelling pass; the detector never sees it.
"""
import re

import dpkt

from src.capture.parser import parse
from src.capture.pcap_reader import iter_pcap

SLOW_HTTP, BENIGN = "SLOW_HTTP", "BENIGN"

# file stem -> (victim, port, https, attacker IPs); attacker lists from gerar_base_v4.py FONTES
TRACES = {
    "emulated": ("192.168.7.2", 80, False, {"192.168.4.2", "192.168.5.2", "192.168.6.2"}),
    "lan": ("10.107.0.55", 8080, False, {"10.103.0.26", "10.102.0.253", "10.103.0.7"}),
    "man_if": ("192.168.200.2", 8080, False,
               {"200.129.176.42", "179.253.172.47", "177.79.29.75", "177.79.33.21"}),
    "man_pal": ("192.168.1.26", 443, True,
                {"179.155.153.205", "179.105.175.44", "179.155.155.169", "191.31.173.9"}),
}
CONTENT_LENGTH = re.compile(rb"content-length: *(\d+)", re.I)
MAX_KEEP = 20000             # bytes of client payload kept per connection, as in the authors' script


def request_complete(data: bytes) -> bool:
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return False                                    # slow header (classic Slowloris)
    m = CONTENT_LENGTH.search(head)
    return not m or len(body) >= int(m.group(1))        # slow body otherwise


class ConnTracker:
    """Numbers the connections of each client (ip, port): a SYN without ACK opens the next one,
    unless the current connection has seen only SYNs so far (a retransmitted SYN)."""

    def __init__(self):
        self.n = {}                                     # (ip, port) -> [conn index, saw a non-SYN packet]

    def conn(self, src, sport, syn_only):
        k = (src, sport)
        s = self.n.get(k)
        if s is None:
            s = self.n[k] = [0, False]
        elif syn_only and s[1]:
            s[0] += 1
            s[1] = False
        if not syn_only:
            s[1] = True
        return (src, sport, s[0])


class SlowlorisLabeller:
    def __init__(self, pcap_path, victim, port, https, attackers):
        self.victim, self.port, self.attackers = victim, port, attackers
        payload, tracker = {}, ConnTracker()
        for _, ts, buf, lt in iter_pcap(pcap_path):
            p = parse(ts, buf, lt)
            if not self._is_attacker_pkt(p):
                continue
            c = tracker.conn(p[1], p[3], p[7][0] and not p[7][1])
            data = payload.setdefault(c, bytearray())
            if not https and len(data) < MAX_KEEP:
                ip = dpkt.ethernet.Ethernet(buf).data if lt == 1 else dpkt.ip.IP(buf)
                if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.tcp.TCP):
                    data += ip.data.data
        self.attack = {c for c, d in payload.items() if https or not request_complete(bytes(d))}
        self.n_conns = len(payload)
        self.tracker = ConnTracker()                    # fresh numbering for the labelling pass

    def _is_attacker_pkt(self, p):
        return (p is not None and p[5] == 6 and p[2] == self.victim and p[4] == self.port
                and p[1] in self.attackers)

    def label(self, p):
        """Call on every parsed packet, in capture order (keeps the connection numbering in step)."""
        if not self._is_attacker_pkt(p):
            return BENIGN
        c = self.tracker.conn(p[1], p[3], p[7][0] and not p[7][1])
        return SLOW_HTTP if c in self.attack else BENIGN
