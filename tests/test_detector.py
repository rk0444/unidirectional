import socket

import dpkt
import numpy as np

from src.engine.detector import Detector, bpf, protected, run, suspects
from src.features.window_features import FEATURES
from src.labels.window_labels import CLASSES

VICTIM, T0 = "10.10.0.10", 1_700_000_000.0
SLOW = CLASSES.index("SLOW_HTTP")


class Stub:
    """Windows with more than 20 packets are SLOW_HTTP at 0.95, others benign."""

    def predict(self, X):
        busy = X[:, FEATURES.index("pkt_count")] > 20
        P = np.zeros((len(X), len(CLASSES)))
        P[:, 0] = np.where(busy, 0.05, 0.95)
        P[:, SLOW] = 1 - P[:, 0]
        return P, np.where(busy, 0.7, 0.1), busy


def frame(src, dst=VICTIM, sport=40000, dport=80, flags=dpkt.tcp.TH_ACK):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
    ip.len = len(bytes(ip))
    return bytes(dpkt.ethernet.Ethernet(data=ip, type=dpkt.ethernet.ETH_TYPE_IP))


def traffic():
    """10 quiet seconds, 8 attack seconds (50 packets each, 2 sources), 15 quiet seconds."""
    out = []
    for s in range(33):
        busy = 10 <= s < 18
        for i in range(50 if busy else 2):
            src = ("198.51.100.7" if i % 5 else "198.51.100.8") if busy else "10.10.0.21"
            out.append((T0 + s + i / 60, frame(src, sport=40000 + i)))
    return out


def detect(packets):
    events = []
    det = Detector(Stub(), protected(["10.10.0.0/24"]), events.append)
    for ts, buf in packets:
        det.packet(ts, buf, 1)
    det.finish()
    return det, events


def test_sustained_attack_raises_incident_with_spec_payload_then_clears():
    _, ev = detect(traffic())
    states = [e["system_state"] for e in ev]
    assert states[:2] == ["WARNING", "INCIDENT"]          # 2nd attack window: S 0.545; 3rd: INCIDENT
    assert ev[1]["window_start_iso"] == "2023-11-14T22:13:32Z"
    assert states[-1] == "LEGITIMATE"                     # one closing event
    inc = ev[1]
    assert inc["threat_class"] == "SLOW_HTTP" and inc["p_attack"] == 0.95 and inc["dst_ip"] == VICTIM
    assert inc["window_start_iso"] == "2023-11-14T22:13:32Z" and inc["severity"] == "HIGH"   # S = 0.725 < 0.90
    assert len(inc["decision_buffer_scores"]) == 5 and inc["decision_buffer_scores"][-1] == 0.95
    assert inc["top_sources"][0] == {"src_ip": "198.51.100.7", "dst_port": 80, "proto": "TCP", "pkt_share": 0.8}
    assert inc["evidence"]["distinct_src_ports"] == 50 and inc["ed_resolution_used"] is True
    # SLOW_HTTP ranks by connections: .7 opened 40 of the 50, .8 the other 10
    assert [(x["src_ip"], x["connections"], x["ranked_by"], x["share"]) for x in inc["suspects"]] == [
        ("198.51.100.7", 40, "connections", 0.8), ("198.51.100.8", 10, "connections", 0.2)]
    assert inc["degraded_window"] is False and set(inc["edge_telemetry"]) == {
        "cpu_pct_of_core", "rss_mb", "pkt_cost_us_mean", "window_inference_ms", "drop_rate"}


def test_quiet_traffic_raises_no_event_and_unprotected_hosts_are_ignored():
    pk = [(T0 + s, frame("10.10.0.21")) for s in range(20)]
    pk += [(T0 + s + i / 100, frame("198.51.100.7", dst="8.8.8.8")) for s in range(20) for i in range(60)]
    _, ev = detect(sorted(pk, key=lambda x: x[0]))
    assert ev == []


def test_window_with_over_1_percent_drops_is_degraded():
    pk = traffic()
    det, ev = Detector(Stub(), protected(["10.10.0.0/24"]), []), []
    det.on_event = ev.append
    first = next(i for i, (ts, _) in enumerate(pk) if ts >= T0 + 12)
    for i, (ts, buf) in enumerate(pk):
        det.packet(ts, buf, 1, dropped=5 if i == first else 0)   # 5 drops against 50 packets in second 12
    det.finish()
    deg = [e for e in ev if e["degraded_window"]]
    assert [e["window_start_iso"] for e in deg] == ["2023-11-14T22:13:32Z"]
    assert deg[0]["edge_telemetry"]["drop_rate"] == round(5 / 55, 5)


def test_file_replay_through_threads_matches_direct_feed(tmp_path):
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf in traffic():
            w.writepkt(buf, ts)
    ev = []
    det = Detector(Stub(), protected(["10.10.0.0/24"]), ev.append)
    assert run(det, pcap=str(path)) == 0
    _, direct = detect(traffic())
    strip = lambda es: [{k: v for k, v in e.items() if k != "edge_telemetry"} for e in es]
    assert strip(ev) == strip(direct)


def test_protected_prefixes_and_bpf():
    p = protected(["10.10.0.0/24", "192.168.10.50/32"])
    assert p("10.10.0.99") and p("192.168.10.50") and not p("192.168.10.51")
    assert bpf(["10.10.0.0/24"]) == "ip and (dst net 10.10.0.0/24)"
    assert "pkt_count" in FEATURES


def test_capture_failure_is_reported_not_silent(tmp_path):
    det = Detector(Stub(), protected(["10.10.0.0/24"]), lambda e: None)
    run(det, pcap=str(tmp_path / "missing.pcap"))      # returns instead of hanging
    assert det.error.startswith("capture failed") and det.packets == 0


def test_processing_failure_is_reported_not_silent(tmp_path):
    class Broken:
        def predict(self, X):
            raise ValueError("bad model")
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf in traffic():
            w.writepkt(buf, ts)
    det = Detector(Broken(), protected(["10.10.0.0/24"]), lambda e: None)
    run(det, pcap=str(path))
    assert det.error.startswith("processing failed") and "bad model" in det.error


def test_suspects_rank_a_port_scanner_above_a_busier_client():
    # A web client sends 200 packets to port 80; a scanner sends 1 SYN to each of 50 ports.
    talkers = {"10.10.0.11": [200, 0, {80}, {50000, 50001}], "10.10.0.31": [50, 50, set(range(1, 51)), {40000}]}
    scan = suspects(talkers, "PORTSCAN")
    assert scan[0]["src_ip"] == "10.10.0.31" and scan[0]["dst_ports"] == 50 and scan[0]["ranked_by"] == "dst_ports"
    assert suspects(talkers, "VOLUMETRIC_DOS")[0]["src_ip"] == "10.10.0.11"     # a flood ranks by packets
    assert suspects({}, "PORTSCAN") == []
