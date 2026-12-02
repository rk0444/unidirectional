"""RoQ testbed labels: attack packets and episode spans from the attackers' burst logs."""
from src.labels.roq_labels import BENIGN, ROQ, Episodes, packet_label

NOFL = (0, 0, 0, 0, 0, 0)


def test_packet_label():
    assert packet_label((0, "1.2.3.4", "10.10.0.10", 5, 9999, 17, 1028, NOFL, 1000)) == ROQ   # spoofed source too
    assert packet_label((0, "10.10.0.11", "10.10.0.10", 5, 5201, 6, 1500, NOFL, 1448)) == BENIGN
    assert packet_label((0, "10.10.0.11", "10.10.0.10", 5, 9999, 6, 60, NOFL, 0)) == BENIGN   # TCP to 9999


def test_episode_span_from_burst_logs(tmp_path):
    (tmp_path / "schedule.csv").write_text(
        "episode,round,T,ON,attackers,spoof,start,end\n0,0,2,0.3,3,1,100,120\n1,0,1,0.1,1,0,130,150\n")
    (tmp_path / "bursts_attacker1.csv").write_text(
        "episode,burst_start,burst_end\n0,100.01,100.31\n0,118.0,118.3\n1,130.0,130.1\n1,149.0,149.1\n")
    (tmp_path / "bursts_attacker2.csv").write_text("episode,burst_start,burst_end\n0,99.99,100.30\n")
    eps = Episodes(tmp_path)
    assert eps.at(99.995)["episode"] == "0"            # earliest burst start over all attackers
    assert eps.at(110.0)["T"] == "2"                   # between bursts: still the episode
    assert eps.at(118.34)["ON"] == "0.3"               # last burst end + DRAIN (queue drain), inclusive
    assert eps.at(119.0) is None                       # after the last burst: the episode is over
    assert eps.at(125.0) is None
    assert eps.at(149.1)["episode"] == "1" and eps.at(149.16) is None
    assert eps.at(50.0) is None
    assert eps.run_start == 99.99 - 300
