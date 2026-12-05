from src.labels.scan_labels import SCANNER, VICTIM, packet_label, run_start


def pkt(src):
    return (0.0, src, VICTIM, 40000, 80, 6, 60, (0, 1, 0, 0, 0, 0), 0)


def test_only_the_scanner_is_portscan():
    assert packet_label(pkt(SCANNER)) == "PORTSCAN"
    assert packet_label(pkt("10.10.0.11")) == "BENIGN"


def test_run_starts_at_the_baseline(tmp_path):
    (tmp_path / "scan_episodes.csv").write_text(
        "episode,round,style,args,start,end\n-1,-1,baseline,,100.5,220\n0,0,syn,-sS,220.1,250\n")
    assert run_start(tmp_path) == 100.5
