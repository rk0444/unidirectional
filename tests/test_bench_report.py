"""Task 5.2: throughput-run summary (testbed/bench/report.py)."""
from testbed.bench.report import rounds, summarise

LOG = """ROUND rate=1000 loops=1 start=100.0
Actual: 3000 packets (1 bytes) sent in 3.00 seconds
Rated: 1.0 Bps, 0.01 Mbps, 1000.00 pps
END 103.0
ROUND rate=5000 loops=1 start=120.0
Actual: 15000 packets (1 bytes) sent in 3.00 seconds
Rated: 1.0 Bps, 0.01 Mbps, 5000.00 pps
END 123.0
"""


def sample(t, packets, dropped=0, backlog=0, cpu=50):
    return {"t": t, "health": {"packets": packets, "dropped": dropped, "backlog": backlog},
            "telemetry": {"cpu_pct_of_core": cpu, "rss_mb": 150}}


def test_rounds_and_summary(tmp_path):
    log = tmp_path / "replay.log"
    log.write_text(LOG)
    rs = rounds(log)
    assert [(r["rate"], r["sent"], r["end"]) for r in rs] == [(1000, 3000, 103.0), (5000, 15000, 123.0)]
    samples = [sample(99, 0), sample(102, 2000, backlog=10), sample(104, 3000),           # round 1: keeps up
               sample(119, 3000), sample(122, 9000, 100, backlog=5000, cpu=100),        # round 2: falls behind
               sample(124, 12000, 100, backlog=3000, cpu=100), sample(127, 17900, 100)]
    a, b = summarise(samples, rs)
    assert (a["processed"], a["dropped"], a["unseen"], a["lag_s"], a["sustained"]) == (3000, 0, 0, 1.0, True)
    assert (b["processed"], b["dropped"], b["backlog_max"], b["lag_s"], b["sustained"]) == (14900, 100, 5000, 4.0, False)
    assert b["drop_pct"] == round(100 * 100 / 15000, 3) and b["cpu_median"] == 100
