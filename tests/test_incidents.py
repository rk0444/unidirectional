import numpy as np
import pandas as pd

from src.datasets.splits import TOOL_STARTS
from src.engine.incidents import episodes, metrics, replay


def frame(labels, dst="v", start=0, source="s", split="test"):
    return pd.DataFrame({"source": source, "part": "p", "split": split, "dst": dst,
                         "window_start": np.arange(start, start + len(labels)), "label": labels})


def test_sustained_attack_detected_in_3_seconds_and_benign_stays_quiet():
    df = frame(["BENIGN"] * 20 + ["ROQ"] * 10 + ["BENIGN"] * 20)
    p = np.where(df["label"] == "ROQ", 0.95, 0.05)
    m = metrics(df, replay(df, p))
    assert m["episodes"] == 1 and m["detection_rate"] == 1 and m["delay_p50"] == 3
    assert m["false_incidents"] == 0
    assert m["incident_fpr"] == 4 / 40          # clear-down: 2 windows above theta_W, then 3 calm ones (the 3rd clears)
    assert m["incident_fpr_clean"] == 0         # those 4 are the attack's tail


def test_benign_burst_is_a_false_incident():
    df = frame(["BENIGN"] * 30)
    p = np.r_[np.full(10, 0.05), np.full(6, 0.95), np.full(14, 0.05)]
    m = metrics(df, replay(df, p))
    assert m["false_incidents"] == 1 and m["episodes"] == 0
    assert m["false_per_host_hour"] == 3600 / 30


def test_missed_episode_counts_as_infinite_delay():
    df = frame(["SLOW_HTTP"] * 5 + ["BENIGN"] * 5)
    m = metrics(df, replay(df, np.full(10, 0.1)))
    assert m["detection_rate"] == 0 and m["delay_p50"] == np.inf


def test_episodes_merge_short_gaps_only():
    df = frame(["PORTSCAN"] * 3 + ["BENIGN"] * 5 + ["PORTSCAN"] * 3 + ["BENIGN"] * 15 + ["PORTSCAN"] * 2)
    e = episodes(df)
    assert list(e["start"]) == [0, 26] and list(e["end"]) == [10, 27] and list(e["windows"]) == [6, 2]


def test_cic_episode_is_one_tool_run_and_fragments_are_kept_apart():
    t0 = TOOL_STARTS[3] + 100                                    # inside one CIC tool's run
    df = frame(["SLOW_HTTP"] * 5 + ["BENIGN"] * 30 + ["SLOW_HTTP"] * 5, start=t0, source="cic")
    assert list(episodes(df)["windows"]) == [10]
    p = np.r_[np.full(5, 0.05), np.full(30, 0.05), np.full(5, 0.95)]
    m = metrics(df, replay(df, p))
    assert m["episodes"] == 1 and m["detected"] == 1 and m["delay_p50"] == 38
    assert m["fragments"] == 2 and m["fragments_detected"] == 1


def test_cic_runs_of_different_tools_stay_apart():
    t0 = TOOL_STARTS[3] - 5
    df = frame(["SLOW_HTTP"] * 10, start=t0, source="cic")
    assert list(episodes(df)["windows"]) == [5, 5]


def test_blips_are_counted_apart_from_episodes():
    df = frame(["BENIGN"] * 5 + ["PORTSCAN"] * 2 + ["BENIGN"] * 20)
    m = metrics(df, replay(df, np.full(27, 0.05)))
    assert m["episodes"] == 0 and m["blips"] == 1 and m["blips_detected"] == 0


def test_replay_keeps_captures_and_destinations_apart():
    a = frame(["BENIGN"] * 10, dst="a")
    b = frame(["BENIGN"] * 10, dst="b")
    df = pd.concat([a, b], ignore_index=True)
    p = np.r_[np.full(10, 0.95), np.full(10, 0.05)]
    s = replay(df, p)
    assert "INCIDENT" in s[:10] and "INCIDENT" not in s[10:]
