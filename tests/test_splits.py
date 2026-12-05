"""Temporal splits: 70/10/20 by time, attack periods cut on their own, purge gaps, hold-outs."""
import pandas as pd

from src.datasets.splits import assign, attack_periods, plan, roq_holdout

PURGE = 60


def frame(n, attack=()):
    return pd.DataFrame({"window_start": range(n),
                         "label": ["PORTSCAN" if t in attack else "BENIGN" for t in range(n)]})


def test_plain_cut_and_purge():
    df = frame(10_000)
    p = plan(df)
    assert [s for *_, s in p["intervals"]] == ["train", "val", "test"]
    assert p["purge"] == [[7000.0, 7000.0 + PURGE], [8000.0, 8000.0 + PURGE]]
    s = pd.Series(assign(df, p))
    assert s.value_counts().to_dict() == {"train": 7000, "test": 2000 - PURGE, "val": 1000 - PURGE, "purge": 2 * PURGE}
    assert (s[7000:7060] == "purge").all() and s[7060] == "val"


def test_attack_period_reaches_every_split():
    df = frame(10_000, attack=range(1000, 2000))          # attack entirely in the day's train part
    s = pd.Series(assign(df, plan(df)))
    att = s[df["label"] == "PORTSCAN"]
    assert set(att) == {"train", "val", "test", "purge"}
    assert att.value_counts()["test"] == 200 - PURGE      # last 20% of the period, after its purge gap
    assert s[2000] == "purge" and s[2060] == "train"      # back to the day's split, purged on the change


def test_short_attack_and_holdout():
    df = frame(10_000, attack=range(1000, 1100))          # < 10 min: follows the day's split
    p = plan(df, holdout=[(5000, 5100)])
    s = pd.Series(assign(df, p))
    assert set(s[1000:1100]) == {"train"}
    assert set(s[5000:5100]) == {"holdout"} and s[5100] == "train"


def test_adjacent_classes_split_separately():
    df = frame(20_000, attack=range(1000, 4000))          # PORTSCAN period ...
    df.loc[4300:6299, "label"] = "VOLUMETRIC_DOS"         # ... then another class 5 min later
    s = pd.Series(assign(df, plan(df)))
    for cls in ("PORTSCAN", "VOLUMETRIC_DOS"):
        assert {"train", "val", "test"} <= set(s[df["label"] == cls])


def test_short_trace_params():
    df = frame(600, attack=range(100, 400))               # 5 min attack in a 10 min trace
    s = pd.Series(assign(df, plan(df, purge_s=10, min_period=60)))
    assert {"train", "val", "test"} <= set(s[df["label"] == "PORTSCAN"])


def test_cut_ignores_excluded_tail():
    df = frame(10_000)
    df.loc[5000:, "label"] = "EXCLUDE"                    # e.g. Thursday afternoon
    s = pd.Series(assign(df, plan(df)))
    assert {"train", "val", "test"} <= set(s[df["label"] == "BENIGN"])


def test_roq_holdout_spans_episode_plus_ctx():
    df = pd.DataFrame({"window_start": [10, 11, 12, 30, 31], "episode": [1, 1, 1, 2, 2],
                       "T": [4.0, 4.0, 4.0, 1.0, 1.0], "ON": [0.1, 0.1, 0.1, 0.1, 0.1]})
    assert roq_holdout(df) == [(10, 23)]


def test_attack_period_ends_where_a_new_tool_starts():
    hulk_end, goldeneye = 1499263620, 1499263800        # 3 min apart, same class
    t = list(range(hulk_end - 700, hulk_end)) + list(range(goldeneye, goldeneye + 540))
    df = pd.DataFrame({"window_start": [float(x) for x in t], "label": "VOLUMETRIC_DOS"})
    assert [(a, b) for a, b, _ in attack_periods(df, 300)] == [(hulk_end - 700, hulk_end), (goldeneye, goldeneye + 540)]


def test_stray_tail_windows_do_not_stretch_the_period():
    t = list(range(1000, 2000)) + list(range(2300, 2310))       # attack, then a few stray windows
    df = pd.DataFrame({"window_start": [float(x) for x in t], "label": "VOLUMETRIC_DOS"})
    (a, b, last), = attack_periods(df, 300, 0.95)
    assert a == 1000 and 1900 < b < 2000 and last == 2310


def test_no_attack_window_trains_after_its_own_test_part():
    df = frame(10_000, attack=[*range(1000, 2000), *range(2300, 2310)])     # tail in the day's train part
    s = pd.Series(assign(df, plan(df, end_q=0.95)))
    att = s[df["label"] == "PORTSCAN"]
    first_test = att[att == "test"].index.min()
    assert set(att.loc[first_test:]) == {"test"} and s[2310] == "purge"
