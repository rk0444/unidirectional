import pandas as pd

from src.models.flow_baseline import feature_sets, flow_split


def test_forward_only_excludes_both_direction_features():
    s = feature_sets(["flow_id", "dst_port", "fwd_pkt_cnt", "fwd_pkt_per_s", "bwd_pkt_cnt", "pkt_len_max", "label"])
    assert s["all"] == ["fwd_pkt_cnt", "fwd_pkt_per_s", "bwd_pkt_cnt", "pkt_len_max"]
    assert s["fwd"] == ["fwd_pkt_cnt"]
    assert s["fwd_any"] == ["fwd_pkt_cnt", "fwd_pkt_per_s"]


def test_flow_crossing_a_split_boundary_is_purged():
    plan = {"intervals": [[0, 100, "train"], [100, 200, "test"]], "purge": [[100, 110]], "holdout": []}
    start = pd.Series([10, 95, 105, 150]) * 1_000_000
    end = pd.Series([20, 120, 115, 160]) * 1_000_000
    assert list(flow_split(start, end, plan)) == ["train", "purge", "purge", "test"]
