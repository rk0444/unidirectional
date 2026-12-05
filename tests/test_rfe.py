import pandas as pd

from src.models.rfe import blocks, choose


def test_choose_smallest_k_within_1pp_of_all_features():
    curve = {5: 0.80, 8: 0.85, 12: 0.895, 16: 0.90, 20: 0.91, 37: 0.904}
    assert choose(curve) == 12                       # 0.895 >= 0.904 - 0.01
    assert choose({5: 0.5, 8: 0.6, 12: 0.7, 16: 0.7, 20: 0.7, 30: 0.95, 37: 0.9}) == 30   # none close: best k


def test_blocks_are_5_minutes_per_source_and_day():
    df = pd.DataFrame({"source": ["cic"] * 3 + ["roq"], "part": ["Monday"] * 3 + ["run4"],
                       "window_start": [600.0, 899.0, 900.0, 600.0]})
    g = blocks(df).tolist()
    assert g[0] == g[1] and len(set(g)) == 3
