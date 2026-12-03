"""EDA signature score: AUC in the expected direction."""
import numpy as np

from src.datasets.eda import auc, verdict


def test_auc_direction_and_verdict():
    hi, lo = np.array([5.0, 6, 7]), np.array([1.0, 2, 3])
    assert auc(hi, lo, ">") == 1.0 and auc(hi, lo, "<") == 0.0
    assert [verdict(a) for a in (0.9, 0.6, 0.5)] == ["confirmed", "weak", "rejected"]
