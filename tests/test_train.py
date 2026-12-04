import numpy as np

from src.models.train import CLASSES, score


def test_score():
    y = [0, 0, 0, 0, 3, 3]
    pred = [0, 0, 0, 3, 3, 0]
    m = score(y, np.eye(len(CLASSES))[pred])
    assert m["benign_fpr"] == 0.25
    assert m["per_class"].loc["ROQ", "recall"] == 0.5
    assert m["per_class"].loc["ROQ", "precision"] == 0.5
    assert np.isclose(m["macro_f1"], (0.75 + 0.5) / 2)      # absent classes do not count as 0
