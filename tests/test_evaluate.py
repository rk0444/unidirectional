import numpy as np
import pandas as pd

from src.models.evaluate import metrics, sets


def test_sets_route_test_and_holdout_rows():
    df = pd.DataFrame({"split": ["test", "test", "test", "holdout", "holdout", "train"],
                       "source": ["cic", "roqedge", "scanedge", "slowloris", "roqedge", "cic"],
                       "part": ["Friday", "run4", "run1", "man_if", "run4", "Monday"]})
    s = sets(df, "roqedge")
    assert len(s["test"]) == 3 and len(s["test/without_scan"]) == 2 and len(s["test/scanedge"]) == 1 and len(s["test/roqedge"]) == 1
    assert len(s["holdout/slowloris_man_if"]) == 1 and len(s["holdout/roq"]) == 1


def test_metrics_only_report_classes_present():
    y = np.array([0, 0, 3, 3])
    P = np.eye(6)[[0, 3, 3, 0]]
    m = metrics(y, P)
    assert set(m["recall"]) == {"BENIGN", "ROQ"} and m["benign_fpr"] == 0.5 and m["macro_f1"] == 0.5
