import numpy as np
from sklearn.model_selection import GroupKFold, cross_val_score

from src.models.tune import fit_params, make, smote_target


def test_smote_target_raises_small_attack_classes_to_10_percent_of_benign():
    y = np.array([0] * 1000 + [1] * 50 + [2] * 200 + [4] * 7)      # class 3 absent
    assert smote_target(y) == {1: 100, 4: 100}


def test_strategies_build_the_right_pipeline():
    assert [s for s, _ in make("RF", "smote").steps] == ["smote", "clf"]
    assert make("DT", "none").named_steps["clf"].class_weight is None
    assert make("DT", "weights").named_steps["clf"].class_weight == "balanced"
    y = np.array([0, 0, 0, 1])
    assert np.allclose(fit_params("XGB", "weights", y)["clf__sample_weight"], [2 / 3] * 3 + [2])
    assert fit_params("RF", "weights", y) == {}


def test_smote_and_xgb_weights_run_inside_blocked_folds():
    rng = np.random.default_rng(0)
    y = np.array([0] * 300 + [1] * 30 + [2] * 30)
    X = rng.normal(size=(len(y), 3)) + 4 * y[:, None]     # well separated: only checks it runs
    g = np.arange(len(y)) % 5
    for name, st in (("RF", "smote"), ("XGB", "weights")):
        s = cross_val_score(make(name, st), X, y, groups=g, cv=GroupKFold(5), scoring="f1_macro",
                            params=fit_params(name, st, y))
        assert s.mean() > 0.8
