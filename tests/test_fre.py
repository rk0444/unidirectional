import numpy as np
import pandas as pd

from src.models.fre import FREModel, U, OUT_SETS, memberships, s_fuzzy, trap


def test_trap_shape_and_shoulders():
    assert np.allclose(trap([0, 1, 2, 3, 4, 5], 1, 2, 3, 4), [0, 0, 1, 1, 0, 0])
    assert np.allclose(trap([1.5, 3.5], 1, 2, 3, 4), [0.5, 0.5])
    assert np.allclose(trap([0, 1, 2, 3], 1, 1, 2, 2), [0, 1, 1, 0])       # tied corners inside: crisp edges
    assert np.allclose(trap([0, 1, 3], 1, 1, 2, 2, open_left=True), [1, 1, 0])
    assert np.allclose(trap([0, 3, 9], 1, 2, 3, 3, open_right=True), [0, 1, 1])
    assert np.allclose(trap([5, 5], 5, 5, 5, 5), [1, 1])                   # all corners equal


def test_low_and_high_stay_on_beyond_the_training_range():
    corners = np.tile([0., 1, 2, 3, 4, 5], (3, 1))
    mu = memberships(np.array([[-1., -1, -1], [9, 9, 9]]), corners)
    assert np.allclose(mu[0], [1, 0, 0] * 3) and np.allclose(mu[1], [0, 0, 1] * 3)
    assert (s_fuzzy(mu) > 0).all()                                          # a rule always fires


def mu(e, v):
    """Degrees with crisp E and V sets (0 low, 1 medium, 2 high); B unused by the rules."""
    m = np.zeros((1, 9))
    m[0, e], m[0, 3 + v] = 1, 1
    return m


def centroid(s):
    return (trap(U, *s) @ U) / trap(U, *s).sum()


def test_rules_follow_the_spec_table():
    low, med, high = (centroid(s) for s in OUT_SETS)
    assert np.isclose(s_fuzzy(mu(e=0, v=2))[0], high)       # high volume, low entropy: flood
    assert np.isclose(s_fuzzy(mu(e=2, v=0))[0], med)        # low volume, high entropy: distributed slow
    assert np.isclose(s_fuzzy(mu(e=1, v=1))[0], low)
    assert s_fuzzy(np.zeros((1, 9)))[0] == 0                  # no rule fires


def toy(n=600, seed=0):
    r = np.random.default_rng(seed)
    y = np.repeat([0, 1, 2], n // 3)
    df = pd.DataFrame({"a": r.normal(size=n) + 3 * y, "b": r.normal(size=n),
                       "h_5tuple_norm": r.uniform(size=n), "pkt_count": r.integers(0, 1000, n),
                       "subbin_cv": r.uniform(0, 3, n)})
    return df, y


def test_fre_stages_fit_and_predict():
    df, y = toy()
    for stage in ("rf", "fuzzy", "fre"):
        m = FREModel(["a", "b"], {"n_estimators": 20}, stage).fit(df, y)
        P, amb = m.predict_proba(df, return_ambiguous=True)
        assert P.shape == (len(df), 3) and np.allclose(P.sum(1), 1)
        assert (P.argmax(1) == y).mean() > 0.9
        assert stage == "fre" or not amb.any()
    assert all(p.shape == (5, 2) for p in m.protos.values())


def test_ed_only_changes_ambiguous_windows():
    df, y = toy()
    m = FREModel(["a", "b"], {"n_estimators": 20}, "fre", alpha=0).fit(df, y)
    P, amb = m.predict_proba(df, return_ambiguous=True)
    P_rf = m.rf.predict_proba(m._rf_input(df)[0])
    assert np.allclose(P[~amb], P_rf[~amb])
    assert np.allclose(P[amb], m.ed_proba(df[amb]))
