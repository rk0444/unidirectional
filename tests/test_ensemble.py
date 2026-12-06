import numpy as np

from src.models.ensemble import MeanModel


def test_mean_averages_class_probabilities_column_by_column():
    a = lambda df: np.array([[0.9, 0.1, 0, 0, 0, 0], [0.2, 0.8, 0, 0, 0, 0]])
    b = lambda df: np.array([[0.5, 0, 0.5, 0, 0, 0], [0.0, 1.0, 0, 0, 0, 0]])
    P = MeanModel([a, b]).predict_proba(None)
    assert np.allclose(P, [[0.7, 0.05, 0.25, 0, 0, 0], [0.1, 0.9, 0, 0, 0, 0]])
    assert np.allclose(P.sum(1), 1)


def test_predict_returns_mean_fuzzy_score_and_ed_flag():
    class Fre:
        def predict_proba(self, df, return_ambiguous=False):
            return np.array([[0.4, 0.6, 0, 0, 0, 0]]), np.array([True])

        def _fuzzy(self, df):
            return None, np.array([0.3])
    m = MeanModel([lambda df: np.array([[0.8, 0.2, 0, 0, 0, 0]])])
    m.fre = Fre()
    P, s, ed = m.predict(None)
    assert np.allclose(P, [[0.6, 0.4, 0, 0, 0, 0]]) and s[0] == 0.3 and ed[0]
