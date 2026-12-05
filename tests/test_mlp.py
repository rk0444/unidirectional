import numpy as np
import pandas as pd
import pytest

torch = pytest.importorskip("torch")          # dev image only

from src.models.mlp import MLP, net  # noqa: E402


def test_architecture_follows_the_spec():
    layers = [type(m).__name__ for m in net(12)]
    assert layers == ["Linear", "ReLU", "Dropout", "Linear", "ReLU", "Dropout", "Linear"]
    assert net(12)[0].in_features == 12 and net(12)[-1].out_features == 6


def toy(n=900, seed=0):
    r = np.random.default_rng(seed)
    y = np.repeat([0, 1, 4], n // 3)                       # BENIGN, VOLUMETRIC_DOS, PORTSCAN
    return pd.DataFrame({"a": r.normal(size=n) + 5 * (y > 0), "b": r.normal(size=n) * 1000 + 5000 * (y == 4),
                         "c": np.full(n, 7.0)}), y


def test_fit_predict_save_load(tmp_path):
    df, y = toy()
    m = MLP(["a", "b", "c"]).fit(df, y, df, y, log=lambda s: None)
    P = m.predict_proba(df)
    assert P.shape == (len(df), 6) and np.allclose(P.sum(1), 1, atol=1e-5)
    assert (P.argmax(1) == y).mean() > 0.9
    assert m.history[m.best_epoch - 1] == max(m.history)
    m.save(tmp_path / "m.pt")
    assert np.allclose(MLP.load(tmp_path / "m.pt").predict_proba(df), P, atol=1e-6)
