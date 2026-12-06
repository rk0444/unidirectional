"""Task 5.2: exported edge models predict exactly as the trained ones; the runtime path has no sklearn/pandas."""
import subprocess
import sys

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from src.features.window_features import FEATURES
from src.labels.window_labels import CLASSES
from src.models import fre as fre_mod
from src.models.edge import DISAGREE, MARGIN, EdgeModel, export
from src.models.fre import FREModel


@pytest.fixture(scope="module")
def data():
    rng = np.random.default_rng(0)
    n = 600
    X = pd.DataFrame(rng.gamma(2.0, 20.0, (n, len(FEATURES))), columns=FEATURES)
    X["h_5tuple_norm"] = rng.random(n)
    y = np.arange(n) % len(CLASSES)
    X.loc[y == 1, "pkt_count"] *= 5                    # some signal, so the trees are not trivial
    return X, y


@pytest.mark.parametrize("kind", ["dt", "rf", "xgb"])
def test_tree_models_match(kind, data, tmp_path):
    X, y = data
    feats = FEATURES[:12]
    clf = {"dt": DecisionTreeClassifier(max_depth=8, random_state=0),
           "rf": RandomForestClassifier(20, max_depth=8, random_state=0),
           "xgb": XGBClassifier(n_estimators=20, max_depth=4)}[kind].fit(X[feats], y)
    path = tmp_path / f"edge_{kind}.npz"
    export(kind, {"model": clf, "features": feats}, path)
    got = EdgeModel({kind: EdgeModel.part(path)}).predict_proba(X.to_numpy())
    np.testing.assert_allclose(got, clf.predict_proba(X[feats]), atol=1e-6)


def test_fre_matches(data, tmp_path):
    X, y = data
    m = FREModel(FEATURES[:10], {"n_estimators": 15, "max_depth": 8}).fit(X, y)
    path = tmp_path / "edge_fre.npz"
    export("fre", m, path)
    P, s, amb = EdgeModel({"fre": EdgeModel.part(path)}).predict(X.to_numpy())
    P0, amb0 = m.predict_proba(X, return_ambiguous=True)
    np.testing.assert_allclose(P, P0, atol=1e-9)
    np.testing.assert_allclose(s, m._fuzzy(X)[1], atol=1e-12)
    assert (amb == amb0).all() and amb.any()           # the ED branch ran
    assert (MARGIN, DISAGREE) == (fre_mod.MARGIN, fre_mod.DISAGREE)


def test_runtime_imports_neither_sklearn_nor_pandas():
    code = ("import sys, src.engine.detector, src.models.edge, src.dashboard.server; "
            "bad = [m for m in ('sklearn', 'pandas') if m in sys.modules]; assert not bad, bad")
    subprocess.run([sys.executable, "-c", code], check=True)
