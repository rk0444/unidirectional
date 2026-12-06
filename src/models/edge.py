"""Task 5.2: edge runtime models, NumPy + XGBoost only.

Unpickling the trained models needs scikit-learn, which imports SciPy's stats and optimize packages:
together with pandas that is about 100 MB of RSS that prediction never uses (reports/edge_benchmark.md).
So the trained models are exported once, on the dev machine, to plain arrays:

    python -m src.models.edge          # models/<kind>_<view>.joblib -> models/edge_<kind>_<view>.npz

and the runtime predicts from those. The .npz files hold arrays and a JSON string only (no pickle).
Exported probabilities are checked against the trained models (tests/test_edge.py, and on the real
test windows by the export itself).

EdgeModel.load(kind, view): kind dt | rf | xgb | fre | mean (mean of XGBoost and FRE, the decision model).
predict(X) -> (P, s_fuzzy, ambiguous) as MeanModel.predict, with X an (n, 37) array in FEATURES order.
"""
import json

import numpy as np

from src.features.window_features import FEATURES
from src.labels.window_labels import CLASSES
from src.models.fuzzy import inputs, memberships, s_fuzzy

COL = {f: i for i, f in enumerate(FEATURES)}
MARGIN, DISAGREE = 0.20, 0.50                     # as src/models/fre.py (checked by the parity test)


class Cols:
    """Feature-name access to an array in FEATURES order, for fuzzy.inputs."""

    def __init__(self, X):
        self.X = X

    def __getitem__(self, f):
        return self.X[:, COL[f]]


# ---- export (dev machine: these take the trained scikit-learn / XGBoost objects) ----------------------
def forest_arrays(estimators):
    """sklearn trees -> one flat node table; children are global indices, -1 at leaves."""
    trees = [e.tree_ for e in estimators]
    off = np.cumsum([0] + [t.node_count for t in trees])[:-1]
    child = lambda c, o: np.where(c < 0, -1, c + o)
    leaf = lambda t: t.value[:, 0, :] / t.value[:, 0, :].sum(1, keepdims=True)      # class shares per node
    return {"left": np.concatenate([child(t.children_left, o) for t, o in zip(trees, off)]),
            "right": np.concatenate([child(t.children_right, o) for t, o in zip(trees, off)]),
            "feat": np.concatenate([t.feature for t in trees]), "thr": np.concatenate([t.threshold for t in trees]),
            "value": np.concatenate([leaf(t) for t in trees]), "roots": off}


def check_classes(name, classes):
    if list(classes) != list(range(len(CLASSES))):
        raise ValueError(f"{name}: class order {list(classes)} is not CLASSES order")


def export(kind, obj, path):
    """obj: what models/<kind>_<view>.joblib holds."""
    meta, arrays = {"kind": kind}, {}
    if kind == "fre":
        if obj.stage != "fre":
            raise ValueError("only the full FRE stage is exported")
        check_classes("FRE", obj.classes_)
        arrays = {f"fre_{k}": v for k, v in forest_arrays(obj.rf.estimators_).items()}
        arrays.update(corners=obj.corners, mean=obj.scaler.mean_, scale=obj.scaler.scale_,
                      **{f"proto_{c}": obj.protos[c] for c in obj.classes_})
        meta.update(features=obj.features, alpha=obj.alpha)
    else:
        clf, meta["features"] = obj["model"], list(obj["features"])
        check_classes(kind, clf.classes_)
        if kind == "xgb":
            b = clf.get_booster()
            if getattr(clf, "best_iteration", None) is not None and clf.best_iteration + 1 < b.num_boosted_rounds():
                b = b[: clf.best_iteration + 1]             # as XGBClassifier.predict_proba
            b.feature_names = None                          # the runtime passes arrays
            arrays["booster"] = np.frombuffer(b.save_raw("ubj"), np.uint8)
        else:
            arrays.update(forest_arrays(clf.estimators_ if kind == "rf" else [clf]))
    np.savez_compressed(path, meta=np.array(json.dumps(meta)), **arrays)


# ---- runtime -----------------------------------------------------------------------------------------
class Forest:
    """predict_proba of a sklearn tree or forest from forest_arrays(): equal to sklearn's, which compares
    float32 features with float64 thresholds and averages the trees' class shares."""

    def __init__(self, a, prefix=""):
        self.left, self.right, self.feat, self.thr, self.value, self.roots = (
            a[prefix + k] for k in ("left", "right", "feat", "thr", "value", "roots"))

    def predict_proba(self, X):
        X = np.asarray(X, np.float32).astype(np.float64)
        node = np.repeat(self.roots[None], len(X), axis=0)
        rows = np.arange(len(X))[:, None]
        while True:
            inner = self.left[node] >= 0
            if not inner.any():
                return self.value[node].mean(1)
            go_left = X[rows, np.where(inner, self.feat[node], 0)] <= self.thr[node]
            node = np.where(inner, np.where(go_left, self.left[node], self.right[node]), node)


class XGB:
    def __init__(self, a):
        import xgboost                                     # only when an XGBoost model is used
        self.b = xgboost.Booster()
        self.b.load_model(bytearray(a["booster"].tobytes()))
        self.b.set_param({"nthread": 1})                   # live batches are a few rows (edge: 1 core)

    def predict_proba(self, X):
        return self.b.inplace_predict(np.ascontiguousarray(X, np.float32))


class FRE:
    def __init__(self, a, meta):
        self.forest = Forest(a, "fre_")
        self.corners, self.mean, self.scale, self.alpha = a["corners"], a["mean"], a["scale"], meta["alpha"]
        self.protos = [a[f"proto_{c}"] for c in range(len(CLASSES))]
        self.idx = [COL[f] for f in meta["features"]]

    def fuzzy(self, X):
        mu = memberships(inputs(Cols(X)), self.corners)
        return mu, s_fuzzy(mu)

    def predict(self, X):
        """(P, s_fuzzy, ambiguous) as FREModel.predict_proba(..., return_ambiguous=True) and FREModel._fuzzy."""
        F = X[:, self.idx]
        mu, s = self.fuzzy(X)
        P = self.forest.predict_proba(np.column_stack([F, mu, s]))
        top2 = np.sort(P, axis=1)[:, -2:]
        amb = (top2[:, 1] - top2[:, 0] < MARGIN) | (np.abs(s - (1 - P[:, 0])) > DISAGREE)
        if amb.any():
            Z = (F[amb] - self.mean) / self.scale
            d = np.column_stack([np.linalg.norm(Z[:, None] - p[None], axis=2).min(1) for p in self.protos])
            inv = 1 / (d + 1e-9)
            P = P.copy()
            P[amb] = self.alpha * P[amb] + (1 - self.alpha) * inv / inv.sum(1, keepdims=True)
        return P, s, amb


class EdgeModel:
    def __init__(self, parts):
        self.parts = parts                                 # kind -> runtime model

    @classmethod
    def load(cls, kind, view, root="models"):
        kinds = ("xgb", "fre") if kind == "mean" else (kind,)
        return cls({k: cls.part(f"{root}/edge_{k}_{view}.npz") for k in kinds})

    @staticmethod
    def part(path):
        with np.load(path, allow_pickle=False) as a:      # the constructors copy every array out
            meta = json.loads(str(a["meta"]))
            if meta["kind"] == "fre":
                return FRE(a, meta)
            m = XGB(a) if meta["kind"] == "xgb" else Forest(a)
        m.cols = [COL[f] for f in meta["features"]]
        return m

    def predict(self, X):
        X = np.asarray(X, np.float64)
        n = len(X)
        s, amb, Ps = np.zeros(n), np.zeros(n, bool), []
        for k, m in self.parts.items():
            if k == "fre":
                P, s, amb = m.predict(X)
            else:
                P = m.predict_proba(X[:, m.cols])
            Ps.append(P)
        return np.mean(Ps, axis=0), s, amb

    def predict_proba(self, X):
        return self.predict(X)[0]


def main():
    """Export every trained model and check it against the original on the test windows."""
    import joblib
    import pandas as pd
    from src.models.train import windows
    for view in ("roq", "roqedge"):
        te = windows(view)
        te = te[te["split"] == "test"]
        X = te[FEATURES].to_numpy(np.float64)
        for kind in ("dt", "rf", "xgb", "fre"):
            obj = joblib.load(f"models/{kind}_{view}.joblib")
            path = f"models/edge_{kind}_{view}.npz"
            export(kind, obj, path)
            if kind == "fre":
                ref = obj.predict_proba(te)
            else:
                ref = obj["model"].predict_proba(pd.DataFrame(X, columns=FEATURES)[obj["features"]])
            got = EdgeModel({kind: EdgeModel.part(path)}).predict_proba(X)
            diff = float(np.abs(got - ref).max())
            print(f"{path}: {len(X):,} test windows, max |P - P_trained| = {diff:.2e}", flush=True)
            if diff > 1e-5:
                raise SystemExit(f"{path} does not match the trained model")


if __name__ == "__main__":
    main()
