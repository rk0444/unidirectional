"""Decision model: mean of the XGBoost and FRE class probabilities (Design Spec §4, step 3).

XGBoost alone calls 43-46% of the unseen MAN-IF network's benign seconds an attack (reports/evaluation.md);
FRE barely does. Averaging keeps XGBoost's recall on the test split and cuts those false incidents
(reports/incidents.md). Built from the saved task 3.5 models; no file of its own.

Usage (repo root): python -m src.models.ensemble   # window-level metrics of the mean, both views
"""
import joblib
import numpy as np

from src.labels.window_labels import CLASSES


class MeanModel:
    def __init__(self, models):
        """models: callables df -> class-probability matrix with columns in CLASSES order."""
        self.models = models

    @classmethod
    def load(cls, view):
        xgb = joblib.load(f"models/xgb_{view}.joblib")
        fre = joblib.load(f"models/fre_{view}.joblib")
        for name, c in (("XGBoost", xgb["model"].classes_), ("FRE", fre.classes_)):
            if list(c) != list(range(len(CLASSES))):           # the mean is only valid with aligned columns
                raise ValueError(f"{name} columns {list(c)} do not follow CLASSES")
        fre.rf.n_jobs = 1                    # live batches are a few rows: a thread pool costs ~4x (edge: 1 core)
        xgb["model"].set_params(n_jobs=1)
        m = cls([lambda df: xgb["model"].predict_proba(df[xgb["features"]]), fre.predict_proba])
        m.fre = fre
        return m

    def predict_proba(self, df):
        return np.mean([m(df) for m in self.models], axis=0)

    def predict(self, df):
        """Live path (src/engine/detector.py): (P, s_fuzzy, ED resolution used) per row, FRE run once."""
        Pf, amb = self.fre.predict_proba(df, return_ambiguous=True)
        P = (self.models[0](df) + Pf) / 2
        return P, self.fre._fuzzy(df)[1], amb


def main():
    import json
    from src.models.evaluate import metrics, sets
    from src.models.train import windows
    out = {}
    for view in ("roq", "roqedge"):
        df, m = windows(view), MeanModel.load(view)
        out[view] = {k: metrics(d["y"].to_numpy(), m.predict_proba(d)) for k, d in sets(df, view).items() if len(d)}
        for k, r in out[view].items():
            print(f"{view} {k}: macro-F1 {r['macro_f1']}, benign FPR {r['benign_fpr']}, recall {r['recall']}", flush=True)
    with open("reports/ensemble.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
