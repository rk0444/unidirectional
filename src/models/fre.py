"""Task 3.3: the FRE hybrid (Fuzzy + Random Forest + Euclidean distance), Design Spec §5.2-§5.4.

FREModel: trapezoid corner points from training percentiles of E, V, B -> 9 membership degrees; the
9-rule Mamdani base (min/max, centroid) -> s_fuzzy; an RF on selected features || 9 degrees || s_fuzzy;
for ambiguous windows (top-2 margin < 0.20 or |s_fuzzy - P_attack| > 0.50) the RF probabilities are
blended with inverse-distance probabilities to k-means prototypes (k = 5 per class, z-scored features).
NumPy and scikit-learn only, so the runtime image needs no scikit-fuzzy.

main(): per RoQ view, the stage ablation RF -> RF + fuzzy -> full FRE on the validation split, with
the RF settings tuned in task 3.2 and alpha tuned on validation. Saves models/fre_<view>.joblib.
Usage (repo root): python -m src.models.fre      # writes reports/fre.json
"""
import json

import joblib
import numpy as np
from sklearn.cluster import KMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from src.models.train import score, windows

Q = (0, 20, 40, 60, 80, 100)
SETS = ((0, 0, 1, 2), (1, 2, 3, 4), (3, 4, 5, 5))          # Low / Medium / High as indices into Q
OUT_SETS = ((0, 0, .2, .4), (.2, .4, .6, .8), (.6, .8, 1, 1))
RULES = ((0, 0, 1), (1, 0, 1), (2, 1, 2))                  # RULES[V][E] -> output set (Design Spec §5.3)
U = np.linspace(0, 1, 101)                                  # output universe for the centroid
MARGIN, DISAGREE, K_PROTO, ALPHAS = 0.20, 0.50, 5, (0.25, 0.5, 0.75)


def trap(x, a, b, c, d, open_left=False, open_right=False):
    """Trapezoid membership (Design Spec §5.2). An open side is a shoulder: 1 beyond the corner, so Low stays 1
    below the training range and High above it. Any other zero-width side (tied percentiles) is a crisp edge."""
    x = np.asarray(x, float)
    left = np.ones_like(x) if open_left else np.where(x >= a, 1.0, 0.0) if b == a else (x - a) / (b - a)
    right = np.ones_like(x) if open_right else np.where(x <= d, 1.0, 0.0) if d == c else (d - x) / (d - c)
    return np.clip(np.minimum(np.minimum(left, 1.0), right), 0, 1)


def inputs(df):
    """The three fuzzy inputs E, V, B as columns."""
    return np.column_stack([df["h_5tuple_norm"], np.log10(df["pkt_count"] + 1), df["subbin_cv"]])


def memberships(x, corners):
    """x: (n, 3) inputs; corners: (3, 6) percentiles. Returns (n, 9): E low/med/high, V ..., B ..."""
    return np.column_stack([trap(x[:, i], *corners[i][list(s)], open_left=j == 0, open_right=j == 2)
                            for i in range(3) for j, s in enumerate(SETS)])


def s_fuzzy(mu):
    """Mamdani over V x E: firing = min, aggregate = max, centroid over U; 0 if no rule fires."""
    out = [trap(U, *s) for s in OUT_SETS]
    agg = np.zeros((len(mu), len(U)), np.float32)
    for v in range(3):
        for e in range(3):
            w = np.minimum(mu[:, 3 + v], mu[:, e])[:, None]
            np.maximum(agg, np.minimum(w, out[RULES[v][e]]), out=agg)
    tot = agg.sum(1)
    return np.divide(agg @ U, tot, out=np.zeros(len(mu)), where=tot > 0)


class FREModel:
    """stage: "rf" (RF on features), "fuzzy" (RF on features || degrees || s_fuzzy) or "fre" (+ ED)."""

    def __init__(self, features, rf_params, stage="fre", alpha=0.5, random_state=0):
        self.features, self.rf_params, self.stage, self.alpha = list(features), rf_params, stage, alpha
        self.random_state = random_state

    def _fuzzy(self, df):
        mu = memberships(inputs(df), self.corners)
        return mu, s_fuzzy(mu)

    def _rf_input(self, df):
        X = df[self.features].to_numpy(float)
        if self.stage == "rf":
            return X, None
        mu, s = self._fuzzy(df)
        return np.column_stack([X, mu, s]), s

    def fit(self, df, y):
        y = np.asarray(y)
        self.corners = np.percentile(inputs(df), Q, axis=0).T            # (3 inputs, 6 percentiles)
        self.rf = RandomForestClassifier(class_weight="balanced_subsample", n_jobs=-1,
                                         random_state=self.random_state, **self.rf_params)
        self.rf.fit(self._rf_input(df)[0], y)
        self.classes_ = self.rf.classes_
        if self.stage == "fre":
            self.scaler = StandardScaler().fit(df[self.features])
            Z = self.scaler.transform(df[self.features])
            self.protos = {c: KMeans(min(K_PROTO, (y == c).sum()), n_init=3, random_state=self.random_state)
                           .fit(Z[y == c]).cluster_centers_ for c in self.classes_}
        return self

    def ambiguous(self, P, s):
        top2 = np.sort(P, axis=1)[:, -2:]
        p_attack = 1 - P[:, list(self.classes_).index(0)]
        return (top2[:, 1] - top2[:, 0] < MARGIN) | (np.abs(s - p_attack) > DISAGREE)

    def ed_proba(self, df):
        Z = self.scaler.transform(df[self.features])
        d = np.column_stack([np.linalg.norm(Z[:, None] - self.protos[c][None], axis=2).min(1) for c in self.classes_])
        inv = 1 / (d + 1e-9)
        return inv / inv.sum(1, keepdims=True)

    def predict_proba(self, df, return_ambiguous=False):
        X, s = self._rf_input(df)
        P = self.rf.predict_proba(X)
        amb = np.zeros(len(P), bool)
        if self.stage == "fre":
            amb = self.ambiguous(P, s)
            if amb.any():
                P = P.copy()
                P[amb] = self.alpha * P[amb] + (1 - self.alpha) * self.ed_proba(df[amb])
        return (P, amb) if return_ambiguous else P


def main():
    with open("reports/rfe-features.json") as f:
        rfe = json.load(f)
    with open("reports/tuning.json") as f:
        tuned = json.load(f)
    out = {}
    for view in ("roq", "roqedge"):
        df = windows(view)
        tr, va = df[df["split"] == "train"], df[df["split"] == "val"]
        feats, params = rfe[view]["features"], tuned[view]["tuned"]["RF"]["params"]
        print(f"\n# {view}: k = {len(feats)}, RF {params}, train {len(tr):,}, val {len(va):,}", flush=True)
        rows = {}

        def report(name, m, extra=""):
            rec = m["per_class"].query("n > 0")["recall"].round(2).to_dict()
            print(f"  {name:22s} val macro-F1 {m['macro_f1']:.4f}, benign FPR {m['benign_fpr']:.4f}, recall {rec}{extra}", flush=True)
            rows[name] = {"val_macro_f1": round(m["macro_f1"], 4), "val_benign_fpr": round(m["benign_fpr"], 5), "val_recall": rec}

        for stage in ("rf", "fuzzy"):
            m = FREModel(feats, params, stage).fit(tr, tr["y"])
            report(stage, score(va["y"], m.predict_proba(va)))
        fre = FREModel(feats, params, "fre").fit(tr, tr["y"])
        s = fre._fuzzy(va)[1]
        print(f"  s_fuzzy on val: mean benign {s[va['y'] == 0].mean():.3f}, attack {s[va['y'] != 0].mean():.3f}; "
              f"corners E/V/B {np.round(fre.corners, 3).tolist()}")
        for a in ALPHAS:
            fre.alpha = a
            P, amb = fre.predict_proba(va, return_ambiguous=True)
            report(f"fre alpha={a}", score(va["y"], P), f"; ambiguous {amb.mean():.2%}")
        best = max(ALPHAS, key=lambda a: (rows[f"fre alpha={a}"]["val_macro_f1"], a == 0.5))
        fre.alpha = best
        joblib.dump(fre, f"models/fre_{view}.joblib")
        print(f"  saved models/fre_{view}.joblib with alpha = {best}")
        out[view] = {"features": feats, "rf_params": params, "alpha": best, "corners": fre.corners.round(5).tolist(),
                     "ablation": rows}
    with open("reports/fre.json", "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    from src.models.fre import main     # so saved models pickle as src.models.fre.FREModel, not __main__
    main()
