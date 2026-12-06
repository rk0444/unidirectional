"""Fuzzy layer of FRE (Design Spec §5.2-§5.3), NumPy only: the training code (src/models/fre.py) and the
edge runtime (src/models/edge.py) share it."""
import numpy as np

FUZZY_INPUTS = ("h_5tuple_norm", "pkt_count", "subbin_cv")      # E, V (log10 of count + 1), B

Q = (0, 20, 40, 60, 80, 100)
SETS = ((0, 0, 1, 2), (1, 2, 3, 4), (3, 4, 5, 5))          # Low / Medium / High as indices into Q
OUT_SETS = ((0, 0, .2, .4), (.2, .4, .6, .8), (.6, .8, 1, 1))
RULES = ((0, 0, 1), (1, 0, 1), (2, 1, 2))                  # RULES[V][E] -> output set (Design Spec §5.3)
U = np.linspace(0, 1, 101)                                  # output universe for the centroid


def trap(x, a, b, c, d, open_left=False, open_right=False):
    """Trapezoid membership (Design Spec §5.2). An open side is a shoulder: 1 beyond the corner, so Low stays 1
    below the training range and High above it. Any other zero-width side (tied percentiles) is a crisp edge."""
    x = np.asarray(x, float)
    left = np.ones_like(x) if open_left else np.where(x >= a, 1.0, 0.0) if b == a else (x - a) / (b - a)
    right = np.ones_like(x) if open_right else np.where(x <= d, 1.0, 0.0) if d == c else (d - x) / (d - c)
    return np.clip(np.minimum(np.minimum(left, 1.0), right), 0, 1)


def inputs(df):
    """The three fuzzy inputs E, V, B as columns. df: anything indexable by feature name."""
    e, v, b = (np.asarray(df[f], float) for f in FUZZY_INPUTS)
    return np.column_stack([e, np.log10(v + 1), b])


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
