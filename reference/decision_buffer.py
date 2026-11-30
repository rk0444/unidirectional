"""Reference implementation: per-destination temporal decision buffer (M = 5)."""
from collections import deque

WEIGHTS = (0.30, 0.25, 0.20, 0.15, 0.10)   # w_0 (newest) ... w_4 (oldest), sum = 1
THETA_W, THETA_I = 0.40, 0.70               # warning / incident thresholds (tuned on validation)
P_HIGH, K_HIGH = 0.50, 3                    # k-of-M persistence: >= 3 of 5 windows with P > 0.5
FUZZY_WARN = 0.60                           # fuzzy-only warning threshold
CLEAR_WINDOWS = 3                           # hysteresis: windows below THETA_W to clear an incident

LEGIT, WARNING, INCIDENT = "LEGITIMATE", "WARNING", "INCIDENT"


class DecisionBuffer:
    def __init__(self):
        self.p = deque(maxlen=len(WEIGHTS))
        self.state = LEGIT
        self.calm = 0

    def score(self) -> float:
        newest_first = list(reversed(self.p))
        w = WEIGHTS[: len(newest_first)]
        return sum(wk * pk for wk, pk in zip(w, newest_first)) / sum(w)   # renormalised during warm-up

    def update(self, p_attack: float, s_fuzzy: float = 0.0):
        self.p.append(p_attack)
        s = self.score()
        high = sum(1 for x in self.p if x > P_HIGH)
        if s > THETA_I and high >= K_HIGH:
            self.state, self.calm = INCIDENT, 0
        elif self.state == INCIDENT:
            self.calm = self.calm + 1 if s < THETA_W else 0
            if self.calm >= CLEAR_WINDOWS:
                self.state = LEGIT
        elif s > THETA_W or s_fuzzy >= FUZZY_WARN:
            self.state = WARNING
        else:
            self.state = LEGIT
        return self.state, s
