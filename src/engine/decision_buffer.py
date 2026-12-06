"""Task 4.1: per-destination temporal decision buffer (Design Spec §5.5, Appendix B).

DecisionBuffer is the Appendix B reference, with the thresholds as arguments so task 4.3 can sweep them
(defaults are the spec values). BufferBank keeps one buffer per protected destination:
- a second in which a known destination sent nothing counts as P = 0 (no traffic, no attack), so an
  incident clears down when the traffic stops instead of freezing;
- a destination idle for more than IDLE_S seconds is forgotten (System Architecture, Module 4).
"""
import math
from collections import deque

WEIGHTS = (0.30, 0.25, 0.20, 0.15, 0.10)    # newest first, sum = 1
THETA_W, THETA_I, P_HIGH, K_HIGH, CLEAR_WINDOWS = 0.40, 0.70, 0.50, 3, 3
FUZZY_WARN = math.inf    # fuzzy-only warning off: s_fuzzy does not separate benign from attack (Design Spec §5.5)
IDLE_S = 60
LEGIT, WARNING, INCIDENT = "LEGITIMATE", "WARNING", "INCIDENT"


class DecisionBuffer:
    def __init__(self, theta_w=THETA_W, theta_i=THETA_I, p_high=P_HIGH, k_high=K_HIGH,
                 fuzzy_warn=FUZZY_WARN, clear_windows=CLEAR_WINDOWS):
        self.theta_w, self.theta_i, self.p_high, self.k_high = theta_w, theta_i, p_high, k_high
        self.fuzzy_warn, self.clear_windows = fuzzy_warn, clear_windows
        self.p, self.state, self.calm = deque(maxlen=len(WEIGHTS)), LEGIT, 0

    def score(self):
        newest = list(reversed(self.p))
        w = WEIGHTS[:len(newest)]
        return sum(a * b for a, b in zip(w, newest)) / sum(w)       # renormalised during warm-up

    def update(self, p_attack, s_fuzzy=0.0):
        self.p.append(p_attack)
        s = self.score()
        high = sum(x > self.p_high for x in self.p)
        if s > self.theta_i and high >= self.k_high:
            self.state, self.calm = INCIDENT, 0
        elif self.state == INCIDENT:
            self.calm = self.calm + 1 if s < self.theta_w else 0
            if self.calm >= self.clear_windows:
                self.state = LEGIT
        elif s > self.theta_w or s_fuzzy >= self.fuzzy_warn:
            self.state = WARNING
        else:
            self.state = LEGIT
        return self.state, s


class BufferBank:
    """One DecisionBuffer per destination. step() is called once per window second, in time order."""

    def __init__(self, **params):
        self.params, self.buffers, self.seen, self.filled = params, {}, {}, {}

    def step(self, t, windows):
        """t: window start (whole seconds); windows: {dst: (p_attack, s_fuzzy)} for this second.
        Returns {dst: (state, S)} for every destination still tracked."""
        for dst in [d for d in self.buffers if d not in windows and t - self.seen[d] > IDLE_S]:
            del self.buffers[dst], self.seen[dst], self.filled[dst]
        out = {}
        for dst in set(self.buffers) | set(windows):
            b = self.buffers.setdefault(dst, DecisionBuffer(**self.params))
            gap = int(t - self.filled.get(dst, t - 1)) - 1           # silent seconds since the last update
            for _ in range(min(gap, len(WEIGHTS) + b.clear_windows)):  # more cannot change the state
                b.update(0.0)
            p, s_fuzzy = windows.get(dst, (0.0, 0.0))
            out[dst] = b.update(p, s_fuzzy)
            self.filled[dst] = t
            if dst in windows:
                self.seen[dst] = t
        return out
