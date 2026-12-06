"""Task 4.2: decision buffer behaviour (Design Spec §5.5)."""
import pytest

from src.engine.decision_buffer import INCIDENT, LEGIT, WARNING, BufferBank, DecisionBuffer, IDLE_S


def run(ps, **kw):
    b = DecisionBuffer(**kw)
    return [b.update(p)[0] for p in ps]


def test_single_spike_is_at_most_a_warning():
    assert INCIDENT not in run([0.1, 0.1, 0.99, 0.1, 0.1])
    assert WARNING in run([0.1, 0.1, 0.99, 0.1, 0.1])


def test_sustained_attack_is_an_incident_in_its_3rd_window():
    states = run([0.1] * 5 + [0.95] * 5)
    assert states[5:8] == [LEGIT, WARNING, INCIDENT]


def test_incident_clears_after_3_calm_windows():
    b = DecisionBuffer()
    for p in [0.95] * 5:
        b.update(p)
    states, scores = zip(*(b.update(0.1) for _ in range(8)))
    calm = [i for i, s in enumerate(scores) if s < 0.40]                # windows below theta_W
    assert states[calm[1]] == INCIDENT and states[calm[2]] == LEGIT     # hysteresis: the 3rd calm window clears
    assert all(s == INCIDENT for s in states[:calm[2]])


def test_fuzzy_only_warning():
    b = DecisionBuffer(fuzzy_warn=0.6)          # the mechanism; the deployed default is off (FUZZY_WARN)
    assert b.update(0.05, s_fuzzy=0.6)[0] == WARNING
    assert b.update(0.05, s_fuzzy=0.59)[0] == LEGIT
    assert DecisionBuffer().update(0.05, s_fuzzy=1.0)[0] == LEGIT


def test_warm_up_renormalises_the_weights():
    b = DecisionBuffer()
    assert b.update(0.8)[1] == pytest.approx(0.8)                       # one window: S = P
    assert b.update(0.2)[1] == pytest.approx((0.3 * 0.2 + 0.25 * 0.8) / 0.55)


def test_thresholds_are_parameters():
    assert INCIDENT not in run([0.95] * 5, k_high=6)


def test_bank_quiet_seconds_count_as_zero_and_clear_an_incident():
    bank = BufferBank()
    for t in range(5):
        out = bank.step(t, {"10.0.0.1": (0.95, 0.0)})
    assert out["10.0.0.1"][0] == INCIDENT
    out = bank.step(20, {"10.0.0.2": (0.1, 0.0)})                       # .1 silent since t = 4
    assert out["10.0.0.1"] == (LEGIT, 0.0)


def test_bank_forgets_idle_destinations():
    bank = BufferBank()
    bank.step(0, {"a": (0.9, 0.0)})
    assert "a" in bank.step(IDLE_S, {"b": (0.1, 0.0)})
    assert "a" not in bank.step(IDLE_S + 1, {"b": (0.1, 0.0)})
    assert bank.step(IDLE_S + 2, {"a": (0.9, 0.0)})["a"][1] == pytest.approx(0.9)   # starts fresh
