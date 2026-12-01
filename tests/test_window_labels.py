"""Task 2.2: window labelling rule."""
from collections import Counter

import pytest

from src.labels.window_labels import MIXED, ROQ, window_label


def test_window_label_rules():
    assert window_label(Counter(BENIGN=10)) == "BENIGN"
    assert window_label(Counter(BENIGN=5, SLOW_HTTP=5)) == "SLOW_HTTP"          # exactly 0.5 -> attack
    assert window_label(Counter(BENIGN=6, SLOW_HTTP=4)) == MIXED
    assert window_label(Counter(BENIGN=2, PORTSCAN=3, VOLUMETRIC_DOS=5)) == "VOLUMETRIC_DOS"  # majority class
    assert window_label(Counter(BENIGN=1, VOLUMETRIC_DOS=3, PORTSCAN=3)) == "VOLUMETRIC_DOS"  # tie: by name
    assert window_label(Counter(BENIGN=99, EXCLUDE=1)) == "EXCLUDE"
    assert window_label(Counter(SLOW_HTTP=99, EXCLUDE=1)) == "EXCLUDE"
    assert window_label(Counter(BENIGN=0, SLOW_HTTP=0, PORTSCAN=1)) == "PORTSCAN"   # zero counts ignored


def test_roq_episode_windows():
    assert window_label(Counter(BENIGN=8), in_roq_episode=True) == ROQ           # quiet window between bursts
    assert window_label(Counter(BENIGN=8, ROQ=2), in_roq_episode=True) == ROQ    # light burst, still the episode
    assert window_label(Counter(BENIGN=2, ROQ=8), in_roq_episode=True) == ROQ
    assert window_label(Counter(BENIGN=8, ROQ=2)) == MIXED                       # outside an episode


def test_empty_window_rejected():
    with pytest.raises(AssertionError):
        window_label(Counter())
