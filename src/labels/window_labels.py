"""Task 2.2: label one (window, destination) from the labels of its packets (Design Spec §3.3)."""
from collections import Counter

from src.labels.flow_join import BENIGN, EXCLUDE

MIXED, ROQ = "MIXED", "ROQ"
CLASSES = ["BENIGN", "VOLUMETRIC_DOS", "SLOW_HTTP", "ROQ", "PORTSCAN", "BRUTE_FORCE"]


def window_label(counts: Counter, in_roq_episode: bool = False) -> str:
    """counts: packet label -> packets in this window for this destination (at least one packet).

    EXCLUDE if any packet is out-of-scope or dropped traffic; else the majority attack class
    when attack packets are >= 50%; else ROQ inside an annotated RoQ episode; else BENIGN
    with no attack packets, MIXED otherwise.
    """
    n = sum(counts.values())
    assert n > 0, "empty windows are never emitted"
    if counts.get(EXCLUDE):
        return EXCLUDE
    attack = {k: v for k, v in counts.items() if k != BENIGN and v}
    a = sum(attack.values())
    if a and 2 * a >= n:
        return max(attack, key=lambda k: (attack[k], k))     # tie between classes: by name, deterministic
    if in_roq_episode:
        return ROQ
    return BENIGN if a == 0 else MIXED
