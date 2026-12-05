"""Ground truth for the port-scan testbed run (Datasets & Models Spec §2.5).

The scanner (10.10.0.31) only ever runs nmap against the victim, and no benign client uses its
address, so every packet from it is PORTSCAN. scan_episodes.csv (written by testbed/scripts/scanner.sh)
gives the run start, from the start of its benign baseline; earlier packets are container start-up.
"""
import csv
import os

VICTIM, SCANNER = "10.10.0.10", "10.10.0.31"


def packet_label(p):
    return "PORTSCAN" if p[1] == SCANNER else "BENIGN"


def run_start(capture_dir):
    with open(os.path.join(capture_dir, "scan_episodes.csv")) as f:
        return min(float(r["start"]) for r in csv.DictReader(f))
