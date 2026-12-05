# Port-scan testbed run (follow-up to task 3.3)

Run on 2026-12-05 with `testbed/docker-compose.scan.yml` (Datasets & Models Spec §2.5, `testbed/README.md`). Every number is a project measurement. Comparison: `python -m src.models.scan_compare`, output in `reports/scan-compare-output.txt` and `reports/scan-compare.json`.

## Why
- **Every model misses port scans.** PORTSCAN recall was 0.35–0.70 for every model, and it is the one class keeping macro-F1 under 0.95.
- **All CIC-IDS2017 scan windows come from one Friday afternoon:** 231 train, 37 validation, 81 test.
- **A diagnosis with out-of-fold XGBoost on the training split** showed two kinds of misses:
  - **Near-empty seconds** (1–8 packets).
  - **A probe style:** about 11 packets, ACK, PSH and FIN but no SYN, 3 ports, just after a 1,000-port burst. It occurs 7 times in validation and 9 in test, never in training, and every model missed every one.
- **The goal** was to teach the probe style with generated scans of many styles.
- **Methodology note:** the test split was looked at to count those probe windows. Nothing was tuned on it.

## Run
| Item | Value |
| :--- | :--- |
| Scanner | `nmap` 7.93 in a `scanner` container (10.10.0.31); the internal network has no route out (checked) |
| Background | web requests from the two clients, no iperf3 |
| Design | 120 s baseline, then 10 rounds × 7 styles in shuffled order (30 s episodes, 20 s gaps), 300 s tail; 70 episodes over 58 min |
| Captures | `data/raw/scan/scan_*.pcap` (victim sensor, 1.34 M packets), `scanedge_*.pcap` (router sensor, 2.23 M packets), 0 kernel drops on both |

**Windows per style (victim view; majority rule, Design Spec §3.3)**

| Style | BENIGN | MIXED | PORTSCAN |
| :--- | ---: | ---: | ---: |
| SYN `-sS -T4` | 6 | 110 | 194 |
| connect `-sT -T4` | 8 | 94 | 208 |
| ACK `-sA -T4` | 5 | 121 | 184 |
| FIN / NULL / Xmas `-T4` | 8 | 150 | 153 |
| version `-sV -T4` | 201 | 92 | 17 |
| UDP `-sU -T4` | 8 | 296 | 6 |
| slow SYN `-sS -T2` | 15 | 295 | 0 |
| between episodes | 1,777 | 0 | 0 |
| **all** | 2,028 | 1,158 | 762 |

The router view is similar: 632 PORTSCAN and 1,296 MIXED. Split: 533 train, 68 validation, 158 test PORTSCAN windows (victim view).

Version, UDP and slow scans send only a few packets per second, so web requests outnumber them. Those seconds become MIXED and are excluded from training. During a version scan most seconds carry no scanner packet at all, as nmap waits on its service probes.

## Effect on the CIC validation split
RF and XGBoost were retrained with the task 3.2 settings and features, training split plus the scan windows. They were scored on the same validation windows as before; the scan source is reported separately.

| View | Model | Macro-F1 before | Macro-F1 after | PORTSCAN recall before | PORTSCAN recall after | Scan-run val: PORTSCAN recall before / after |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| victim | RF | 0.923 | 0.920 | 0.62 | 0.59 | 0.01 / 0.97 |
| victim | XGB | 0.930 | **0.941** | 0.62 | 0.70 | 0.49 / 0.97 |
| edge | RF | 0.939 | 0.936 | 0.62 | 0.62 | 0.33 / 1.00 |
| edge | XGB | 0.948 | **0.951** | 0.70 | 0.70 | 0.52 / 1.00 |

- **XGBoost gains:** +1.1 pp (victim) and +0.3 pp (edge).
  - On the victim view, fewer full-speed CIC scan seconds are mistaken for VOLUMETRIC_DOS: 14 → 5 over validation and test.
  - The edge gain, and the edge reaching 0.951, are within noise. Validation has 37 PORTSCAN windows, and XGBoost's early stopping used that split.
- **RF does not gain:** −0.3 pp in both views.
- **Benign false alarms on testbed traffic:** before the scan data, the models also flagged 2–43% of the testbed's benign windows as attacks, a dataset-identity effect. After, 0%.
- **The probe style is still missed: 0 of 16** (validation and test, both views). The testbed's version scans give a different context: about 100 ports in the 10 s memory instead of about 1,000, and different background traffic. So what the models learn from them does not carry over to the CIC probe windows.

## Tried and dropped: in-episode labels
Labelling every scan-run second with any scanner packet as PORTSCAN turned all 1,158 MIXED windows into PORTSCAN. It did not help:
- **XGB validation macro-F1:** 0.932 (victim), 0.945 (edge).
- **RF validation macro-F1:** 0.909, 0.930.
- **Probe windows:** still 0 of 16.
The rule was reverted (Datasets & Models Spec §2.5).

## Outcome
- **Kept:** the scan traces with the normal majority rule. `windows()` (`src/models/train.py`) now trains every model on them, through the matching sensor view.
- **Known limit:** the probe style of the CIC scan. A scan style seen in a context the testbed cannot reproduce is not learned from the testbed.
- **Not redone:** RFE (task 3.1) and the tuning search (task 3.2) still reflect data without the scan run. The comparison models are saved as `models/<rf|xgb>_<view>_scan.joblib`. The FRE models (task 3.3) were trained without the scan run.
