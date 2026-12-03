# Window Datasets and Temporal Splits (task 2.4)

Run on 2026-12-03.
- **Code:** `src/datasets/build_windows.py` (windows and labels) and `src/datasets/splits.py` (splits).
- **Rules:** Design Spec §3 (features and window label) and Methodology §7.2 (splits).
- **Outputs:** `data/windows/<source>_<day or trace>.parquet` (not in git) and `data/splits/<source>.json` (in git).

Rebuild:
```
python -m src.datasets.build_windows cic        # about 38 min for 5 days
python -m src.datasets.build_windows slowloris  # these two: about 8 min
python -m src.datasets.build_windows roq
python -m src.datasets.splits                   # writes the plans, prints the tables below
```

**How the windows are built:**
- Every PCAP goes through the same `WindowAggregator` as live capture.
- Each (1 s window, protected destination) row gets the 31 features and the §3.3 window label.
- Protected destinations:
  - CIC-IDS2017: 192.168.10.0/24, excluding .255.
  - Slowloris: each trace's victim.
  - RoQ: 10.10.0.10.
- RoQ rows also carry `episode`, `T` and `ON`.
- `MIXED` and `EXCLUDE` rows are kept with their labels, so they can be counted. Training drops them.

**Split values:**
- `train`, `val`, `test`: the 70 / 10 / 20 time split.
- `purge`: the gap after every change of split. Never used.
- `holdout`: test-only (Slowloris MAN-IF, and RoQ T = 4 s, ON = 0.1 s).

## CIC-IDS2017 (638,719 windows)

| Label | train | val | test | purge | Total |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 400,789 | 40,544 | 99,511 | 6,803 | 547,647 |
| VOLUMETRIC_DOS | 1,196 | 212 | 332 | 212 | 1,952 |
| SLOW_HTTP | 1,490 | 201 | 233 | 84 | 2,008 |
| PORTSCAN | 292 | 37 | 46 | 24 | 399 |
| BRUTE_FORCE | 3,828 | 448 | 935 | 194 | 5,405 |
| MIXED | 443 | 53 | 110 | 41 | 647 |
| EXCLUDE | 38,513 | 16,473 | 25,054 | 621 | 80,661 |

Every attack class has windows in train, validation and test. `EXCLUDE` is mostly Thursday, which LYCOS drops after midday: 76,039 of Thursday's 122,285 windows.

## Distributed Slowloris (2,929 windows)

| Trace | Label | train | val | test | holdout | purge |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| emulated | SLOW_HTTP | 16 | 0 | 14 | – | 0 |
| emulated | MIXED | 24 | 0 | 4 | – | 9 |
| emulated | BENIGN | 869 | 65 | 148 | – | 4 |
| lan | SLOW_HTTP | 65 | 0 | 2 | – | 0 |
| lan | MIXED | 72 | 0 | 0 | – | 0 |
| lan | BENIGN | 381 | 0 | 6 | – | 0 |
| man_pal | SLOW_HTTP | 75 | 0 | 19 | – | 0 |
| man_pal | MIXED | 115 | 12 | 74 | – | 10 |
| man_pal | BENIGN | 130 | 15 | 55 | – | 10 |
| man_if | SLOW_HTTP / MIXED / BENIGN | – | – | – | 58 / 38 / 639 | – |

## RoQ testbed (6,862 windows)

`ROQ` windows per configuration:

| T (s) | ON (s) | train | val | test | holdout | purge |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.1 | 280 | 40 | 40 | | 40 |
| 1 | 0.3 | 280 | 40 | 80 | | |
| 1 | 0.5 | 280 | 40 | 80 | | |
| 2 | 0.1 | 273 | 39 | 78 | | |
| 2 | 0.3 | 273 | 0 | 78 | | 39 |
| 2 | 0.5 | 273 | 39 | 78 | | |
| 4 | 0.1 | | | | 370 | |
| 4 | 0.3 | 259 | 37 | 74 | | |
| 4 | 0.5 | 259 | 37 | 74 | | |

`BENIGN` windows: train 1,593, val 164, test 1,534, holdout 50, purge 41. The test split holds the 20-minute benign tail recorded after the last episode.

## Choices and deviations (spec updated in the same change)
1. **Attack periods are cut on their own.**
   - **The problem:** a plain day-level 70 / 10 / 20 cut leaves some classes out of test. For example, Tuesday's SSH-Patator ends before the 80% mark.
   - **The rule:** each attack period is cut 70 / 10 / 20 on its own timeline. A period is the windows of one class, merged across gaps under 10 minutes, at least 10 minutes long.
   - **Why per class:** periods are formed per class because Wednesday's slow-HTTP period ends only 6 minutes before Hulk starts. In a first version, merged across classes, all of Wednesday's slow-HTTP windows ended up in train.
2. **Slowloris purge is 10 s, not 60 s.** The traces last 8.5–13 minutes, with 3.5–9 minutes of attack. A 60 s gap would leave no val/test part. 10 s still exceeds the 5 s ctx5 history.
3. **The RoQ hold-out includes the 5 s after each held-out episode.** In those windows, the held-out pulses are still in `ctx5_*`.

## Gaps to know about
- **Slowloris val has no `SLOW_HTTP` windows.** Each trace's val slice is 10% of a short attack period and falls on `MIXED` or benign seconds. Pooled val still has 201 `SLOW_HTTP` windows from CIC-IDS2017.
- **Slowloris test is thin.** Excluding MAN-IF, it has 35 `SLOW_HTTP` windows, only 2 of them from `lan`. Per-trace Slowloris recall on test is therefore not meaningful. The MAN-IF hold-out (58 windows) is the main Slowloris test.
- **Slowloris windows are mostly not `SLOW_HTTP`.** Even inside their attack periods, most windows are `MIXED` or `BENIGN`. For example, `lan` has 67 `SLOW_HTTP` and 72 `MIXED` windows in a 535 s attack span. Slowloris sends few packets per second, so benign traffic to the same server often outweighs it, and the ≥ 0.5 rule then calls the window `MIXED`. Task 2.5 (EDA) should look at whether this rule suits slow attacks.
- **RoQ (T = 2 s, ON = 0.3 s) has no val windows.** The 60 s purge at the val boundary fell on that configuration's only val episode.
- **`PORTSCAN` has only 399 windows** across 139 minutes of scanning, so most seconds of the scan period do not reach the 0.5 attack fraction.
- **Purge counts are the windows removed** at every change of split.
