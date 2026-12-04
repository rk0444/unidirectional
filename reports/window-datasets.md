# Window Datasets and Temporal Splits (task 2.4)

Run on 2026-12-03; rebuilt on 2026-12-04 after the offload fix (task 2.5) and with RoQ run 4.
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
| BENIGN | 386,140 | 43,677 | 108,158 | 9,672 | 547,647 |
| VOLUMETRIC_DOS | 1,282 | 72 | 308 | 290 | 1,952 |
| SLOW_HTTP | 1,442 | 61 | 279 | 225 | 2,007 |
| PORTSCAN | 231 | 37 | 65 | 66 | 399 |
| BRUTE_FORCE | 3,673 | 570 | 936 | 225 | 5,404 |
| MIXED | 447 | 58 | 89 | 55 | 649 |
| EXCLUDE | 6,240 | 1,246 | 73,057 | 118 | 80,661 |

Every attack class has windows in train, validation and test. Attack windows per tool:

| Tool | train | val | test | purge |
| :--- | ---: | ---: | ---: | ---: |
| FTP-Patator | 1,662 | 194 | 396 | 116 |
| SSH-Patator | 2,011 | 371 | 540 | 109 |
| Slowloris | 834 | 61 | 184 | 168 |
| Slowhttptest | 602 | 0 | 95 | 57 |
| Hulk | 344 | 19 | 58 | 65 |
| GoldenEye | 263 | 0 | 44 | 64 |
| DDoS | 673 | 53 | 206 | 161 |
| Port scan | 231 | 37 | 65 | 66 |

Slowhttptest and GoldenEye have no validation windows.

`EXCLUDE` is mostly Thursday, which LYCOS drops after midday: 76,039 of Thursday's 122,285 windows. The 70 / 10 / 20 cut is therefore placed on each day's usable timeline, from the first to the last non-`EXCLUDE` window. Otherwise Thursday's val and test would be almost all `EXCLUDE`, and all of its benign windows would sit in train.

## Distributed Slowloris (2,929 windows)

| Trace | Label | train | val | test | holdout | purge |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| emulated | SLOW_HTTP | 16 | 0 | 14 | – | 0 |
| emulated | MIXED | 24 | 0 | 4 | – | 9 |
| emulated | BENIGN | 869 | 65 | 148 | – | 4 |
| lan | SLOW_HTTP | 65 | 0 | 2 | – | 0 |
| lan | MIXED | 72 | 0 | 0 | – | 0 |
| lan | BENIGN | 381 | 0 | 6 | – | 0 |
| man_pal | SLOW_HTTP | 68 | 0 | 18 | – | 0 |
| man_pal | MIXED | 122 | 12 | 75 | – | 10 |
| man_pal | BENIGN | 130 | 15 | 55 | – | 10 |
| man_if | SLOW_HTTP / MIXED / BENIGN | – | – | – | 58 / 38 / 639 | – |

## RoQ testbed, run 4 (6,886 windows per view)

Two sensor views of the same run (`reports/roq-testbed.md`): `roq` (victim, behind the bottleneck) and `roqedge` (router, in front of it). Both have the same windows, labels and splits.

`ROQ` windows per configuration:

| T (s) | ON (s) | train | val | test | holdout | purge |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.1 | 280 | 40 | 80 | | |
| 1 | 0.3 | 280 | 40 | 80 | | |
| 1 | 0.5 | 280 | 40 | 80 | | |
| 2 | 0.1 | 273 | 39 | 39 | | 39 |
| 2 | 0.3 | 273 | 39 | 78 | | |
| 2 | 0.5 | 273 | 39 | 78 | | |
| 4 | 0.1 | | | | 370 | |
| 4 | 0.3 | 259 | 37 | 74 | | |
| 4 | 0.5 | 259 | 37 | 74 | | |

`BENIGN` windows: train 1,595, val 167, test 1,555, holdout 50, purge 39. The test split holds the 20-minute benign tail recorded after the last episode.

## Checks (2026-12-03 audit)
- **Packet totals:** before the offload fix, the summed `pkt_count` per CIC day equalled the task 2.1 label-join count (6,745,692 / 6,738,771 / 8,000,542 / 5,559,833 / 5,888,922). Since the fix, `pkt_count` counts the resegmented wire packets, so the sums are higher: 8,832,753 / 8,815,817 / 10,185,204 / 7,109,165 / 7,300,318.
- **Clean values:** no duplicate (window, destination) rows, and no NaN or infinite values.
- **Negative IATs:** a few hundred windows per CIC day (5–7 in RoQ and MAN-IF) have a slightly negative `iat_min_ms` or `iat_mean_ms`. This is the documented timestamp disorder (`reports/dataset-verification.md` item 9).
- **Independent recount:** separate pandas code recomputed `pkt_count` and the label of every window from the packet labels. It does not use `window_label` or `WindowAggregator`. Results match the parquet files exactly for RoQ, all four Slowloris traces and the three CIC attack days (Tuesday, Wednesday, Friday: 379,335 windows): 0 differences. Monday (all benign) and Thursday were not recounted. The recount was done before the offload fix and RoQ run 4 and has not been repeated.

## Choices and deviations (spec updated in the same change)
0. **Usable timeline.** Each day or trace is cut over its first to last non-`EXCLUDE` window.
1. **Attack periods are cut on their own.**
   - **The problem:** a plain day-level 70 / 10 / 20 cut leaves some attacks out of test. For example, Tuesday's SSH-Patator ends before the 80% mark.
   - **The rule:** each attack period is cut 70 / 10 / 20 on its own timeline. A period is the windows of one attack tool, merged across gaps under 10 minutes, at least 5 minutes long.
   - **Why per tool (changed 2026-12-04, task 2.7):** periods were first formed per class. Hulk and GoldenEye, 3 minutes apart, became one period, so GoldenEye had no training windows. CIC's Slowloris had no test windows for the same reason.
   - **Why the period ends at the 95th percentile of its windows:** stray packets after an attack stretch its period by minutes, so the test part held leftovers instead of the attack. With the trim, every tool has real test data. Choices were made from window and flow counts, not from model scores.
2. **Slowloris purge is 10 s, not 60 s.** The traces last 8.5–13 minutes, with 3.5–9 minutes of attack. A 60 s gap would leave no val/test part. 10 s still exceeds the 5 s ctx5 history.
3. **The RoQ hold-out includes the 5 s after each held-out episode.** In those windows, the held-out pulses are still in `ctx5_*`.

## Gaps to know about
- **Slowloris val has no `SLOW_HTTP` windows.** Each trace's val slice is 10% of a short attack period and falls on `MIXED` or benign seconds. Pooled val still has 61 `SLOW_HTTP` windows from CIC-IDS2017.
- **Slowloris test is thin.** Excluding MAN-IF, it has 34 `SLOW_HTTP` windows, only 2 of them from `lan`. Per-trace Slowloris recall on test is therefore not meaningful. The MAN-IF hold-out (58 windows) is the main Slowloris test.
- **Most seconds of a Slowloris attack contain no attack packets.** Slowloris sends its keep-alive headers on all connections at once, then stays silent, and the ≥ 0.5 rule labels those silent seconds `BENIGN`. The labeller itself catches nearly every attacker packet (for example 39,501 of 39,647 in `lan`; MAN-IF's completed connections are the documented exception).

  | Trace | Seconds in attack span | No attack packets | Under 0.5 attack packets (`MIXED`) | 0.5 or more (`SLOW_HTTP`) |
  | :--- | ---: | ---: | ---: | ---: |
  | emulated | 145 | 78 | 37 | 30 |
  | lan | 344 | 205 | 72 | 67 |
  | man_if | 603 | 507 | 38 | 58 |
  | man_pal | 486 | 181 | 219 | 86 |

  This is a labelling-policy question, not a bug. The silent seconds may look like benign traffic, and the ctx5 history (5 s) is shorter than the keep-alive gaps.
- **`man_pal` was captured with NIC offloads on, like CIC-IDS2017.** Decided in task 2.5: merged packets are split into MTU-sized segments before windowing (`reports/eda.md` §4). After that, no window has `bin_vlarge` > 0.
- **RoQ (T = 2 s, ON = 0.1 s) has only half its test windows.** The 60 s purge at the val/test boundary fell on one of its test episodes. (In run 2 the purge removed the only val episode of T = 2 s, ON = 0.3 s.)
- **`PORTSCAN` has only 399 windows** across 139 minutes of scanning, so most seconds of the scan period do not reach the 0.5 attack fraction.
- **Purge counts are the windows removed** at every change of split.
