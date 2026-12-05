# Window Datasets and Temporal Splits (task 2.4)

Run on 2026-12-03; rebuilt on 2026-12-04 after the offload fix (task 2.5) and with RoQ run 4, and again that night after the late-packet and attacker-leftover fixes of the pre-Phase-3 audit. On 2026-12-05 the six `ctx10_*` features were added, computed from the stored windows; rebuilding 7 of the 11 datasets from the raw captures (RoQ, Slowloris and CIC Friday) gave the same values.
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
- Each (1 s window, protected destination) row gets the 37 features and the §3.3 window label.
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
| BENIGN | 383,098 | 42,348 | 112,521 | 9,425 | 547,392 |
| VOLUMETRIC_DOS | 1,262 | 72 | 351 | 260 | 1,945 |
| SLOW_HTTP | 1,433 | 61 | 380 | 133 | 2,007 |
| PORTSCAN | 231 | 37 | 81 | 50 | 399 |
| BRUTE_FORCE | 3,600 | 432 | 1,207 | 164 | 5,403 |
| MIXED | 440 | 45 | 119 | 28 | 632 |
| EXCLUDE | 6,298 | 1,365 | 73,114 | 164 | 80,941 |

Every attack class has windows in train, validation and test. Attack windows per tool:

| Tool | train | val | test | purge |
| :--- | ---: | ---: | ---: | ---: |
| FTP-Patator | 1,589 | 194 | 515 | 70 |
| SSH-Patator | 2,011 | 238 | 692 | 94 |
| Slowloris | 832 | 61 | 247 | 113 |
| Slowhttptest | 601 | 0 | 133 | 20 |
| Hulk | 327 | 19 | 83 | 57 |
| GoldenEye | 262 | 0 | 62 | 42 |
| DDoS | 673 | 53 | 206 | 161 |
| Port scan | 231 | 37 | 81 | 50 |

Slowhttptest and GoldenEye have no validation windows.

`EXCLUDE` is mostly Thursday, which LYCOS drops after midday: 76,056 of Thursday's 122,285 windows. The 70 / 10 / 20 cut is therefore placed on each day's usable timeline, from the first to the last non-`EXCLUDE` window. Otherwise Thursday's val and test would be almost all `EXCLUDE`, and all of its benign windows would sit in train.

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

`BENIGN` windows: train 1,560, val 166, test 1,545, holdout 100, purge 35. The test split holds the 20-minute benign tail recorded after the last episode.

## Checks (2026-12-03 audit)
- **Packet totals:** before the offload fix, the summed `pkt_count` per CIC day equalled the task 2.1 label-join count (6,745,692 / 6,738,771 / 8,000,542 / 5,559,833 / 5,888,922). Since the fix, `pkt_count` counts the resegmented wire packets, so the sums are higher: 8,832,753 / 8,815,817 / 10,185,204 / 7,109,165 / 7,300,318.
- **Clean values:** no duplicate (window, destination) rows, and no NaN or infinite values.
- **No negative IATs:** late packets used to give a negative `iat_min_ms` in 2,252 CIC windows, 703 edge-view RoQ windows and 67 others. Fixed on 2026-12-04 (`reports/dataset-verification.md` item 9). The rebuild changed only the `iat_*` features, plus the burst features of at most 15 edge-view RoQ windows.
- **Independent recount (repeated on 2026-12-05 on the final data):** separate code with its own header parser, windowing and label rule recomputed every window of all 11 datasets (655,420 windows) from the raw captures. It compared packet, byte, SYN, ACK and PSH counts, distinct ports and the window label: 0 differences. The label of each packet comes from the project's own labellers.

## Choices and deviations (spec updated in the same change)
0. **Usable timeline.** Each day or trace is cut over its first to last non-`EXCLUDE` window.
1. **Attack periods are cut on their own.**
   - **The problem:** a plain day-level 70 / 10 / 20 cut leaves some attacks out of test. For example, Tuesday's SSH-Patator ends before the 80% mark.
   - **The rule:** each attack period is cut 70 / 10 / 20 on its own timeline. A period is the windows of one attack tool, merged across gaps under 10 minutes, at least 5 minutes long.
   - **Why per tool (changed 2026-12-04, task 2.7):** periods were first formed per class. Hulk and GoldenEye, 3 minutes apart, became one period, so GoldenEye had no training windows. CIC's Slowloris had no test windows for the same reason.
   - **Why the cut uses the 95th percentile of a period's windows:** stray packets after an attack stretch its period by minutes, so the test part held leftovers instead of the attack. With the trim, every tool has real test data. Choices were made from window and flow counts, not from model scores.
   - **The tail after that point is test (fixed in the pre-Phase-3 audit):** it first went back to the day's own split, so 102 windows of five attacks trained, and 138 SSH-Patator windows validated, after their own test part.
2. **Slowloris purge is 10 s, not 60 s.** The traces last 8.5–13 minutes, with 3.5–9 minutes of attack. A 60 s gap would leave no val/test part. 10 s still covers the 10 s ctx10 history.
3. **The RoQ hold-out includes the 10 s after each held-out episode.** In those windows, the held-out pulses are still in `ctx10_*` (5 s and `ctx5_*` until 2026-12-05).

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

  This is a labelling-policy question, not a bug. The silent seconds may look like benign traffic, and the 10 s history is shorter than the keep-alive gaps (up to 290 s). Within the training split, 393 benign windows lie inside a Slowloris attack, against 149 `SLOW_HTTP` windows from the same traces.
- **`man_pal` was captured with NIC offloads on, like CIC-IDS2017.** Decided in task 2.5: merged packets are split into MTU-sized segments before windowing (`reports/eda.md` §4). After that, no window has `bin_vlarge` > 0.
- **RoQ (T = 2 s, ON = 0.1 s) has only half its test windows.** The 60 s purge at the val/test boundary fell on one of its test episodes. (In run 2 the purge removed the only val episode of T = 2 s, ON = 0.3 s.)
- **`PORTSCAN` has only 399 windows** across 139 minutes of scanning, so most seconds of the scan period do not reach the 0.5 attack fraction.
- **Purge counts are the windows removed** at every change of split.
