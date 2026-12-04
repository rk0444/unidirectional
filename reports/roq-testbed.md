# RoQ testbed run (task 2.3)

The testbed and run design are described in Datasets & Models Spec §2.4 and `testbed/README.md`. Every number below is a **project measurement from this testbed**, not a literature value.

## Runs
| Run | Date | Used | Note |
| :--- | :--- | :--- | :--- |
| 1 | 2026-12-02 | no | Spoofed packets never arrived (Problems, item 1). `data/raw/roq/run1_nospoof/` |
| 2 | 2026-12-02 | no (superseded) | Victim sensor only. `data/raw/roq/run2/` |
| 3 | 2026-12-04 | no | Added the edge sensor, which missed 21–25% of the TCP packets the victim received (Problems, item 3). `data/raw/roq/run3_lossy_edge/` |
| **4** | 2026-12-04 | **yes** | Both sensors, no loss. All numbers below are from run 4. |

## Run 4
| Item | Value |
| :--- | :--- |
| Victim capture (`roq`) | `data/raw/roq/roq_20261204T004134.pcap`: 884 MB, 6.48 M inbound packets, headers only (`-s 128`), 0 kernel drops |
| Edge capture (`roqedge`) | `data/raw/roq/edge_20261204T004135.pcap`: 1.96 GB, 14.47 M packets for the victim on the router's inbound link, in front of the bottleneck queue, 0 kernel drops |
| Schedule | `data/raw/roq/schedule.csv`: 300 s baseline, then 90 episodes (10 rounds × 9 (T, ON) pairs), 2026-12-04 00:47:17–02:16:57 UTC |
| Burst logs | `bursts_attacker1.csv`: 90 episodes. `bursts_attacker2.csv` and `bursts_attacker3.csv`: 45 episodes each (the 3-attacker rounds) |
| Data range | From the first episode minus 300 s (00:42:17) to the end of the capture, which includes a 20 min benign tail. Before that: container start-up. |

## Checks
- **Episodes:** every one of the 90 episodes has attack packets at the victim: 697 to 23,595 per episode, after the bottleneck.
- **Edge completeness:** every victim TCP packet of the data range is also in the edge capture, matched on (source, source port, seq, ack, IP id). The only 331 not found (of 5.82 M) arrived while the edge sensor was starting, before the data range.
- **Same windows:** both views give the same 6,886 windows, with no empty second, and the same labels.
- **Spoofing:** all 36 spoofed episodes show all 150 spoofed sources (10.10.0.100–.249) in front of the bottleneck, and 148 to 150 of them at the victim.
- **Packet sizes:** the largest IP packet is 1500 B in both views, so offloads were really off.
- **Attack packets after the last burst:** at the victim, some arrive up to 15.4 ms after the last logged burst end. These are packets still queued at the bottleneck or held in the netem delay. Episodes are extended by 50 ms (`DRAIN`), so no attack packet in the data range falls outside an episode.

## Effect on legitimate traffic
Goodput is the iperf3 payload arriving at the victim, from `python -m testbed.throughput`.
- **No attack:** 9,362 kbit/s over 2,954 s. This covers the baseline, plus each gap from 5 s after an episode ends, plus the benign tail.

| T (s) | ON (s) | Seconds | Goodput (kbit/s) | vs no attack |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0.1 | 400 | 8,357 | −11% |
| 1 | 0.3 | 400 | 6,616 | −29% |
| 1 | 0.5 | 400 | 3,406 | −64% |
| 2 | 0.1 | 390 | 8,872 | −5% |
| 2 | 0.3 | 390 | 7,805 | −17% |
| 2 | 0.5 | 390 | 6,170 | −34% |
| 4 | 0.1 | 370 | 9,124 | −3% |
| 4 | 0.3 | 370 | 8,560 | −9% |
| 4 | 0.5 | 370 | 7,767 | −17% |

Run 2 gave the same picture within 2 percentage points per configuration.

By attacker variant, over all (T, ON), counting only whole seconds inside an episode:

| Attackers | Spoofed | Goodput (kbit/s) |
| ---: | :---: | ---: |
| 1 | no | 7,843 |
| 1 | yes | 7,797 |
| 3 | no | 7,103 |
| 3 | yes | 7,049 |

**Reading:**
- The damage grows with the duty cycle ON/T. T = 1 s with ON = 0.5 s cuts goodput by two thirds.
- At T = 4 s with ON = 0.1 s, the hold-out configuration, the effect is small (−3%). That is the hardest case to detect.
- Three attackers hurt more than one. Spoofing changes the source addresses, not the load, so it has no effect on goodput.
- The literature's 176.61 → 27.65 kb/s drop came from a much slower link, so it is not comparable with this 10 Mbit/s bottleneck.

## Problems found and fixed
1. **Spoofed traffic never arrived (first run).** Docker drops frames on an internal network whose source address is outside the network's subnet, so `hping3 --rand-source` packets never reached even the router. All 36 spoofed episodes of the first run had zero attack packets, and that run was discarded (kept in `data/raw/roq/run1_nospoof/`). Spoofed episodes now draw a random source per packet from 10.10.0.100–.249, rewritten by nftables in the attacker (spec §2.4 updated).
2. **Queue drain at episode end.** Covered by the 50 ms `DRAIN`; see Checks.
3. **The edge sensor lost packets (run 3).** It wrote 1.2 GB straight into the Windows-mounted folder and missed 21–25% of the TCP packets the victim received; matching packets between the two views showed it. Both sensors now write to a Docker volume on the Linux side with a 64 MB capture buffer, and the files are copied out after the run (`testbed/README.md`). Run 3 was discarded and the grid re-run as run 4.

## Limits
- **Spoofing range:** limited to 150 addresses inside the subnet, not the whole IPv4 space.
- **Burst length:** hping3 start-up makes real bursts slightly shorter than ON. Labels use the logged bursts, so they stay correct.
- **Attack-packet loss:** the full bottleneck queue drops 91% of the attack packets (84% with one attacker, 94% with three; spoofed or not), and 20% of the legitimate TCP packets over the whole run. The bottleneck is meant to do this. An earlier version of this report said 3–5%; that was wrong. The edge capture of run 4 made it possible to count packets on both sides.
