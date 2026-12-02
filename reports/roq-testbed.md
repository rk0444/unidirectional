# RoQ testbed run (task 2.3)

The testbed and run design are described in Datasets & Models Spec §2.4 and `testbed/README.md`. Every number below is a **project measurement from this testbed**, not a literature value.

## Run
| Item | Value |
| :--- | :--- |
| Capture | `data/raw/roq/roq_20261202T165842.pcap`: 892 MB, 6.54 M inbound packets at the victim, headers only (`-s 128`) |
| Schedule | `data/raw/roq/schedule.csv`: 300 s baseline, then 90 episodes (10 rounds × 9 (T, ON) pairs), 2026-12-02 17:05:43–18:35:23 UTC |
| Burst logs | `bursts_attacker1.csv`: 90 episodes. `bursts_attacker2.csv` and `bursts_attacker3.csv`: 45 episodes each (the 3-attacker rounds) |
| Data range | From the first episode minus 300 s to the end of the capture. Before that: container start-up and manual spoofing checks (≈580 test attack packets), cut via `Episodes.run_start`. After the last episode: about 20 min of benign traffic until the testbed was stopped. |

## Checks
- **Episodes:** every one of the 90 episodes has attack packets at the victim: 711 to 23,531 per episode, after the bottleneck.
- **Spoofing:** all 36 spoofed episodes show all 150 spoofed sources (10.10.0.100–.249).
- **Packet sizes:** the largest IP packet is 1500 B, so offloads were really off.
- **Attack packets after the last burst:** some arrive up to 11 ms after the last logged burst end. These are packets still queued at the bottleneck or held in the netem delay. Episodes are extended by 50 ms (`DRAIN`), so no attack packet in the data range falls outside an episode.

## Effect on legitimate traffic
Goodput is the iperf3 payload arriving at the victim, from `python -m testbed.throughput`.
- **No attack:** 9,378 kbit/s over 2,915 s. This covers the baseline, plus each gap from 5 s after an episode ends, plus the benign tail.

| T (s) | ON (s) | Seconds | Goodput (kbit/s) | vs no attack |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0.1 | 400 | 8,368 | −11% |
| 1 | 0.3 | 400 | 6,494 | −31% |
| 1 | 0.5 | 400 | 3,230 | −66% |
| 2 | 0.1 | 390 | 8,836 | −6% |
| 2 | 0.3 | 390 | 7,752 | −17% |
| 2 | 0.5 | 390 | 6,094 | −35% |
| 4 | 0.1 | 370 | 9,121 | −3% |
| 4 | 0.3 | 370 | 8,623 | −8% |
| 4 | 0.5 | 370 | 7,693 | −18% |

By attacker variant, over all (T, ON):

| Attackers | Spoofed | Goodput (kbit/s) |
| ---: | :---: | ---: |
| 1 | no | 7,650 |
| 1 | yes | 7,656 |
| 3 | no | 7,016 |
| 3 | yes | 6,975 |

**Reading:**
- The damage grows with the duty cycle ON/T. T = 1 s with ON = 0.5 s cuts goodput by two thirds.
- At T = 4 s with ON = 0.1 s, the hold-out configuration, the effect is small (−3%). That is the hardest case to detect.
- Three attackers hurt more than one. Spoofing changes the source addresses, not the load, so it has no effect on goodput.
- The literature's 176.61 → 27.65 kb/s drop came from a much slower link, so it is not comparable with this 10 Mbit/s bottleneck.

## Problems found and fixed
1. **Spoofed traffic never arrived (first run).** Docker drops frames on an internal network whose source address is outside the network's subnet, so `hping3 --rand-source` packets never reached even the router. All 36 spoofed episodes of the first run had zero attack packets, and that run was discarded (kept in `data/raw/roq/run1_nospoof/`). Spoofed episodes now draw a random source per packet from 10.10.0.100–.249, rewritten by nftables in the attacker (spec §2.4 updated).
2. **Queue drain at episode end.** Covered by the 50 ms `DRAIN`; see Checks.

## Limits
- **Spoofing range:** limited to 150 addresses inside the subnet, not the whole IPv4 space.
- **Burst length:** hping3 start-up makes real bursts slightly shorter than ON. Labels use the logged bursts, so they stay correct.
- **Attack-packet loss:** about 3–5% of attack packets are dropped at the full bottleneck queue, whether spoofed or not. The bottleneck is meant to do this.
