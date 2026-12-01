# Packet Label Join: CIC-IDS2017 (task 2.1)

Run on 2026-12-02. Code: `src/labels/flow_join.py`; rule from Design Spec §3.3.
Only packets inbound to the protected LAN are labelled (192.168.10.0/24, excluding .255), because those are the only packets the window extractor counts.

Re-run one day:
```
python -m src.labels.flow_join data/raw/cicids2017/<Day>-WorkingHours.pcap data/raw/lycos/lycos-ids2017/pcap_lycos/<Day>-WorkingHours.pcap_lycos.csv reports/spot_check/<Day>.csv
```

## 1. Flow labels: check against LYCOS-IDS2017

LYCOS ships its flows unlabelled (`NeedLabel`). Its own `labelling.py` labels them with attacker-IP and time-range rules. Those rules are ported unchanged into `RULES`, in the same order.

On the 2,090,609 flows, they reproduce the paper's per-class counts **exactly**:

| Class | Flows |
| :--- | ---: |
| DoS Hulk | 158,988 |
| PortScan | 160,106 |
| DDoS | 95,683 |
| DoS GoldenEye | 6,765 |
| DoS Slowloris | 5,674 |
| DoS Slowhttptest | 4,866 |
| FTP-Patator | 4,003 |
| SSH-Patator | 2,959 |
| Web attacks | 2,033 |

Benign comes to 1,395,675 flows, against 1,395,659 reported: 16 flows apart, or 0.001%.

## 2. Packet coverage (all 5 days, 32,933,760 inbound packets)

How each packet got its label:
- **flow:** inside a LYCOS flow with the same 5-tuple.
- **flow_tail:** at most 1 s after such a flow ended.
- **fallback:** no flow matched, so the attacker-IP / time rule labelled it.
- **none:** no flow and no rule matched, so it is labelled BENIGN.

| Class | flow | flow_tail | fallback | none | Total | Not from a flow |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 27,235,060 | 795,495 | — | 32,369 | 28,062,924 | 0.12% |
| BRUTE_FORCE | 98,134 | 11,009 | 8 | — | 109,151 | 0.01% |
| PORTSCAN | 162,235 | 424 | — | — | 162,659 | 0.00% |
| SLOW_HTTP | 67,162 | 1,206 | 1,404 | — | 69,772 | 2.01% |
| VOLUMETRIC_DOS | 861,902 | 1,117,996 | 90,865 | — | 2,070,763 | 4.39% |
| EXCLUDE | 2,310,943 | 142,817 | 4,731 | — | 2,458,491 | 0.19% |

Packets per day:

| Day | Packets |
| :--- | ---: |
| Monday | 6,745,692 |
| Tuesday | 6,738,771 |
| Wednesday | 8,000,542 |
| Thursday | 5,559,833 |
| Friday | 5,888,922 |

**`EXCLUDE`** covers out-of-scope attacks (web attacks, Heartbleed, bot) and everything LYCOS drops: all of Thursday afternoon, the mislabelled flows to 205.174.165.73, and the possible C&C hosts. These packets must not be treated as BENIGN. **Task 2.2 decides** how windows that contain them are handled.

## 3. Findings

1. **TCP teardown falls outside LycoSTand flows.** LycoSTand ends a flow at its first FIN/RST.
   - The trailing ACK/FIN/RST packets arrived a median of 11 ms later (90th percentile 18.5 ms).
   - With a strict "inside the flow" join, 56% of Wednesday's DoS packets and 63% of Friday's DDoS packets went to the fallback.
   - The 1 s `flow_tail` grace brings this down to 0.2% (Wednesday) and 11.5% (Friday). Design Spec §3.3 is updated.
2. **The remaining DDoS fallback (87,743 packets, Friday) is RST-ACKs that the attack tool sends 2–11 s after a connection's flow ended** (median 6.2 s).
   - All come from the attacker (172.16.0.1) inside the DDoS window, so the rule labels them correctly.
   - Widening the grace to 11 s+ was rejected, because it would start attaching unrelated later packets to old flows.
3. **The SLOW_HTTP fallback (1,404 packets)** is attacker packets on port 80 inside the slowloris window, more than 1 s after any flow with their 5-tuple. That fits keep-alives on connections LycoSTand had already timed out. They are labelled by the rule, as the spec intends.
4. **Unmatched benign packets are 0.12%.**

## 4. Manual spot-check (still to do: by hand in Wireshark)

`reports/spot_check/<Day>.csv` holds up to 100 random packets per class per day (seed 0).
- Each row has the frame number, timestamp, 5-tuple, label, how the label was found, and a Wireshark filter (`frame.number == N`).
- Open the day's PCAP in Wireshark, paste the filter, check that the packet fits its label, and fill in `checked_ok`.
- The sample: 500 BENIGN, 100 each of BRUTE_FORCE, PORTSCAN and SLOW_HTTP, 200 VOLUMETRIC_DOS and 300 EXCLUDE. It includes 22 fallback and 141 flow_tail rows.

## 5. Distributed Slowloris traces (Zenodo 8316038)

These traces ship without labels. The publishers' generator script (`gerar_base_v4.py` in the companion record, https://zenodo.org/records/23602955; all files' MD5s match the record) defines the attacker addresses and an attack connection. That rule is ported in `src/labels/slowloris_labels.py`:
- **Attack connection:** a TCP connection from a listed attacker to the victim port whose HTTP request never completed. Completed means the header ends with a blank line and the body reaches its `Content-Length`.
- **HTTPS trace:** every attacker connection counts.
- **Connection boundaries:** a new connection starts at a client SYN; a retransmitted SYN does not start one.
- Payload is read only in this offline labelling pass; the detector never sees it.

The record names the traces differently; they were matched by victim port and by attacker addresses seen in the traffic. All 14 listed attacker IPs appear in their traces.

| Trace (record's name) | Victim | Attackers | Attack conns | SLOW_HTTP pkts | BENIGN pkts to victim |
| :--- | :--- | :--- | ---: | ---: | ---: |
| `emulated` (emulado) | 192.168.7.2:80 | 192.168.4.2, .5.2, .6.2 | 1,383 of 1,391 | 6,108 | 32,648 |
| `lan` (real, LAN-IFTO) | 10.107.0.55:8080 | 10.103.0.26, 10.102.0.253, 10.103.0.7 | 6,014 of 6,031 | 39,501 | 41,513 |
| `man_if` (ifto, MAN-IFTO) | 192.168.200.2:8080 | 200.129.176.42, 179.253.172.47, 177.79.29.75, 177.79.33.21 | 8,547 of 8,570 | 42,084 | 89,848 |
| `man_pal` (prefeitura, HTTPS) | 192.168.1.26:443 | 179.155.153.205, 179.105.175.44, 179.155.155.169, 191.31.173.9 | 12,255 of 12,255 | 161,028 | 227,103 |

The completed-request exception matters in MAN-IF: its 23 completed attacker connections carry 5,706 packets (12% of the attackers' packets).

## 6. Window labels (task 2.2)

`src/labels/window_labels.py` applies Design Spec §3.3. That section is now extended with two rules the spec had left open:
- **EXCLUDE:** any window with an EXCLUDE packet is labelled EXCLUDE and dropped.
- **RoQ episodes:** every window inside a RoQ episode with an attack fraction below 0.5 is labelled ROQ, not only the quiet ones.

## 7. Not covered here
- **Packet labels are not saved to disk.** Task 2.4 recomputes them in the same pass that builds the windows (about 45 min for the whole week).
