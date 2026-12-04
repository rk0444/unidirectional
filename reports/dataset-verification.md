# Week-1 Dataset Verification Checklist (task 1.2)

Checked on 2026-11-30 against the downloaded files in `data/raw/` (not committed) and the publishers' pages.
Checklist source: Datasets & Models Spec §6.

## Findings that affect later phases

1. **The CIC-IDS2017 PCAPs are pcapng despite the `.pcap` name.** Their magic bytes are `0a 0d 0d 0a`. Read them with `dpkt.pcapng.Reader`; `dpkt.pcap.Reader` rejects them. The Slowloris traces are classic pcap.
2. **The LycoSTand CSVs ship unlabelled.** All 2,090,609 rows have `label = NeedLabel`. LYCOS's `labelling.py` (or our own join, task 2.1) must run before they can be used. The reported total of 1,837,500 flows is the count after that step.
3. **The flow join is possible.** Each LYCOS row has `flow_id`, the 5-tuple, a `timestamp` (µs epoch, UTC) and `flow_duration`.
4. **The published attack times are local time, UTC−3.** Captures start at 11:42–11:59 UTC, which is 08:42–08:59 local and matches the 09:00 start. Add 3 h to the UNB schedule to get UTC.
   - **Confirmed on packets (2026-12-02):** during 12:47–13:10 UTC Wednesday, all 36,038 packets to 192.168.10.50:80 came from **172.16.0.1** (the NAT address), against 1,204 outside that window.
5. **MAN-Pal is not the small trace the spec assumed** (§2.3: about 23.6 MB, used as the held-out environment).
   - In Zenodo record 8316038, `man_pal.pcap` is 710.5 MB and its victim serves **HTTPS on port 443**.
   - Measured: TLS does **not** push the payloads over 100 B. MAN-Pal has the highest small-PSH share of the four traces (0.21; the HTTP traces are at 0.01–0.04).
   - **Decided (2026-12-01): MAN-IF is the held-out environment.** MAN-Pal stays in training as the only TLS example. The spec (§2.3) is updated to match.
6. **`emulated.pcap` ends with a truncated record** (11 bytes after packet 73,467). Every PCAP reader must stop cleanly on `dpkt.NeedData`.
7. **CIC-IDS2017 was captured with NIC offloads on.** In the first 6.39M Wednesday packets, **1,506,243 (24%) have an IP total length over 1500 B**, i.e. merged (GRO/TSO) segments.
   - Live capture with offloads disabled (Design Spec §3.1) will never produce these, so `bin_vlarge`, `len_mean`, `len_var` and `byte_count` would differ between training and serving.
   - **Decided (2026-12-04, task 2.5):** oversized TCP packets are split into MTU-sized segments when the offline PCAPs are windowed (Methodology §7.1). The measurement is in `reports/eda.md` §4.
8. **The expected Slowloris signature is weak in the data.** Spec §3.2 predicts a high `small_psh_ratio` and a low `len_var`.
   - CIC: windows on 192.168.10.50 during the slowloris attack have a median `small_psh_ratio` of **0.000**, a median `len_var` of about 11,900, and a median of 19 source ports.
   - Zenodo traces: only 1–4% of packets to the HTTP victims are PSH with a 1–100 B payload.
   - These are hypotheses for EDA (task 2.5), not bugs, but `small_psh_ratio` may carry much less weight than assumed.
9. **Small timestamp disorder.** 2,239 Wednesday packets step back in time, by at most 0.014 ms. `WindowAggregator` could then record a slightly negative `iat_min_ms`. First left as is; **fixed on 2026-12-04**, because the RoQ captures have packets up to 6.4 ms late and a packet over 1 s late (a clock step in live capture) could crash the aggregator. A late packet now counts as arriving with the one before it.
10. **Warm-up of the 5-second context features.** A destination's first four windows have inflated `ctx5_subbin_cv` and `ctx5_peak_ratio`, because the 50-bin history starts as zeros (steady traffic gives 2.0 → 1.2 → 0.8 → 0.5 → 0.0). The §7.2 example values match a window from the fifth second onwards. EDA should check that newly seen destinations do not look like RoQ.

## 1. CIC-IDS2017 PCAPs

**Source.**
- The official download (https://www.unb.ca/cic/datasets/ids-2017.html → cicresearch.ca) requires a registration form.
- The files used here come from the unofficial Hugging Face mirror `bencorn/CICIDS2017`.
- Sizes match the official per-day listing; CIC publishes no hashes, so "verified" below means the mirror's LFS SHA-256.
- Optional: re-hash against an official copy if one is obtained via the form.

| File | Size | Official listing | SHA-256 (mirror) | Capture start (UTC) |
| :--- | ---: | ---: | :--- | :--- |
| Monday-WorkingHours.pcap | 10.82 GB | 11.0 G | OK | 2017-07-03 11:55:58 |
| Tuesday-WorkingHours.pcap | 11.05 GB | 11 G | OK | 2017-07-04 11:53:32 |
| Wednesday-workingHours.pcap | 13.42 GB | 13 G | OK | 2017-07-05 11:42:42 |
| Thursday-WorkingHours.pcap | 8.30 GB | 7.8 G | OK | 2017-07-06 11:58:58 |
| Friday-WorkingHours.pcap | 8.84 GB | 8.3 G | OK | 2017-07-07 11:59:39 |
| **Total** | **52.4 GB** | ≈ 51 G | | |

- All files are link type 1 (Ethernet).
- The spec's "about 50 GB" holds.
- Thursday and Friday are listed in GiB (7.73 and 8.23 GiB).

**Topology (UNB page).**
- Victim LAN: 192.168.10.0/24. The page lists hosts, not a prefix.
- Firewall: 205.174.165.80 outside, 172.16.0.1 inside (NAT). Attack traffic inside the LAN therefore comes from **172.16.0.1**.
- DNS/DC: 192.168.10.3.
- Main victim (Ubuntu 16 web server): 192.168.10.50, public 205.174.165.68.
- Attackers: Kali 205.174.165.73; DDoS bots 205.174.165.69–71.
- **Protected prefix for the extractor: `192.168.10.0/24`, excluding the broadcast address 192.168.10.255**, which appears among the top destinations.

**In-scope attack schedule.** Times are as published (local, UTC−3); add 3 h for UTC.

| Day | Attack | Local time | Victim | Project class |
| :--- | :--- | :--- | :--- | :--- |
| Mon 3 Jul 2017 | (benign only) | 09:00–17:00 | — | BENIGN |
| Tue 4 Jul | FTP-Patator | 09:20–10:20 | 192.168.10.50 | BRUTE_FORCE |
| Tue 4 Jul | SSH-Patator | 14:00–15:00 | 192.168.10.50 | BRUTE_FORCE |
| Wed 5 Jul | DoS slowloris | 09:47–10:10 | 192.168.10.50 | SLOW_HTTP |
| Wed 5 Jul | DoS Slowhttptest | 10:14–10:35 | 192.168.10.50 | SLOW_HTTP |
| Wed 5 Jul | DoS Hulk | 10:43–11:00 | 192.168.10.50 | VOLUMETRIC_DOS |
| Wed 5 Jul | DoS GoldenEye | 11:10–11:23 | 192.168.10.50 | VOLUMETRIC_DOS |
| Fri 7 Jul | PortScan (firewall on, then off; 15 nmap modes) | 13:55–15:29 | 192.168.10.50 | PORTSCAN |
| Fri 7 Jul | DDoS LOIT | 15:56–16:16 | 192.168.10.50 | VOLUMETRIC_DOS |

Out of scope:
- Wednesday: Heartbleed (15:12–15:32).
- Thursday: web attacks (09:20–10:42) and infiltration (14:19–15:45).
- Friday: Botnet ARES (10:02–11:02).

## 2. CIC-IDS2017 flow CSVs (the copy bundled with LYCOS)

| Check | Reported | Measured |
| :--- | ---: | ---: |
| Flow records (non-empty) | 2,830,743 | **2,830,743** ✓ (3,119,345 rows incl. 288,602 empty rows in the Thursday-afternoon file) |
| BENIGN | 2,273,097 | **2,273,097** ✓ |
| Columns | — | 85 (incl. `Flow ID`, addresses, ports, timestamp, `Label`) |

Attack labels measured:

| Label | Count |
| :--- | ---: |
| DoS Hulk | 231,073 |
| PortScan | 158,930 |
| DDoS | 128,027 |
| DoS GoldenEye | 10,293 |
| FTP-Patator | 7,938 |
| SSH-Patator | 5,897 |
| DoS slowloris | 5,796 |
| DoS Slowhttptest | 5,499 |
| Bot | 1,966 |
| Web Attack – Brute Force | 1,507 |
| Web Attack – XSS | 652 |
| Infiltration | 36 |
| Web Attack – Sql Injection | 21 |
| Heartbleed | 11 |

## 3. LYCOS-IDS2017

**Source.**
- https://lycos-ids.univ-lemans.fr/, repo `maupiti-git.univ-lemans.fr/lycos/lycos-ids2017`, tag **`allfeatures@version_1`** (`master` is `only10features@version_2`).
- `git clone` times out on that server (HTTP 504), so the files were fetched individually from the repo's web view (`/raw/allfeatures@version_1/...`).

Files fetched: `pcap_lycos/*.zip`, `cicids2017/csv_files/*.zip`, `labelling.py`, `create_datasets.py`, `README.md`, `requirements.txt`.

| Check | Reported | Measured |
| :--- | :--- | :--- |
| Instance count | 1,837,500 after labelling | **2,090,609 unlabelled flows**. After labelling (task 2.1) the per-class attack counts match the paper exactly and benign differs by 16 flows (`reports/label-join.md`) |
| Feature count | 82 or 84 | **83 columns = 7 identifier columns** (`flow_id`, `src_addr`, `src_port`, `dst_addr`, `dst_port`, `ip_prot`, `timestamp`) **+ 75 flow features + `label`**. The report uses **75 flow features**. |
| Flow IDs and timestamps for the join | — | **Present.** 5-tuple, start `timestamp` (µs, UTC), `flow_duration` |

Rows per day: Monday 367,181; Tuesday 319,637; Wednesday 495,237; Thursday 361,527; Friday 547,027.

**Citation:** A. Rosay, E. Cheval, F. Carlier, P. Leroux, "Network Intrusion Detection: A Comprehensive Analysis of CIC-IDS2017", ICISSP 2022, DOI 10.5220/0010774000003120.

## 4. Zenodo Slowloris traces

**Source.**
- https://zenodo.org/records/8316038 (DOI 10.5281/zenodo.8316038, 2023-09-04).
- Archive: `datasets.rar`, 726,826,006 B, md5 `690c7a1f1bf146ca92222ce8615d60ef`: **OK**.

| Trace | Size (spec) | Size (measured) | Packets | Capture (UTC) | Victim |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `emulated.pcap` | 40.6 MB | 41.6 MB | 73,467 (truncated tail) | 2018-07-08 → 07-11 | **192.168.7.2 : 80** (confirmed) |
| `lan.pcap` | 1.0 GB | 1023.6 MB | 848,419 | 2018-07-16 22:12–22:26 | **10.107.0.55 : 8080** (confirmed: 6,175 connections) |
| `man_if.pcap` | 165.5 MB | 169.5 MB | 213,733 | 2018-06-05 17:51–18:03 | **192.168.200.2 : 8080** (confirmed) |
| `man_pal.pcap` | 23.6 MB | **710.5 MB** | 842,350 | 2019-07-03 18:01–18:09 | **192.168.1.26 : 443 (HTTPS)** (confirmed) |

- **How the victims were identified:** the destination:port with the most distinct source ip:port pairs (connection fan-in). It is unambiguous in every trace: 2,337 / 6,175 / 10,574 / 13,829 connections, against at most 1,393 for the next destination.
- **Unexplained:** the emulated trace spans about 3 days but holds only 73k packets.

**Newer record:** a 2026 record from the same group (https://zenodo.org/records/23602955) has the same four traces under other names (`trafego_EMULADO` 41.6 MB, `trafego_LAN_IFTO` 169.5 MB, `trafego_MAN_IFTO` 1023.6 MB, `trafego_PREFEITURA` 710.5 MB). It confirms the 710.5 MB HTTPS trace, but it swaps the LAN/MAN-IF names compared with the 2023 archive. **The two records disagree on which of the 169.5 MB and 1023.6 MB traces is the LAN capture; use the 2023 archive's names and check against the paper.**

## 5. Edge-IIoTset

Not used (optional in the plan). Skipped.

## 6. Citations for numbers marked *as reported*

| Number | Source |
| :--- | :--- |
| CIC-IDS2017: 5 days, ~50 GB, 2,830,743 flows / 2,273,097 benign | Sharafaldin, Habibi Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018 |
| LYCOS-IDS2017 composition, CIC CSV defects | Rosay et al., ICISSP 2022 (above) |
| Slowloris trace descriptions and sizes | Publication accompanying Zenodo 10.5281/zenodo.8316038 (HAL hal-04621123, "Detection of Slowloris Attacks using Machine Learning Algorithms") |
| Prior-work edge figures (Datasets & Models Spec §5) | **STILL TO DO:** the docs don't name the source |
