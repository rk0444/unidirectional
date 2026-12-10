# Tasks 4.4–4.5: live pipeline and dashboard server

**Code:** `src/engine/detector.py`. **Tests:** `tests/test_detector.py`.

```
capture thread ──(queue, 65,536; drops counted)──► processing thread
  libpcap (pcapy-ng, Linux)       parse → resegment → WindowAggregator → per closed second:
  or a PCAP file (tests, demos)   batched inference (mean of XGBoost and FRE) → BufferBank → §7.3 events
```

- **Same feature code as training.** Parsing, TSO/GRO resegmentation and windowing are the functions that built the training windows (`src/datasets/build_windows.py`).
- **Capture.** Live capture uses a header-only snaplen of 160 B and a BPF filter on the protected prefixes (`ip and (dst net …)`). It needs Linux and the NET_RAW and NET_ADMIN capabilities: in the runtime image, `python-capture` with only those two (System Architecture, Module 1). pcapy-ng is not installed on Windows.
- **Windows close** when a later packet arrives. When live, they also close on the clock, 0.2 s after their end, so a quiet network still clears its incidents.
- **Events** follow Design Spec §7.3, including the emission rules added there:
  - one event for each window in WARNING or INCIDENT;
  - one closing LEGITIMATE event;
  - `degraded_window` when more than 1% of packets were dropped.

  Dropped packets are charged to the window that is open when the drop is seen, because they are newer than the windows already closed.

## Offline replay of the port-scan run (edge view, `scanedge_20261205T105518.pcap`)

The whole capture was replayed through the threads with the real decision model (`src/engine/detector.py --pcap`). It covers every split, so this checks the pipeline, not a held-out result.

**Parity.**
- All 3,948 windows of the training parquet match the live windows exactly (max difference < 1e-6), except the first 10 seconds after the run start.
- Those 10 differ only because the offline build skips the setup traffic before the run, which the live run keeps in its 10 s memory.
- The live run has 3 more windows, all from that setup period.

**Detection.**
- 40 of 41 scan episodes raised an INCIDENT, with a median delay of 3 s.
- 151 of 2,019 benign windows were in INCIDENT. That is roughly the clear-down linger of 41 incidents (about 4 s each); I did not separate the two here.

**Events.** 1,365 in total: 1,220 INCIDENT (303 CRITICAL, 917 HIGH), 99 WARNING and 46 closing LEGITIMATE events.

**Speed.** 2,228,208 packets in 363 s, about **6,100 packets/s**, with 0 queue drops. This is a file replay on the Windows development machine, with the reader thread sharing the Python GIL. The spec target is ≥ 10,000 packets/s on one core. This will be measured properly in Phase 5 (capped container, `tcpreplay`), and it is a risk to track there.

## Change made in this task: fuzzy-only warning turned off

The first replay raised **1,895 LOW warnings** (from s_fuzzy alone) in about 3,950 windows. On validation:

| s_fuzzy ≥ | Benign windows | Attack windows (all) | CIC-IDS2017 attack windows |
| :--- | ---: | ---: | ---: |
| 0.6 | 12% | 22–32% | 5.5% |
| 0.7 | 4.6% | 5–15% | |
| 0.9 | 0% | 0% | |

RoQ-testbed benign windows reach s_fuzzy ≥ 0.6 in 99–100% of seconds. So the score does not single out attacks, and the validation-tuned setting for the fuzzy-only warning is "never" (`FUZZY_WARN = inf`; Design Spec §5.5 explains why). s_fuzzy is still computed, used inside FRE and shown in every alert. The 4.3 incident results do not change, because that replay already used s_fuzzy = 0.

## Not done here

- **Live capture** has run only on a Docker interface (the 4.5 demo, below), not yet on a physical TAP or SPAN port.
- ~~Drops inside libpcap are not counted~~: counted since task 5.2 (`reports/edge_benchmark.md`).
- ~~FRE's fuzzy step runs twice per batch~~: the edge runtime (task 5.2) computes it once.

## Task 4.5: dashboard server and end-to-end demo

**Code.**
- `src/dashboard/server.py` (FastAPI, one Uvicorn worker, detector in the same process).
- Tests: `tests/test_server.py` runs a real server, a WebSocket client and the REST calls.
- Demo: `testbed/docker-compose.demo.yml`, `testbed/demo/`, and the steps in `testbed/README.md`.

**Endpoints.**
- `/ws/events` sends `{"type": "alert" | "telemetry", "data": …}` (Design Spec §7.3).
- `/api/v1/alerts?since=` returns alerts from a ring buffer of the last 1,000.
- `/api/v1/telemetry`.
- `/api/v1/health`: reports `error` if the capture or processing thread failed, plus the packets seen.
- `/` serves the dashboard (task 5.1, below).

**Demo setup.** A 180 s slice of the port-scan edge capture was replayed with `tcpreplay` into an `internal: true` Docker network:
- the slice holds a 30 s baseline, then a stealth, a connect and a UDP scan;
- the detector (`ids-edge` runtime image, `python-capture` with only NET_RAW and NET_ADMIN) captured it from `eth0`;
- a WebSocket client container logged every message.

| | Result |
| :--- | :--- |
| Packets replayed / dropped | 100,810 / 0 (0 degraded windows) |
| Alert delay after window close (target ≤ 1 s) | p50 0.07 s, p95 0.26 s, max 0.26 s |
| INCIDENT runs | 2: 26 windows PORTSCAN (stealth scan); 31 windows, 28 PORTSCAN and 3 VOLUMETRIC_DOS (connect scan) |
| UDP scan | No incident, as expected: only 2% of UDP-scan windows are labelled PORTSCAN (the scanner sends a minority of the packets, majority rule; `reports/scan-testbed.md`) |
| Window inference (mean of XGBoost and FRE) | median 15.6 ms, max 88.8 ms |
| Parse + features per packet | median 56 µs (task 5.2 found this included window inference; corrected: 18.8 µs mean) |
| RSS | 219 MB |
| CPU | median 4% of a core at about 550 packets/s |

**Watching it live (2026-12-10).** The detector now also joins a second, ordinary network with the dashboard published at 127.0.0.1:8080. Its interfaces are named (`cap0` for capture, `ui0` for the dashboard), so the second network cannot change which one it captures on. Rerun with the rebuilt `ids-edge` image and the browser watching:
- 100,810 packets captured, 0 dropped;
- two port-scan incidents (29 s and 32 s), both attributed to 10.10.0.31; the UDP scan was not flagged, as above;
- the page ended on "All clear";
- 108 MB RSS, 27 µs per packet, 4% of a core.

The steps for an audience are in `docs/demo-script.md`.

**Problems found and fixed while building the demo:**
- **Frames dropped by Docker.** Docker drops frames on an internal network whose source address is outside the network's subnet. The demo network now uses the capture's subnet, 10.10.0.0/24. The first run delivered 16 of about 28,000 frames.
- **Thread-pool overhead.** FRE's forest predicted with `n_jobs=-1`, which starts a thread pool for every few-row batch. Both models now run with `n_jobs=1`: inference fell from a median of 50 ms to 15.6 ms, and per-packet cost from 111 to 56 µs.
- **Silent thread failures.** A failed capture or processing thread now sets `/api/v1/health` to `error` with the reason. Before, the server kept answering with empty telemetry.

**For Phase 5 (edge benchmark):** all three were resolved in task 5.2 (`reports/edge_benchmark.md`): 111 MB RSS, 18.8 µs per packet, 25,000 packets/s sustained.
- **Memory.** RSS is 219 MB, above the ≤ 200 MB target (stretch ≤ 128 MB). Both models, pandas and FastAPI are loaded. This is measured on Docker Desktop, not yet with the 512 MB cap.
- **Packet cost.** 56 µs is just above the ≤ 50 µs mean target.
- **Throughput.** The ≥ 10,000 packets/s target is still unmeasured; the demo ran at only about 550 packets/s.

## Task 5.1: dashboard UI

**Code.** `src/dashboard/static/` (`index.html`, `app.js`, pre-built `app.css`, Chart.js 4.6.2 in `vendor/`). No CDN and no Node.js: the CSS is built with the Tailwind v3.4.17 standalone CLI, which is kept out of git in `tools/`:

```
tools/tailwindcss.exe -c src/dashboard/tailwind.config.js -i src/dashboard/input.css -o src/dashboard/static/app.css --minify
```

Rebuild it after changing classes in the HTML or JS.

**Panels.**
- **Telemetry tiles** for the last closed window: CPU, RSS, parse + features per packet, window inference and drop rate, each marked against its Design Spec §6 target (drop rate: the 1% degraded-window rule).
- **Incident feed**, newest first: time, host, threat (or "cleared"), severity, P(attack), top 3 sources with packet share. Selecting a row selects the host.
- **Decision buffer** of the selected host: state, fuzzy suspicion, ED use, the last 5 P(attack) values, and S(t) with the θ_W and θ_I lines.
- **Evidence** for the selected host's alert windows: packets, distinct source ports, 5-tuple entropy with the small-PSH ratio (both 0–1), sub-bin CV, and stacked TCP flags. Only alert windows are sent, so the lines break where windows are not consecutive.

The page backfills from `/api/v1/alerts`, then follows `/ws/events` and reconnects every 2 s if the socket closes. Live and backfilled alerts are merged in time order, a reconnect backfills from 1 s before the last alert (several hosts share a window time), and the page redraws at most once per frame. All alert text is set with `textContent`.

**Checked** in a browser against `--pcap data/raw/demo/demo.pcap` (63 alerts), at narrow and wide widths. In file mode the replay runs flat out, so the tiles read about 100% CPU and 91 µs per packet: those are not edge measurements (task 5.2).

### Redesign for first-time readers (2026-12-09)

The first version showed the data but not the answer. The first thing on screen was CPU and memory, the feed had one row per second (the demo's port scan filled 63 rows), and every label was a symbol or a code (P(attack), S(t), θ, sub-bin CV, VOLUMETRIC_DOS). The page was rebuilt so it answers four questions, in reading order. Chart rules: the dataviz skill. General UI rules (plain words, focus, tap size): the tasteskill plugin. Its marketing-page structure does not fit a console and was not used.

1. **"Are we under attack?"** A status banner with an icon, a word and a colour: "Under attack: port scan on 10.10.0.10 · Going on for 19 s", "Watching: unusual traffic to …", or "All clear: no attack right now · last attack ended 64 s ago". It is an `aria-live` region, and a key under it explains the three states.
2. **"Which machines?"** One card per machine with its state and current threat.
3. **"What happened?"** Per-second alerts are grouped into **attacks**: a run for one machine from its first WARNING/INCIDENT window to the LEGITIMATE clear event, or 30 s of silence. The demo's 63 alerts become 2 attacks. Each row shows the threat in words (code underneath), start, duration, status, worst level and busiest sender.
4. **"Why was it flagged?"**
   - **What this attack is:** two plain sentences per class.
   - **Threat level over time:** S(t) over shaded Normal / Warning / Attack zones, named on the y-axis.
   - **Last 5 seconds:** five cells, each showing that second's attack chance.
   - **Evidence:** only the 2–3 features that define the class, each with its normal range and an "above normal" flag, e.g. "759 different ports contacted (normal: up to 23)". Normal ranges are the 5th–95th percentiles of the 387,249 benign *training* windows, edge view (`python -m src.dashboard.normal_ranges` → `static/normal.json`).
   - **A sentence on model confidence.**
   - **Collapsed:** all evidence values, every second of the attack, and the model internals (fuzzy suspicion, prototype check, score and thresholds), each explained.
   - **Ended attacks show their peak, not their last second,** which is the wind-down: the model's confidence and the last-5 cells at the peak of S(t), and each evidence feature's highest value in any one second.
5. **"Is the sensor OK?"** A one-line strip ("Sensor healthy · 20 µs per packet · 0% lost · …"). It names any value over its target and expands to the old tiles.

**Likely source (added the same day).** `top_sources` ranks (source, port) pairs by packets. A port scanner sends one packet to each of many ports, so it ranks low: in the demo the scanner, 10.10.0.31, had 1% and the web clients 99%.
- **Detector.** It now also counts, per window, each source's packets, SYNs, distinct destination ports and distinct source ports. Each alert gets `suspects`, ranked by the predicted class's signature (Design Spec §7.3).
- **Dashboard.** It names the likely source of an attack: the address ranked first in the most seconds.
- **Result.** In the demo both attacks name **10.10.0.31**, the testbed's scanner, ranked first in 28 of 32 and 28 of 29 seconds, with up to 759 ports in one second. The web clients ranked first only in a few seconds, which are named as "also ranked first at times".
- **Cost.** About +1 µs per packet: 20.95–21.09 µs against 19.67–20.24 µs for the whole detector with a stub model on the demo capture, best of 5, two runs each, on the development machine.
- **Limit.** This is header evidence, not proof. Spoofed sources are named as they appear.

**Checked.**
- **Browser:** the full demo capture, and a cut of it that ends mid-attack (to see the ongoing state), at 1440×900 and 390×844 with no sideways scroll.
- **Keyboard:** Enter selects a row and moves `aria-selected`.
- **Colour:** the dataviz palette validator. Status colours are the skill's fixed dark-mode set and clear 3:1 as marks; text stays in the text inks.
- **Not checked:** the term tooltips on keyboard focus (the browser pane had no window focus); screen-reader output.

`/api/v1/health` now also returns the protected prefixes, so the banner can name what is watched before any alert arrives.

### Console restyle (2026-12-10)
The 2026-12-09 page read clearly but looked plain. It is now laid out as an analyst console (design: `docs/superpowers/specs/2026-12-10-dashboard-console-design.md`):
- an icon rail and a top bar with the live status and the protected network;
- a headline row: a status card in plain words, active attacks, machines hit out of those watched, packets per second and packets lost;
- the attack table with severity chips and the threat-level chart under it, and the detail panel with this attack's evidence against the normal range as bars.

The stack is unchanged (vanilla ES6, Chart.js, pre-built Tailwind). A React rebuild like ThreatLens was considered and rejected: it adds about 160 npm packages to a security sensor's console and breaks the stack rule, with nothing extra on screen. IBM Plex Sans and Mono (SIL OFL 1.1) are served from `static/fonts/`, so nothing loads from the internet. A test keeps every id the script looks up present in the page.

**Palette (Midnight cyan).** Contrast is measured against page `#070D1A`, surface `#0D162A` and raised `#13203A`:

| Use | Colour | Contrast, lowest |
| :--- | :--- | ---: |
| Text | `#E4ECF7` | 13.6:1 |
| Secondary text | `#9DB0CC` | 7.3:1 |
| Muted text | `#7A8DAB` | 4.8:1 |
| Accent and data series | `#22D3EE` | 9.0:1 |
| Critical | `#FF4D6D` | 5.0:1 |
| High | `#FF9333` | 7.3:1 |
| Warning | `#FDE047` | 12.3:1 |
| Good | `#2ECC71` | 7.7:1 |

The dataviz validator, run on the four status colours against the surface, passes colour-blind separation (worst adjacent ΔE 11.2, deutan) and the normal-vision floor (worst 16.7). Its lightness-band check fails, but that check is for categorical series, not status colours. The first warning/high pair (`#FBBF24`/`#FF9F43`) failed the normal-vision floor at ΔE 8.4, so both were replaced. Every status colour comes with a symbol and a word.

**Checked in the browser:**
- the mid-attack capture ("Under attack: port scan on 10.10.0.10", likely from 10.10.0.31) and the full demo ("All clear", two scans, both from 10.10.0.31), at 1440, 1024 and 390 px;
- no sideways scroll at 390 px, and no console errors;
- both fonts load;
- with the server stopped, the pill reads "Reconnecting…" and packets/s shows "–".
