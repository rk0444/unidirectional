# RoQ testbed (task 2.3)

An isolated Docker testbed that generates Reduction-of-Quality (RoQ) traces (Datasets & Models Spec §2.4).

## Isolation
- **Network:** a single network, created with `internal: true`. No container has a default route. Checked from the router, victim, client1 and attacker1: 1.1.1.1 and the host LAN gateway do not answer.
- **Docker bridge address:** 10.10.0.1, the Docker bridge's own address inside the Docker VM, does answer. It is not a real host, and nothing is addressed to it.
- **Attack target:** attack traffic is only ever addressed to the victim (10.10.0.10). Its rate is capped at one packet per 100 µs per attacker, and the router caps everything reaching the victim at 10 Mbit/s.
- **Spoofed sources:** used only inside this network. Docker drops frames whose source is outside the internal subnet, so spoofed episodes draw a random source per packet from the unused range 10.10.0.100–.249 (an nftables rewrite in the attacker; `hping3 --rand-source` never arrives).

## Topology (one subnet, 10.10.0.0/24)
On internal bridges Docker drops traffic between subnets, so everything sits in one subnet. Host routes force all traffic to and from the victim through the router.

| Container | Address | Role |
| :--- | :--- | :--- |
| `victim` | .10 | nginx, plus iperf3 servers on :5201 and :5202 |
| `capture` | (victim's network namespace) | `tcpdump -Q in -s 128`: the one-way sensor, inbound packets, headers only |
| `capture_edge` | (router's network namespace) | the same sensor in front of the bottleneck: packets for the victim as they reach the router, before the queue (`edge_*.pcap`) |
| `router` | .254 | HTB 10 Mbit/s towards the victim, then netem with 10 ms delay and a 40-packet limit. Redirects are off. |
| `client1`, `client2` | .11, .12 | continuous iperf3 upload, plus web requests at random intervals |
| `attacker1`–`attacker3` | .21–.23 | `hping3` UDP bursts to the victim's port 9999, following the schedule |

NIC offloads (TSO/GSO/GRO/LRO) are off on every interface, so the capture shows real on-wire packet sizes.

## Run (from `testbed/`)
```
docker compose down -v -t 2                      # stop the old run, empty the capture volume
# move the old data/raw/roq/schedule.csv, bursts_*.csv, roq_*.pcap and edge_*.pcap away first:
# attackers read the schedule once, when they start
docker compose up -d --build                     # starts new capture files
docker compose exec attacker1 /tb/make_schedule.sh
# after the run and a ~20 min benign tail:
docker compose stop -t 10 capture capture_edge
docker compose logs capture capture_edge | grep packets      # "0 packets dropped by kernel"
docker run --rm -v testbed_pcap:/pcap -v <repo>/data/raw/roq:/out roq-testbed sh -c 'cp /pcap/*.pcap /out/'
docker compose down -t 2
```
The sensors write to the Docker volume `pcap` on the Linux side, not to the Windows-mounted folder. In run 3, writing 1.2 GB straight to the mounted folder made the edge sensor miss 21–25% of the TCP packets the victim received. Run 4 reported 0 kernel drops, and a packet-by-packet check found every victim TCP packet of the data range in the edge view (the only 331 missing arrived while the edge sensor was starting, before the data range).
`make_schedule.sh` plans the whole run in absolute epoch seconds and writes `data/raw/roq/schedule.csv`:
- a 300 s benign baseline;
- then 10 rounds. Each round runs all nine (T, ON) pairs, with T ∈ {1, 2, 4} s and ON ∈ {0.1, 0.3, 0.5} s, in shuffled order;
- each episode is 40 s of pulses followed by a 20 s benign gap;
- the attacker variant rotates per round: 1 fixed, 3 fixed, 1 spoofed, 3 spoofed.

Because every configuration appears in every part of the time split (train/val/test), the hold-out pair (T = 4, ON = 0.1) is dropped by configuration, not by time.

The whole run takes about 95 minutes. Override the defaults with `-e ROUNDS=… -e EPISODE=… -e GAP=… -e BASELINE=…`.

Each attacker logs its actual bursts to `data/raw/roq/bursts_attacker<N>.csv`. An episode runs from its first burst start to its last burst end (`src/labels/roq_labels.py`).

## Effect check
```
python -m testbed.throughput data/raw/roq/<capture>.pcap data/raw/roq
```
Measures iperf3 goodput at the victim per (T, ON), against the no-attack seconds.

## Port-scan run (Datasets & Models Spec §2.5)
The same network, victim, router and sensors, plus a `scanner` container (10.10.0.31) running `nmap` against the victim only. There are no RoQ attackers, and the clients send web requests only (`IPERF=0`).
```
C="docker compose -f docker-compose.yml -f docker-compose.scan.yml"
$C down -v -t 2
$C up -d --build router victim capture capture_edge client1 client2 scanner
# about 65 min later the scanner logs "scanner: done":
$C stop -t 10 capture capture_edge
$C logs capture capture_edge | grep packets                   # "0 packets dropped by kernel"
docker run --rm -v testbed_pcap:/pcap -v <repo>/data/raw/scan:/out roq-testbed sh -c 'cp /pcap/*.pcap /out/'
$C down -t 2
```
`scanner.sh` runs:
- a 120 s baseline;
- then 10 rounds of the 7 scan styles in shuffled order (30 s episodes, 20 s gaps);
- then a 300 s tail.
It logs each episode to `data/raw/scan/scan_episodes.csv`. Override the defaults with `-e ROUNDS=… -e EPISODE=… -e GAP=… -e BASELINE=… -e TAIL=…`. Every packet from the scanner is labelled `PORTSCAN` (`src/labels/scan_labels.py`).

## End-to-end demo (task 4.5)
The full alert path: `tcpreplay` → capture → detector → `/ws/events`. It runs inside one more `internal: true` network (`docker-compose.demo.yml`). The demo uses three containers:
- **replay** (testbed image): replays a 180 s slice of the port-scan run: a 30 s baseline, then stealth, connect and UDP scans. The destination MAC is rewritten to broadcast, so the bridge floods every frame to the sensor.
- **detector** (`ids-edge` runtime image): `python-capture -m src.dashboard.server --iface eth0`. It has only NET_RAW and NET_ADMIN, and the models are mounted read-only. It runs the exported edge models: run `python -m src.models.edge` once after training (task 5.2).
- **client:** logs every WebSocket message with its receive time to `data/raw/demo/demo-events.jsonl`.

```
python testbed/demo/slice_pcap.py data/raw/scan/scanedge_<run>.pcap data/raw/demo/demo.pcap 1796468213 180
docker build -f docker/Dockerfile.runtime -t ids-edge .        # from the repo root
docker compose -f docker-compose.demo.yml up --abort-on-container-exit --exit-code-from client
docker compose -f docker-compose.demo.yml down -t 2
python testbed/demo/report.py data/raw/demo/demo-events.jsonl
```

**Watching it live** (the judges' demo, `docs/demo-script.md`): the detector also joins a second, ordinary network that only it is on, so the dashboard is published at http://127.0.0.1:8080. Its interfaces are named, so it always captures on `cap0` (the internal network) and never on the dashboard's `ui0`. Start the detector, open the page, then start the replay:
```
docker compose -f docker-compose.demo.yml up -d detector
docker compose -f docker-compose.demo.yml up -d replay          # again later: add --force-recreate
docker compose -f docker-compose.demo.yml down -t 2
```

**Alert history.** The detector keeps its alerts in `data/raw/demo/demo-alerts.db` (git-ignored), so a restart or `down` loses nothing, and "Download alerts" on the dashboard exports them. Attacks from a rehearsal therefore still show at the next start: delete `data/raw/demo/demo-alerts.db*` before the real demo for a clean screen.

## Edge throughput benchmark (task 5.2)

The detector and server run capped like the edge box (1 CPU, 512 MB, no swap) and capture the demo slice, which `tcpreplay` replays at rising `--pps` rates for about 30 s each. A probe logs `/api/v1/health` and `/api/v1/telemetry` every second. Nothing leaves the `internal: true` network. Needs the `ids-edge` and `roq-testbed` images, the demo slice in `data/raw/demo/demo.pcap`, and the exported models (`python -m src.models.edge`).

```
mkdir -p ../data/raw/bench
BENCH_RATES="2000 5000 10000 15000 20000 30000" docker compose -f docker-compose.bench.yml up --exit-code-from probe
docker compose -f docker-compose.bench.yml logs replay --no-log-prefix > ../data/raw/bench/replay.log
docker compose -f docker-compose.bench.yml down
cd .. && python testbed/bench/report.py data/raw/bench/probe.jsonl data/raw/bench/replay.log
```

`ROUND_S` sets the seconds per rate. `MODEL` picks the decision model (`mean`, the default, or `xgb`, `fre`, `rf`, `dt`); for the MLP add `IDS_IMAGE=ids-dev IDS_PYTHON=python BENCH_WAIT=90`, because PyTorch is only in the dev image. Results: `reports/edge_benchmark.md`.
