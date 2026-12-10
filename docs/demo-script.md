# Demo script (task 5.5)

About 7 minutes, plus questions. The live part is a protected server (10.10.0.10) being port-scanned. The attack traffic is replayed into an isolated Docker network, and the detector captures it live from its network interface, the way it would sit on a real network tap. The dashboard runs in the browser on this laptop.

## The day before
1. Start Docker Desktop. Check that `docker version` shows a server version.
2. Rebuild the runtime image if any code changed since the last build:
   `docker build -f docker/Dockerfile.runtime -t ids-edge .`
3. Do one full run-through (below), timing it.
4. Record that run (Windows: Win+Alt+R in Xbox Game Bar, or OBS) as a backup video.
5. Check the fallback (below) works.

## Before the judges come in (5 min)
From `testbed/`:
```
docker compose -f docker-compose.demo.yml down -t 2
docker compose -f docker-compose.demo.yml up -d detector
```
Open http://127.0.0.1:8080 in the browser and make it full screen (F11). Wait for the green "Live" pill. The status card reads "All clear", with 0 packets/s. Leave the slides open on the architecture slide.

## Talk track

**1. The problem (1 min, slides).**
- Many networks can only give a sensor a copy of one direction of traffic: what arrives at the servers, never the replies.
- The sensor should be cheap: one CPU core and half a gigabyte of memory.
- It reads packet headers only, never the content, so it also works on encrypted traffic.
- The question: can such a sensor still tell normal traffic from 5 kinds of attack, fast enough to act on?

**2. How it works (1 min, architecture slide).**
- Packets go into 1-second windows for each protected machine, 37 header features each.
- The model is the average of XGBoost and FRE, and labels each second.
- The decision buffer only raises "Under attack" after 3 of the last 5 seconds look like an attack, so a single odd second doesn't cause an alarm.

**3. Live demo (3 min, browser).** Start the attack traffic in a terminal next to the browser, from `testbed/`:
```
docker compose -f docker-compose.demo.yml up -d replay
```
The replay waits 40 s, then sends 3 minutes of traffic. Times below are from when it starts sending.

| Time | On screen | Say |
| :--- | :--- | :--- |
| 0–30 s | Packets/s rises to about 500. Still "All clear". | "Normal web traffic to the server. The model sees it every second and stays quiet." |
| ~33 s | Status turns yellow: Watching. | "One second looked like a scan. One second isn't enough." |
| ~38 s | Status turns red: **Under attack: port scan on 10.10.0.10, likely from 10.10.0.31**. | "Three of the last five seconds: now it's an incident. The alert reached the screen 0.07 s after the second closed." |
| (while it runs) | Click the attack row. Point at the evidence: hundreds of ports per second against a normal of up to 23. | "It explains itself: what the attack is, who's doing it, and how far from normal." |
| ~64 s | All clear. | "Scan over, incident closed." |
| ~84–116 s | A second scan (a full-connection scan): Under attack again, then clear. | "A different scanning technique, same answer." |
| 116–180 s | A UDP scan: no alert. | Say it before they notice: "This UDP scan isn't flagged. The scanner sends a small share of the traffic, and our labels only call a second an attack when attack packets are the majority. It's a known limit, in the report." |

**4. Results (1.5 min, slides).** Measured on the held-out test data and the edge benchmark:
- macro-F1 0.956 on the live (edge) view, target 0.95;
- every attack run in the test data detected, with a median delay of 3 s;
- 25,000 packets/s on one capped CPU core with no drops, 18.8 µs per packet, 111 MB of memory.

**5. Limits (30 s).**
- Tested on Docker networks and public datasets, not yet on a physical network tap.
- Without our own easy port-scan run, macro-F1 is 0.932, below the target.
- The likely source is evidence from headers, not proof: a faked sender address would be named.

## If something goes wrong
- **The dashboard doesn't load:** run `docker compose -f docker-compose.demo.yml logs detector` from `testbed/`. Models take about 10 s to load after `up`.
- **Docker won't start:** use the same detector on the recorded capture, without Docker, from the repo root:
  `.venv\Scripts\python -m src.dashboard.server --pcap data/raw/demo/demo.pcap --protect 10.10.0.0/24 --port 8000`
  Open http://127.0.0.1:8000. It replays at full speed, so the attacks are already in the list when it opens. Walk through them the same way, and say that it's the recorded capture.
- **Nothing works:** play the backup video.

## Run it again
```
docker compose -f docker-compose.demo.yml up -d --force-recreate replay
```
After the demo: `docker compose -f docker-compose.demo.yml down -t 2`.

## Likely questions
- **Why not watch the server's replies too?** Many deployments can't: a one-way tap, asymmetric routing or a data diode. Working without them is the point of the project.
- **Why accuracy isn't the headline:** about 98% of the test windows are normal, so a model that always says "normal" scores 98%. Macro-F1 weighs every class equally.
- **Why train and test on different days?** Random splits leak neighbouring seconds of the same attack into the test set. The splits are by time, with gaps in between.
- **Could it watch my laptop's own browsing?** It's built to protect servers. A laptop's inbound traffic is mostly replies, such as a video streaming in, which this model was never trained on and would likely flag as a flood.
