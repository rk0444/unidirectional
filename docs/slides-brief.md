# Slides brief: paste this into Claude with your template

## Instructions for Claude
Make a presentation deck from the content below, in the style of the attached reference template: its layout, fonts, colours and title slide.
- **Length.** 11 slides, for a 7-minute talk with a live demo in the middle.
- **Numbers.** Every number below is a measured project result. Use them exactly. Don't add numbers, round differently or invent results. Don't present numbers from other papers as ours.
- **Text.** Short phrases, at most 5 bullets per slide. The speaker notes carry the detail.
- **Screenshots.** Where a slide says *[screenshot: …]*, use the uploaded image with that name.

## Facts to keep consistent
- **Title:** AI-Based Cyber-Threat Detection via Unidirectional IP Traffic Analysis
- **The detector:**
  - It sees only inbound traffic to protected servers, never the replies, and reads packet headers only.
  - Every second it summarises the traffic to each protected server in **37 header features**.
  - It classifies each second into **6 classes**: normal, plus 5 attacks (traffic flood/DoS, slow HTTP (Slowloris), RoQ pulsing, port scan, brute force).
- **Deployed model:** the average of **XGBoost** and **FRE** (a fuzzy–random-forest–Euclidean hybrid).
- **Decision buffer:** an attack is raised only when 3 of the last 5 seconds look like one.

---

## Slide 1: Title
- Title as above, with your name, guide, college and date.

## Slide 2: The problem
- Many networks can give a sensor only **one direction** of traffic (one-way taps, asymmetric routing, data diodes).
- Traffic is increasingly **encrypted**, so content can't be read.
- Sensors should be **cheap**: one CPU core, half a gigabyte of memory.
- **Question:** can a header-only, one-way sensor still detect attacks, fast enough to act on?

*Notes:* most intrusion detectors assume they see both directions of a conversation. This one deliberately doesn't.

## Slide 3: Objectives
1. Features that work on inbound traffic only.
2. Detect 5 attack types, including low-rate ones (slow HTTP, RoQ pulsing).
3. Turn noisy per-second scores into reliable incidents.
4. Run on edge hardware: 1 CPU, 512 MB.
5. A live dashboard a first-time viewer understands.

## Slide 4: How it works (draw as a left-to-right pipeline diagram)
Packet capture (headers only) → 1-second windows per server (37 features) → model (XGBoost + FRE) → decision buffer (3 of 5 seconds) → live dashboard
- The **same code** runs on live traffic and on recorded captures.

## Slide 5: Data
| Source | What |
| :--- | :--- |
| CIC-IDS2017 (52.4 GB of raw captures, 5 days) | DoS, DDoS, Slowloris, port scans, brute force: 638,719 windows |
| Distributed Slowloris traces (Zenodo) | Slow HTTP from several attackers |
| Our RoQ testbed (Docker) | 90 pulsing-attack episodes |
| Our port-scan testbed (Docker) | nmap in 7 scan styles |

- **Split by time, never shuffled**, with 60 s gaps between train, validation and test.

*Notes:* random splits leak neighbouring seconds of the same attack into the test set and inflate results.

## Slide 6: Live demo
*[screenshot: 1-all-clear]*
- "A protected server, 10.10.0.10. Attack traffic replayed into an isolated network, captured live."

*Notes:* switch to the browser here. If the live demo fails, play `backup-demo.mp4`.

## Slide 7: What the demo shows
*[screenshot: 3-under-attack]*
- **Watching** after 1 suspicious second; **Under attack** after 3 of 5.
- It names the **likely source**: 10.10.0.31.
- **Evidence against normal:** over 700 ports in one second, where normal is up to 23.
- Alert on screen **0.07 s** after the second closes.

## Slide 8: Results: detection
| Metric | Target | Result |
| :--- | :--- | :--- |
| Macro-F1 (per second) | ≥ 0.95 | **0.956** |
| Attack runs detected | ≥ 95% | **34 of 34** |
| Median detection delay | ≤ 5 s | **3 s** |
| False incidents (share of normal seconds) | ≤ 0.085% | **0.014–0.032%** |
| Recall: slow HTTP / RoQ | ≥ 0.90 | **0.91–0.93 / 0.99–1.00** |

*Notes:* we report macro-F1, not accuracy. 97.6% of test seconds are normal, so a model that always says "normal" would score 97.6% accuracy.

## Slide 9: Results: edge cost
On 1 CPU core and 512 MB (Docker-capped):

| Metric | Target | Result |
| :--- | :--- | :--- |
| Throughput | ≥ 10,000 packets/s | **25,000 packets/s, 0 dropped** |
| Per packet | ≤ 50 µs | **18.8 µs** |
| Memory, whole system | ≤ 200 MB | **111 MB** |
| Decision per second | ≤ 50 ms | **3.9 ms** |
| CPU at 10,000 packets/s | < 100% | **36–44%** |

## Slide 10: Model comparison (bar chart of macro-F1, with memory as a label)
| Model | Macro-F1 | Memory |
| :--- | ---: | ---: |
| Decision tree | 0.925 | 72 MB |
| Random forest | 0.950–0.952 | 79 MB |
| XGBoost | 0.958–0.959 | 109 MB |
| FRE | 0.947–0.951 | 76 MB |
| **XGBoost + FRE (deployed)** | **0.956** | **109 MB** |
| MLP neural network | 0.801 | 386 MB |

*Notes:* the deployed pair is chosen for stability across attack types. The MLP is the only model over the memory target, because of PyTorch.

## Slide 11: Limits, future work, thank you
**Limits:**
- Tested on Docker networks and public datasets, not yet on a physical network tap.
- On an unseen network, more false alarms (Slowloris trace from another network).
- Without our easy testbed scans, macro-F1 is 0.932–0.942, just under the target.
- UDP scans and one probe-style scan are missed.

**Future work:** export alerts to a security team's existing tools, keep alert history, and test on a real network tap.

**Thank you. Questions?**
