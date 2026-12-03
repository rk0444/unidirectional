"""Cut the spot-check sample out of the multi-GB CIC days, for a quick look in Wireshark.

Writes data/spot_check/<Day>_sample.pcap with the sampled packets in CSV row order, so Wireshark's
packet N is CSV row N, and adds that number as a `sample_no` column to reports/spot_check/<Day>.csv.

Usage (repo root): python -m src.labels.spot_extract [Monday Tuesday ...]
"""
import csv
import glob
import os
import sys

import dpkt

from src.capture.pcap_reader import iter_pcap

DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]


def extract(day):
    path = f"reports/spot_check/{day}.csv"
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    want = {int(r["frame"]) for r in rows}
    got, lt = {}, 1
    for frame, ts, buf, lt in iter_pcap(glob.glob(f"data/raw/cicids2017/{day}-*orkingHours.pcap")[0]):
        if frame in want:
            got[frame] = (ts, buf)
            if len(got) == len(want):
                break
    os.makedirs("data/spot_check", exist_ok=True)
    with open(f"data/spot_check/{day}_sample.pcap", "wb") as f:
        w = dpkt.pcap.Writer(f, linktype=lt)
        for r in rows:
            ts, buf = got[int(r["frame"])]
            w.writepkt(buf, ts)
    fields = ["sample_no"] + [k for k in rows[0] if k != "sample_no"]
    with open(path, "w", newline="") as f:
        out = csv.DictWriter(f, fieldnames=fields)
        out.writeheader()
        for i, r in enumerate(rows, 1):
            out.writerow({**r, "sample_no": i})
    print(f"{day}: {len(rows)} packets -> data/spot_check/{day}_sample.pcap", flush=True)


if __name__ == "__main__":
    for d in sys.argv[1:] or DAYS:
        extract(d)
