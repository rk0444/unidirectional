"""Cut a time slice out of a capture for the end-to-end demo: python testbed/demo/slice_pcap.py IN OUT START DURATION"""
import sys

import dpkt

src, dst, start, dur = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
with open(src, "rb") as fi, open(dst, "wb") as fo:
    r, n = dpkt.pcap.Reader(fi), 0
    w = dpkt.pcap.Writer(fo, snaplen=r.snaplen, linktype=r.datalink())
    for ts, buf in r:
        if ts >= start + dur:
            break
        if ts >= start:
            w.writepkt(buf, ts)
            n += 1
print(f"{n:,} packets")
