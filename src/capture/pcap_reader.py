"""Offline packet source: yields (frame_no, ts, buf, linktype) from a pcap or pcapng file.

CIC-IDS2017's ".pcap" files are really pcapng, and one Zenodo trace ends with a
truncated record, so the format is detected from the magic bytes and a cut-off
tail ends iteration instead of raising.
"""
import dpkt

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def iter_pcap(path):
    with open(path, "rb") as fh:
        ng = fh.read(4) == PCAPNG_MAGIC
        fh.seek(0)
        reader = (dpkt.pcapng.Reader if ng else dpkt.pcap.Reader)(fh)
        linktype = reader.datalink()
        it = iter(reader)
        frame = 0
        while True:
            try:
                ts, buf = next(it)
            except (StopIteration, dpkt.NeedData):
                return
            frame += 1                      # matches Wireshark's frame.number
            yield frame, ts, buf, linktype
