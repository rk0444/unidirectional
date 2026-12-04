#!/bin/bash
# Sensor: inbound packets on one link only, headers only (snaplen 128), µs timestamps.
# $1 file prefix (roq = the victim's link, behind the bottleneck; edge = the router's link, in front
# of it), $2 capture filter.
# Writes to /pcap, a Docker volume on the Linux side, with a 64 MB kernel buffer: writing straight to
# the Windows-mounted folder lost 21-25% of the edge view's packets in run 3. testbed/README.md has
# the copy-out step. tcpdump prints its drop counts when stopped (docker compose logs).
. /tb/common.sh
exec tcpdump -i eth0 -Q in -s 128 -B 65536 -n -w "/pcap/${1:-roq}_$(date -u +%Y%m%dT%H%M%S).pcap" ${2:-ip}
