#!/bin/bash
# Sensor: inbound packets on one link only, headers only (snaplen 128), µs timestamps.
# $1 file prefix (roq = the victim's link, behind the bottleneck; edge = the router's link, in front
# of it), $2 capture filter.
. /tb/common.sh
exec tcpdump -i eth0 -Q in -s 128 -n -U -w "/captures/${1:-roq}_$(date -u +%Y%m%dT%H%M%S).pcap" ${2:-ip}
