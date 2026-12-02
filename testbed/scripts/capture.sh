#!/bin/bash
# Sensor: inbound packets on the victim's link only, headers only (snaplen 128), µs timestamps.
. /tb/common.sh
exec tcpdump -i eth0 -Q in -s 128 -n -U -w "/captures/roq_$(date -u +%Y%m%dT%H%M%S).pcap" ip
