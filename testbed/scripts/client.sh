#!/bin/bash
# Benign client: a continuous iperf3 upload (unless IPERF=0) to the victim plus web requests at random intervals.
. /tb/common.sh
route_via 10.10.0.10/32 10.10.0.254   # to the victim only via the router
port=$1
[ "${IPERF:-1}" = 0 ] || ( while true; do iperf3 -c 10.10.0.10 -p "$port" -t 0 -i 0 >/dev/null 2>&1; sleep 1; done ) &
files=(f10k.bin f100k.bin f1000k.bin index.nginx-debian.html)
while true; do
    curl -s -o /dev/null --max-time 10 "http://10.10.0.10/${files[RANDOM % 4]}" || true
    sleep "0.$((RANDOM % 9 + 1))"
done
