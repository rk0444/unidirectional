#!/bin/bash
# Sourced by every role: offloads off (real on-wire packet sizes, Design Spec §3.1) and static routes.
set -e
for i in $(ls /sys/class/net | grep -v lo); do
    ethtool -K "$i" tso off gso off gro off lro off 2>/dev/null || true
done
route_via() { ip route replace "$1" via "$2"; }
