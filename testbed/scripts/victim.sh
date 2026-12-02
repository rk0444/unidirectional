#!/bin/bash
# Web server plus one iperf3 server per benign client.
. /tb/common.sh
route_via 10.10.0.0/25 10.10.0.254   # replies to clients/attackers (.0-.127) via the router
for s in 10 100 1000; do head -c "${s}k" /dev/urandom > "/var/www/html/f${s}k.bin"; done
iperf3 -s -p 5201 -D
iperf3 -s -p 5202 -D
exec nginx -g 'daemon off;'
