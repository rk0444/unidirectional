#!/bin/bash
# Bottleneck towards the victim: HTB class 1:10 at 10 Mbit/s feeding netem with 10 ms delay and a
# 40-packet limit, so bursts overflow it. Without the delay the container RTT is < 1 ms and TCP never
# hits a retransmission timeout, the mechanism RoQ exploits. Replies to clients use class 1:20, unshaped.
. /tb/common.sh
tc qdisc replace dev eth0 root handle 1: htb default 20
tc class add dev eth0 parent 1: classid 1:10 htb rate 10mbit ceil 10mbit burst 4k
tc class add dev eth0 parent 1: classid 1:20 htb rate 1gbit
tc qdisc add dev eth0 parent 1:10 handle 10: netem delay 10ms limit 40
tc filter add dev eth0 parent 1: protocol ip u32 match ip dst 10.10.0.10/32 flowid 1:10
tc -s class show dev eth0
exec sleep infinity
