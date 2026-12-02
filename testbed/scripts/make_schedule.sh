#!/bin/bash
# Writes /captures/schedule.csv: the whole run, planned in absolute epoch seconds (all containers share
# one kernel clock, the same clock tcpdump stamps packets with).
#   ROUNDS rounds; each round runs all 9 (T, ON) pairs in shuffled order, so every configuration lands
#   in the train, validation and test parts of the time split. The attacker variant rotates per round:
#   1 fixed, 3 fixed, 1 spoofed, 3 spoofed. EPISODE s of pulses, then GAP s of benign-only traffic.
#   A BASELINE s benign-only period comes first (throughput reference).
set -e
ROUNDS=${ROUNDS:-10}; EPISODE=${EPISODE:-40}; GAP=${GAP:-20}; BASELINE=${BASELINE:-300}; LEAD=${LEAD:-15}
final=/captures/schedule.csv; out=$final.tmp          # renamed at the end: attackers never see a partial file
t=$(awk -v n="$(date +%s)" -v l="$LEAD" -v b="$BASELINE" 'BEGIN {print n + l + b}')
echo "episode,round,T,ON,attackers,spoof,start,end" > "$out"
e=0
for r in $(seq 0 $((ROUNDS - 1))); do
    v=$((r % 4)); na=$(( v % 2 == 0 ? 1 : 3 )); spoof=$(( v >= 2 ? 1 : 0 ))
    for pair in $(printf '%s\n' 1:0.1 1:0.3 1:0.5 2:0.1 2:0.3 2:0.5 4:0.1 4:0.3 4:0.5 | shuf); do
        T=${pair%:*}; ON=${pair#*:}
        echo "$e,$r,$T,$ON,$na,$spoof,$t,$((t + EPISODE))" >> "$out"
        e=$((e + 1)); t=$((t + EPISODE + GAP))
    done
done
mv "$out" "$final"
echo "schedule: $e episodes, run ends at $(date -u -d "@$t" +%H:%M:%S) UTC ($(( (t - $(date +%s)) / 60 )) min)"
