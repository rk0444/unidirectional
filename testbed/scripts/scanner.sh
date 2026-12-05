#!/bin/bash
# Port-scan scenario (Datasets & Models Spec §2.5): nmap scans of the victim only, in ROUNDS rounds.
# Each round runs every scan style once, in shuffled order, so every style lands in the train,
# validation and test parts of the time split. Each episode repeats its scan for EPISODE s, then GAP s
# of benign-only traffic. BASELINE s benign first, TAIL s benign after. -Pn -n: no host discovery, no DNS.
# Episodes are logged to /captures/scan_episodes.csv (labels use the source address, the log is for reports).
. /tb/common.sh
route_via 10.10.0.10/32 10.10.0.254   # to the victim only via the router
ROUNDS=${ROUNDS:-10}; EPISODE=${EPISODE:-30}; GAP=${GAP:-20}; BASELINE=${BASELINE:-120}; TAIL=${TAIL:-300}
declare -A SCAN=(
    [syn]="-sS -T4 --top-ports 1000"
    [connect]="-sT -T4 --top-ports 1000"
    [version]="-sV -T4 --top-ports 100"
    [stealth]=""                                  # FIN, NULL or Xmas, rotating per round
    [ack]="-sA -T4 --top-ports 1000"
    [udp]="-sU -T4 --top-ports 100"
    [slow]="-sS -T2 --top-ports 1000"
)
STEALTH=(-sF -sN -sX)
log=/captures/scan_episodes.csv
echo "episode,round,style,args,start,end" > "$log"
s=$(date +%s.%N); sleep "$BASELINE"; echo "-1,-1,baseline,,$s,$(date +%s.%N)" >> "$log"
e=0
for r in $(seq 0 $((ROUNDS - 1))); do
    for style in $(printf '%s\n' "${!SCAN[@]}" | shuf); do
        args=${SCAN[$style]}
        [ "$style" = stealth ] && args="${STEALTH[$((r % 3))]} -T4 --top-ports 1000"
        s=$(date +%s.%N)
        timeout "$EPISODE" bash -c "while :; do nmap -Pn -n $args 10.10.0.10 >/dev/null 2>&1; done" || true
        echo "$e,$r,$style,$args,$s,$(date +%s.%N)" >> "$log"
        e=$((e + 1)); sleep "$GAP"
    done
done
sleep "$TAIL"
echo "scanner: done, $e episodes"
exec sleep infinity
