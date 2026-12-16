#!/bin/bash
# Soft-reset stress test on the board: POST /restart, /debug/trap and /debug/assert in turn, ROUNDS times.
# After each, wait up to 150 s for the control API (uptime back near 0, the reset counted), save
# GET /debug/console to $OUT/con-<n>-<kind>.txt and print how long it took and /version's watchdog counters
# (resets, cpuOnlyResets: soc_rst that reached the CPU only, main.c soc_reset). Not back in 150 s: reboot
# from flash over JTAG (openFPGALoader) and go on.
#
#   SECRET_FILE=<file with the API secret> [API=http://192.168.10.1:9090] [IFACE=en8] [ROUNDS=4] \
#   [OUT=build/rststress] [CAP=1: tcpdump on IFACE into $OUT/rst.pcap] scripts/board_rststress.sh
set -u
cd "$(dirname "$0")/.."
API="${API:-http://192.168.10.1:9090}"
OUT="${OUT:-build/rststress}"
ROUNDS="${ROUNDS:-4}"
: "${SECRET_FILE:?set SECRET_FILE to the file holding the control API secret}"
AUTH="Authorization: Bearer $(cat "$SECRET_FILE")"
IFA=(); [ -n "${IFACE:-}" ] && IFA=(--interface "$IFACE")
mkdir -p "$OUT"

ver() { curl -s -m 3 "${IFA[@]}" -H "$AUTH" "$API/version"; }
# "resets uptime cpuOnlyResets", or nothing while the board is down.
state() {
    ver | python3 -c "import sys,json; d=json.load(sys.stdin); w=d['watchdog']; print(w['resets'], d['uptimeS'], w.get('cpuOnlyResets','-'))" 2>/dev/null
}

TD=
if [ "${CAP:-}" = 1 ] && [ -n "${IFACE:-}" ]; then tcpdump -i "$IFACE" -n -w "$OUT/rst.pcap" >/dev/null 2>&1 & TD=$!; fi
n=0
for round in $(seq 1 "$ROUNDS"); do
    for p in /restart /debug/trap /debug/assert; do
        n=$((n + 1)); k=${p##*/}
        read -r r0 _ _ <<< "$(state)"
        t0=$(date +%s)
        curl -s -m 5 "${IFA[@]}" -H "$AUTH" -X POST -o /dev/null "$API$p"
        sleep 3; back=0
        while [ $(($(date +%s) - t0)) -lt 150 ]; do
            read -r r up co <<< "$(state)"
            if [ -n "${r:-}" ] && [ "$up" -lt 160 ] && { [ "$r" != "$r0" ] || [ "$p" = /restart ]; }; then back=1; break; fi
            sleep 1
        done
        if [ $back = 1 ]; then
            dt=$(($(date +%s) - t0)); sleep 2
            curl -s -m 20 "${IFA[@]}" -H "$AUTH" "$API/debug/console" > "$OUT/con-$n-$k.txt"
            echo "$(date +%T) #$n $p: back in $dt s (uptime then $up s, resets $r, cpu-only resets $co)"
        else
            echo "$(date +%T) #$n $p: NOT BACK in 150 s"
            openFPGALoader -c ft2232 --fpga-part xc7a50tfgg484 -r >/dev/null 2>&1; sleep 12
            echo "  JTAG reboot -> $(ver | python3 -c 'import sys,json; print(json.dumps(json.load(sys.stdin)["watchdog"]))' 2>/dev/null)"
        fi
    done
done
[ -n "$TD" ] && kill "$TD"
echo DONE
