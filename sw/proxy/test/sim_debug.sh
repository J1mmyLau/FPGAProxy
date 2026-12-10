#!/bin/bash
# Debug: run the TAP simulation for N seconds, dump console + TAP counters.
GW=/w/build/sim-e2e/gateware
( cd $GW && tail -f /dev/null | stdbuf -oL -eL ./obj_dir/Vsim > /tmp/console.log 2>&1 ) &
for t in 30 60 120 240; do
    sleep $((t / 2))
    echo "=== t=${t}s"; ip -s -br link show 2>/dev/null | grep tap
    ip -s link show tap0 2>/dev/null | sed -n '3,6p'
done
echo "=== console"; tr -d '\000' < /tmp/console.log | sed -n '/Liftoff/,$p' | head -60
echo "=== errors"; tr -d '\000' < /tmp/console.log | grep -i "tap\|error\|fail" | head
