#!/usr/bin/env python3
# Summarize a Vivado run of the router SoC: timing (WNS/WHS) and device utilization.
import re
import sys
from pathlib import Path

gw = Path(sys.argv[1] if len(sys.argv) > 1 else "build/hw/gateware")
timing = (gw / "i9plus_router_timing.rpt").read_text()
util   = (gw / "i9plus_router_utilization_place.rpt").read_text()

m = re.search(r"Design Timing Summary.*?\n\s*-+.*?\n\s*(-?[\d.]+)\s+(-?[\d.]+)\s+(\d+)\s+(\d+)\s+(-?[\d.]+)",
              timing, re.S)
if m:
    wns, whs = float(m.group(1)), float(m.group(5))
    ok = wns >= 0 and whs >= 0
    print(f"Timing : WNS {wns:+.3f} ns, WHS {whs:+.3f} ns -> {'MET' if ok else 'FAILED'}")
for name in ["Slice LUTs", "Slice Registers", "Block RAM Tile", "DSPs"]:
    m = re.search(r"^\| " + re.escape(name) + r"\s*\|\s*([\d.]+)\s*\|.*?\|\s*(\d+)\s*\|\s*([\d.]+)\s*\|\s*$",
                  util, re.M)
    if m:
        print(f"{name:16s}: {m.group(1):>6s} / {m.group(2):>6s} ({m.group(3)}%)")
