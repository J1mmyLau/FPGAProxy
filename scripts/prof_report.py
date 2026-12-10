#!/usr/bin/env python3
# Map the firmware's sampling-profiler output ("prof:" lines of the last dump) to functions.
#   prof_report.py <console.log> <nm -n output>
import bisect, sys
lines = open(sys.argv[1], "rb").read().replace(b"\0", b"").replace(b"\r", b"").decode(errors="replace").splitlines()
starts = [i for i, l in enumerate(lines) if l.startswith("prof: ") and l.endswith(" samples")]
if not starts:
    sys.exit("no profile dump found")
def dump(i):
    rows = []
    for l in lines[i + 1:]:
        if not l.startswith("prof: 0x"): break
        rows.append((int(l.split()[1], 16), int(l.split()[2])))
    return int(lines[i].split()[1]), rows
syms = sorted((int(p[0], 16), p[2]) for p in (l.split() for l in open(sys.argv[2]))
              if len(p) == 3 and p[1] in "tTwW")
addrs = [a for a, _ in syms]
def report(total, rows, top=12):
    per = {}
    for a, n in rows:
        k = bisect.bisect_right(addrs, a) - 1
        f = syms[k][1] if k >= 0 else "?"
        per[f] = per.get(f, 0) + n
    for f, n in sorted(per.items(), key=lambda kv: -kv[1])[:top]:
        print(f"    {100.0 * n / total:5.1f}%  {f}")
    print(f"    (top buckets: {100.0 * sum(per.values()) / total:.0f}% of {total} samples)")
# The firmware dumps the samples since the start of each large transfer after its "perf:" line.
perf = [i for i, l in enumerate(lines) if l.startswith("perf: ")]
shown = 0
for p in perf:
    nxt = next((i for i in starts if i > p), None)
    if nxt is None: continue
    total, rows = dump(nxt)
    if total and len(rows) >= 4:
        print("  " + lines[p][6:])
        report(total, rows)
        shown += 1
if not shown:      # Older firmware: one cumulative dump (the last complete one).
    total, rows = next(d for d in (dump(i) for i in reversed(starts)) if len(d[1]) >= 8)
    report(total, rows, top=40)
