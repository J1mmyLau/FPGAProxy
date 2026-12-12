#!/usr/bin/env python3
# Source lines of one function's profiler samples (PROFILE=1 firmware, scripts/sim-e2e.sh output):
#   prof_lines.py <console.log> <router.syms (nm -n)> <router.elf> <function> [dump index]
# The dump index counts the "prof: N samples" dumps of the console log from 0 (one per transfer,
# in the order of the "perf:" lines). Needs riscv64-unknown-elf-addr2line (env/run.sh).
import sys, re, subprocess, collections
con, syms, elf, func = sys.argv[1:5]
idx = int(sys.argv[5]) if len(sys.argv) > 5 else 2   # which "prof: N samples" dump (0-based)
base, shift = 0x40000000, 4
dumps, cur = [], None
for l in open(con, errors='replace'):
    l = l.replace('\r', '').strip()
    m = re.search(r'prof: (\d+) samples', l)
    if m: cur = {}; dumps.append(cur); continue
    if cur is None: continue
    if 'prof: ra' in l or 'prof: base' in l: continue
    for b, n in re.findall(r'\+([0-9a-f]+):(\d+)', l): cur[int(b, 16)] = cur.get(int(b, 16), 0) + int(n)
d = dumps[idx]
S = [(int(a, 16), n) for a, t, n in (x.split() for x in open(syms) if len(x.split()) == 3)]
S.sort()
lo = hi = None
for i, (a, n) in enumerate(S):
    if n == func: lo = a; hi = S[i + 1][0]; break
tot = sum(d.values())
rows = [(base + (b << shift), n) for b, n in d.items() if lo <= base + (b << shift) < hi]
addrs = [hex(a) for a, _ in rows]
out = subprocess.run(['riscv64-unknown-elf-addr2line', '-e', elf] + addrs, capture_output=True, text=True).stdout.split('\n')
agg = collections.Counter()
for (a, n), ln in zip(rows, out): agg[ln.split('/')[-1]] += n
for k, n in agg.most_common(15): print(f'{100*n/tot:5.1f}%  {k}')
