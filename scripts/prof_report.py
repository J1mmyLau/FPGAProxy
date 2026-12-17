#!/usr/bin/env python3
# Map the firmware's sampling-profiler output (the dump after each large transfer's "perf:" line)
# to functions, and (with the link map) to object files.
#   prof_report.py <console.log> <nm -n output> [router.elf.map] [top]
import bisect, re, sys

lines = open(sys.argv[1], "rb").read().replace(b"\0", b"").replace(b"\r", b"").decode(errors="replace").splitlines()
syms = sorted((int(p[0], 16), p[2]) for p in (l.split() for l in open(sys.argv[2]))
              if len(p) == 3 and p[1] in "tTwW")
addrs = [a for a, _ in syms]
objs = []                       # (start, end, object) of each input section of .text
if len(sys.argv) > 3:
    pend = False
    for l in open(sys.argv[3]):
        l = l.rstrip()
        m = re.match(r"^ \.text(\.\S*)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)$", l) or \
            (pend and re.match(r"^()\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)$", l))
        pend = re.match(r"^ \.text(\.\S*)?$", l) is not None
        if m and m.group(4).endswith((".o", ".o)")):
            a, n = int(m.group(2), 16), int(m.group(3), 16)
            name = m.group(4).split("/")[-1]
            name = re.sub(r"\.o\)?$", "", name.split("(")[-1])
            if n: objs.append((a, a + n, name))
    objs.sort()
ostarts = [a for a, _, _ in objs]
ras = []
TOP = int(sys.argv[4]) if len(sys.argv) > 4 else 30


def func(a):
    if a == 0xffffffff:
        return "<beyond the buckets>"
    k = bisect.bisect_right(addrs, a) - 1
    return syms[k][1] if k >= 0 else "?"


def obj(a):
    k = bisect.bisect_right(ostarts, a) - 1
    return objs[k][2] if k >= 0 and a < objs[k][1] else "?"


def parse(i):
    """Samples dump starting at line i ("prof: N samples"): (total, [(addr, n)], phase line)."""
    total = int(lines[i].split()[1])
    rows, base, shift, buckets, phase, rab, rashift = [], 0x40000000, 6, [], None, [], 6
    for l in lines[i + 1:]:
        if l.startswith("prof: 0x"):
            rows.append((int(l.split()[1], 16), int(l.split()[2])))
        elif l.startswith("prof: ra +"):
            rab += [tuple(int(x, 16) if j == 0 else int(x) for j, x in enumerate(t[1:].split(":")))
                    for t in l.split()[2:]]
        elif l.startswith("prof: +"):
            buckets += [tuple(int(x, 16) if j == 0 else int(x) for j, x in enumerate(t[1:].split(":")))
                        for t in l.split()[1:]]
        elif l.startswith("prof: base"):
            base, shift = int(l.split()[2], 16), int(l.split()[4])
            if len(l.split()) > 6: rashift = int(l.split()[6])
        elif l.startswith("phase:"):
            phase = l
            break
        elif l.endswith("past the buckets") or " past the buckets " in l:
            rows.append((0xffffffff, int(l.split()[1])))     # (Shown as "?": code beyond the buckets.)
        elif l.startswith("prof:"):
            break
        elif buckets or rows:
            break
    rows += [(base + (b << shift), n) for b, n in buckets]
    global ras
    ras = [(base + (b << rashift), n) for b, n in rab]
    return total, rows, phase


def report(title, total, rows, phase):
    print("  " + title)
    if phase:
        w = phase.split()
        loops, flan, fwan = w[w.index("loops") + 1], w[w.index("frames") + 2], w[w.index("frames") + 4]
        k = phase.split("kcycles")[1].split()
        kc = dict(zip(k[0::2], (int(x) for x in k[1::2])))
        s = sum(kc.values()) or 1
        print("    phases: " + ", ".join(f"{n} {100.0 * v / s:.0f}%" for n, v in kc.items()) +
              f" | {s} kcycles, {loops} loops, frames lan {flan} wan {fwan}")
    per, pob = {}, {}
    for a, n in rows:
        per[func(a)] = per.get(func(a), 0) + n
        pob[obj(a)] = pob.get(obj(a), 0) + n
    for f, n in sorted(per.items(), key=lambda kv: -kv[1])[:TOP]:
        print(f"    {100.0 * n / total:5.1f}%  {f}")
    print(f"    (listed: {100.0 * sum(per.values()) / total:.0f}% of {total} samples)")
    if ras:
        pr = {}
        for a, n in ras:
            pr[func(a)] = pr.get(func(a), 0) + n
        print("    memcpy & co. called from: " + ", ".join(f"{f} {100.0 * n / total:.1f}%"
                                                         for f, n in sorted(pr.items(), key=lambda kv: -kv[1])[:10]))
    if objs:
        print("    by object: " + ", ".join(f"{o} {100.0 * n / total:.1f}%"
                                         for o, n in sorted(pob.items(), key=lambda kv: -kv[1])[:16]))


starts = [i for i, l in enumerate(lines) if l.startswith("prof: ") and l.endswith(" samples")]
if not starts:
    sys.exit("no profile dump found")
perf = [i for i, l in enumerate(lines) if l.startswith("perf: ")]
shown = 0
for p in perf:
    nxt = next((i for i in starts if i > p), None)
    if nxt is None:
        continue
    total, rows, phase = parse(nxt)
    if total and len(rows) >= 4:
        report(lines[p][6:], total, rows, phase)
        shown += 1
if not shown:
    total, rows, phase = next(d for d in (parse(i) for i in reversed(starts)) if len(d[1]) >= 8)
    report("cumulative", total, rows, phase)
