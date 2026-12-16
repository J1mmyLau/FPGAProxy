#!/usr/bin/env python3
#
# RSA engine (rsa.py): Montgomery multiplications and exponentiations against a Python model of
# the same algorithm (exact values), then whole RSA public operations (the firmware's sequence,
# rsa_hw.c) against pow().
#
#   python3 hw/crypto/test_rsa.py [--quick]   (--quick: 4 elements only)

import os
import sys
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from migen import *
from crypto.rsa import RSACore, LW, SMAX, MUL, EXP

M = (1 << LW) - 1


def limbs(v, s):
    assert v < 1 << (LW * s)
    return [(v >> (LW * i)) & M for i in range(s)]


def value(ls):
    return sum(l << (LW * i) for i, l in enumerate(ls))


def mont(a, b, nt, s):
    """The engine's multiplication: CIOS over 17-bit digits of a, quotient digit = low limb."""
    t = 0
    for i in range(s):
        x = t + ((a >> (LW * i)) & M) * b
        t = (x + (x & M) * nt) >> LW
    return t


def mont_exp(a, e, nt, s):
    acc = a
    for bit in bin(e)[3:]:
        acc = mont(acc, acc, nt, s)
        if bit == "1":
            acc = mont(acc, a, nt, s)
    return acc


def scaled(n):
    """n~ = n' n with n' = -n^-1 mod 2^17 (n~ = -1 mod 2^17)."""
    return n * ((-pow(n, -1, 1 << LW)) % (1 << LW))


def nlimbs_for(bits, npe):
    s = -(-(bits + LW + 2) // LW)                  # R = 2^(17 s) > 4 n~
    return -(-s // npe) * npe


class Bench:
    def __init__(self, dut):
        self.dut = dut
        self.cycles = 0

    def write(self, slot, v, s):
        d = self.dut
        for i, l in enumerate(limbs(v, s)):
            yield d.adr.eq(slot * SMAX + i)
            yield d.dat_w.eq(l)
            yield d.we.eq(1)
            yield
        yield d.we.eq(0)
        yield

    def read(self, slot, s):
        d = self.dut
        out = []
        for i in range(s):
            yield d.adr.eq(slot * SMAX + i)
            yield
            yield
            out.append((yield d.dat_r))
        return value(out)

    def run(self, op, dst=0, a=0, b=0, e=0, s=1):
        d = self.dut
        yield d.nlimbs.eq(s)
        yield d.cmd.eq(op | dst << 1 | a << 4 | b << 7)
        yield d.exp.eq(e)
        yield d.start.eq(1)
        yield
        yield d.start.eq(0)
        yield
        n = 0
        while (yield d.busy):
            yield
            n += 1
        self.cycles = n
        return (yield d.res)


def bench(npe, quick, results):
    dut = RSACore(npe=npe)
    rng = random.Random(npe * 1000 + 7)
    fails = []
    log = []

    def check(name, got, want):
        if got != want:
            fails.append(name)
            print(f"  FAIL {name}: got {got:#x}\n        want {want:#x}")

    def gen():
        tb = Bench(dut)
        sizes = [npe, 2 * npe, 3 * npe] if npe < 32 else [32, 64]
        # Single multiplications, random and edge operands (a, b < 2 n~).
        for s in sizes:
            for trial in range(3 if quick else 6):
                bits = LW * s - LW - 2 - rng.randrange(0, 12)
                n = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
                nt = scaled(n)
                assert 4 * nt < 1 << (LW * s)
                if trial == 0:
                    a, b = 2 * nt - 1, 2 * nt - 1
                elif trial == 1:
                    a, b = 0, rng.randrange(2 * nt)
                else:
                    a, b = rng.randrange(2 * nt), rng.randrange(2 * nt)
                yield from tb.write(7, nt, s)
                yield from tb.write(1, a, s)
                yield from tb.write(2, b, s)
                yield from tb.run(MUL, dst=3, a=1, b=2, s=s)
                got = yield from tb.read(3, s)
                check(f"MUL s={s} #{trial}", got, mont(a, b, nt, s))
                if trial == 2:
                    log.append(f"MUL s={s}: {tb.cycles} cycles")
            # Exponentiation (small exponents and 65537).
            for e in ([1, 2, 3, 5, 65537] if s <= 64 else [3, 65537]):
                bits = LW * s - LW - 2
                n = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
                nt = scaled(n)
                a = rng.randrange(2 * nt)
                yield from tb.write(7, nt, s)
                yield from tb.write(0, a, s)
                res = yield from tb.run(EXP, a=0, e=e, s=s)
                got = yield from tb.read(res, s)
                check(f"EXP s={s} e={e}", got, mont_exp(a, e, nt, s))
                if e == 65537:
                    log.append(f"EXP 65537 s={s}: {tb.cycles} cycles")
        # Whole RSA public operations (the firmware's sequence).
        for bits in ([300, 500] if npe < 32 else [512, 1000]):
            s = nlimbs_for(bits, npe)
            n = rng.getrandbits(bits) | 1 | (1 << (bits - 1))
            e = 65537
            sig = rng.randrange(n)
            nt = scaled(n)
            yield from tb.write(7, nt, s)
            yield from tb.write(0, pow(2, LW * s + 1, n), s)       # 2 in Montgomery form
            yield from tb.write(1, sig, s)
            yield from tb.write(2, 1, s)
            total = 0
            r2 = yield from tb.run(EXP, a=0, e=LW * s, s=s); total += tb.cycles
            yield from tb.run(MUL, dst=3, a=1, b=r2, s=s); total += tb.cycles
            acc = yield from tb.run(EXP, a=3, e=e, s=s); total += tb.cycles
            yield from tb.run(MUL, dst=6, a=acc, b=2, s=s); total += tb.cycles
            got = yield from tb.read(6, s)
            check(f"RSA {bits} bits", got % n, pow(sig, e, n))
            if got >= 2 * nt:
                fails.append(f"RSA {bits} bound")
            log.append(f"RSA {bits} bits (s={s}): {total} cycles")

    run_simulation(dut, gen())
    for l in log:
        print("  " + l)
    results.append((npe, fails))


def main():
    quick = "--quick" in sys.argv
    results = []
    for npe in ([4] if quick else [4, 32]):
        print(f"npe = {npe}")
        bench(npe, quick, results)
    bad = [(n, f) for n, f in results if f]
    print("RESULT: ALL PASS" if not bad else f"RESULT: FAIL {bad}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
