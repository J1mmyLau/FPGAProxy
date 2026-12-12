#!/usr/bin/env python3
#
# X25519 engine (x25519.py): single field operations against Python integers (random and edge
# values), then whole scalar multiplications against RFC 7748 (section 5.2 vectors) and a Python
# ladder.
#
#   python3 hw/crypto/test_x25519.py [--quick]   (--quick: operations only)

import os
import sys
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from migen import *
from crypto.x25519 import X25519Core, ADD, SUB, MUL, NL, LW, S_K, S_A24, S_OUT

P = 2**255 - 19
M = (1 << LW) - 1


def limbs(v):
    return [(v >> (LW * i)) & M for i in range(NL)]


def value(ls):
    return sum(l << (LW * i) for i, l in enumerate(ls))


def write_slot(dut, slot, v):
    for i, l in enumerate(limbs(v)):
        yield dut.adr.eq(slot * 16 + i)
        yield dut.dat_w.eq(l)
        yield dut.we.eq(1)
        yield
    yield dut.we.eq(0)
    yield


def read_slot(dut, slot):
    out = []
    for i in range(NL):
        yield dut.adr.eq(slot * 16 + i)
        yield
        yield
        out.append((yield dut.dat_r))
    return out


def wait_idle(dut):
    n = 0
    yield
    while (yield dut.busy):
        yield
        n += 1
    return n


def op(dut, o, d, a, b):
    yield dut.cmd.eq(o | (d << 2) | (a << 7) | (b << 12))
    yield dut.cmd_go.eq(1)
    yield
    yield dut.cmd_go.eq(0)
    return (yield from wait_idle(dut))


def ladder(k, u):
    """RFC 7748 section 5 (reference)."""
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % P; AA = A * A % P; B = (x2 - z2) % P; BB = B * B % P; E = (AA - BB) % P
        C = (x3 + z3) % P; D = (x3 - z3) % P; DA = D * A % P; CB = C * B % P
        x3 = (DA + CB) ** 2 % P; z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P; z2 = E * (AA + 121665 * E) % P
    if swap:
        x2, z2 = x3, z3
    return x2 * pow(z2, P - 2, P) % P


def clamp(b):
    b = bytearray(b); b[0] &= 248; b[31] &= 127; b[31] |= 64
    return int.from_bytes(b, "little")


def check_norm(ls):
    return all(0 <= l <= M for l in ls) and value(ls) < 2**255


def tb(dut, results, quick):
    rng = random.Random(25519)
    edge = [0, 1, 2, 19, P - 1, P, P + 1, 2**255 - 1, 2**255 - 20, 2**254, M, (P - 1) // 2,
            value([M] * NL), 121665]
    vals = edge + [rng.randrange(2**255) for _ in range(40)]
    # Operations: a in slot 1, b in slot 2, result in slot 3 (and in place: slot 1 = slot 1 op slot 1).
    bad = 0; n = 0; cyc = {}
    for o, name, f in ((ADD, "add", lambda a, b: a + b), (SUB, "sub", lambda a, b: a - b),
                       (MUL, "mul", lambda a, b: a * b)):
        pairs = [(a, b) for a in edge for b in edge] + [(rng.choice(vals), rng.choice(vals)) for _ in range(60)]
        for a, b in pairs:
            yield from write_slot(dut, 1, a)
            yield from write_slot(dut, 2, b)
            cyc[name] = (yield from op(dut, o, 3, 1, 2))
            r = yield from read_slot(dut, 3)
            n += 1
            if not check_norm(r) or value(r) % P != f(a, b) % P:
                bad += 1
                if bad <= 5:
                    print(f"  {name}({a:#x}, {b:#x}) = {value(r):#x}, want {f(a, b) % P:#x} (limbs {r})")
        # In place: slot 1 = slot 1 op slot 1.
        a = rng.randrange(2**255)
        yield from write_slot(dut, 1, a)
        yield from op(dut, o, 1, 1, 1)
        r = yield from read_slot(dut, 1)
        n += 1
        if value(r) % P != f(a, a) % P:
            bad += 1
            print(f"  {name} in place wrong")
    results.append((bad == 0, f"field operations: {n} (add/sub/mul, edge and random values) exact, "
                    f"results normalized; cycles add {cyc['add']}, sub {cyc['sub']}, mul {cyc['mul']}"))
    if quick:
        return

    vectors = [
        ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
         "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
        ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
         "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
         "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ]
    sk = bytes(rng.randrange(256) for _ in range(32)); uk = bytes(rng.randrange(256) for _ in range(32))
    u = int.from_bytes(uk, "little") & (2**255 - 1)
    vectors.append((sk.hex(), uk.hex(), ladder(clamp(sk), u).to_bytes(32, "little").hex()))
    for i, (sk, uk, want) in enumerate(vectors):
        k = clamp(bytes.fromhex(sk))
        u = int.from_bytes(bytes.fromhex(uk), "little") & (2**255 - 1)
        for slot, v in ((0, u), (1, 1), (2, 0), (3, u), (4, 1), (S_A24, 121665), (S_K, k)):
            yield from write_slot(dut, slot, v)
        ops0 = yield dut.ops
        yield dut.start.eq(1)
        yield
        yield dut.start.eq(0)
        cycles = yield from wait_idle(dut)
        ops = (yield dut.ops) - ops0
        r = value((yield from read_slot(dut, S_OUT))) % P
        got = r.to_bytes(32, "little").hex()
        what = "RFC 7748 vector" if i < 2 else "random scalar / u vs the Python ladder"
        results.append((got == want, f"X25519 {what} {i + 1 if i < 2 else ''}: {ops} operations, "
                        f"{cycles} cycles ({cycles / 100e3:.2f} ms at 100 MHz)"))
        if got != want:
            print(f"  got  {got}\n  want {want}")


def main():
    quick = "--quick" in sys.argv
    dut = X25519Core()
    results = []
    run_simulation(dut, tb(dut, results, quick))
    ok = True
    for r, msg in results:
        print(("PASS " if r else "FAIL ") + msg)
        ok &= r
    print("RESULT: " + ("ALL PASS" if ok else "FAILURES"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
