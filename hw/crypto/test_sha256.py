#!/usr/bin/env python3
#
# SHA-256 engine (sha256.py): single compressions of random states / blocks against a Python
# reference, then whole messages (padding and the final addition done here, as the firmware does)
# against hashlib, with random idle cycles between the CSR-like writes.
#
#   python3 hw/crypto/test_sha256.py      (NTESTS=n: random compressions, default 40)

import hashlib
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from migen import *
from crypto.sha256 import SHA256Core, K256

M32 = 0xffffffff
rng = random.Random(1)


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def compress_ref(h, block):
    """The working variables a..h after the 64 rounds (no final addition)."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & M32)
    a, b, c, d, e, f, g, k = h
    for i in range(64):
        t1 = (k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) & M32
        t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
        k, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return [a, b, c, d, e, f, g, k]


def idle():
    for _ in range(rng.choice([0, 0, 1, 3])):
        yield


def hw_compress(dut, h, block, stats):
    for x in h:
        yield dut.dat_w.eq(x); yield dut.state_we.eq(1); yield
        yield dut.state_we.eq(0)
        yield from idle()
    for x in struct.unpack(">16I", block):
        yield dut.dat_w.eq(x); yield dut.msg_we.eq(1); yield
        yield dut.msg_we.eq(0)
        yield from idle()
    yield dut.start.eq(1); yield
    yield dut.start.eq(0); yield
    n = 1
    while (yield dut.busy):
        yield
        n += 1
    stats.append(n)
    out = []
    for s in dut.out:
        out.append((yield s))
    return out


IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def hw_sha256(dut, msg, stats):
    m = msg + b"\x80" + b"\0" * ((55 - len(msg)) % 64) + struct.pack(">Q", 8 * len(msg))
    h = list(IV)
    for i in range(0, len(m), 64):
        out = yield from hw_compress(dut, h, m[i:i+64], stats)
        h = [(x + y) & M32 for x, y in zip(h, out)]
    return struct.pack(">8I", *h)


def main():
    dut = SHA256Core()
    results, stats = [], []

    def gen():
        for n in range(int(os.environ.get("NTESTS", "40"))):
            h = [rng.getrandbits(32) for _ in range(8)]
            if n % 5 == 0:
                h = [rng.choice([0, M32]) for _ in range(8)]
            block = bytes(rng.getrandbits(8) for _ in range(64))
            if n % 7 == 0:
                block = bytes([rng.choice([0, 0xff])]) * 64
            out = yield from hw_compress(dut, h, block, stats)
            results.append((f"compression {n}", out == compress_ref(h, block)))
        for ln in [0, 1, 55, 56, 63, 64, 65, 119, 128, 200, 599]:
            msg = bytes(rng.getrandbits(8) for _ in range(ln))
            d = yield from hw_sha256(dut, msg, stats)
            results.append((f"sha256 of {ln} bytes", d == hashlib.sha256(msg).digest()))
        blocks = yield dut.blocks
        results.append((f"block counter {blocks}", blocks == len(stats)))

    run_simulation(dut, gen())
    bad = [r for r in results if not r[1]]
    for name, ok in results:
        if not ok or os.environ.get("VERBOSE"):
            print(("PASS " if ok else "FAIL ") + name)
    print(f"{len(results) - len(bad)}/{len(results)} passed; cycles from start to idle: {min(stats)}..{max(stats)}")
    print("RESULT: " + ("ALL PASS" if not bad else "FAIL"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
