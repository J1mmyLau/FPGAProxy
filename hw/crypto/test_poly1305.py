#!/usr/bin/env python3
#
# Migen simulation of the Poly1305 accumulator alone against the reference, with the inputs that
# push its limbs furthest (largest clamped r, all-ones blocks, h near p) next to random ones: the
# carry passes leave limbs up to 2^26 + 2^12, the products and sums must still fit.

import os
import sys
import random

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from migen import *
from crypto.chacha20poly1305 import Poly1305
from crypto import ref

rng = random.Random(7)


def run(dut, key, msg, results, name):
    # Full 16-byte blocks only (the engines pad the AEAD input to 16 bytes).
    yield dut.key.eq(int.from_bytes(key, "little"))
    yield dut.load.eq(1)
    yield
    yield dut.load.eq(0)
    yield
    for i in range(0, len(msg), 16):
        while not (yield dut.ready):
            yield
        yield dut.blk.eq(int.from_bytes(msg[i:i+16], "little"))
        yield dut.blk_valid.eq(1)
        yield
        yield dut.blk_valid.eq(0)
        yield
    while not (yield dut.ready):
        yield
    yield dut.finish.eq(1)
    yield
    yield dut.finish.eq(0)
    yield
    while not (yield dut.ready):
        yield
    tag = (yield dut.tag).to_bytes(16, "little")
    results.append((name, tag == ref.poly1305_mac(msg, key)))


def tb(dut, results):
    rmax = bytes([0xff] * 16)                       # Clamped to the largest r.
    cases = [
        ("r max, s max, 64 all-ones blocks", rmax + bytes([0xff] * 16), bytes([0xff] * 1024)),
        ("r max, s 0, 64 all-ones blocks",   rmax + bytes(16),          bytes([0xff] * 1024)),
        ("r max, 1 all-ones block",          rmax + bytes([0xff] * 16), bytes([0xff] * 16)),
        ("r max, zero blocks",               rmax + bytes([0xff] * 16), bytes(256)),
        ("r 1, all-ones blocks",             bytes([1]) + bytes(15) + bytes([0xff] * 16), bytes([0xff] * 512)),
        ("r max, h near p (0xfb.. blocks)",  rmax + bytes(16), (bytes([0xfb]) + bytes([0xff] * 15)) * 40),
    ]
    for name, key, msg in cases:
        yield from run(dut, key, msg, results, name)
    for i in range(40):
        key = bytes(rng.getrandbits(8) for _ in range(32))
        if i % 4 == 0:
            key = rmax + key[16:]
        n = rng.randrange(1, 48) * 16
        msg = bytes(rng.choice([0x00, 0xff, rng.getrandbits(8)]) for _ in range(n))
        yield from run(dut, key, msg, results, f"random {i} ({n} bytes)")


def main():
    dut = Poly1305()
    results = []
    run_simulation(dut, tb(dut, results))
    fails = 0
    for name, ok in results:
        if not ok:
            fails += 1
        print(("PASS " if ok else "FAIL ") + name)
    print("RESULT:", "ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
