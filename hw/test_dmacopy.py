#!/usr/bin/env python3
#
# Simulation of the DMA copy engine against random-latency AXI memories: random source/destination
# alignments and lengths; the destination must hold the source bytes and the bytes around it must
# be untouched (strobes). Also reports cycles/byte.

import os
import sys
import random
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from migen import *
from litex.soc.interconnect.axi import AXIInterface
from dmacopy import DMACopyCore

rng = random.Random(11)
MEM_SIZE = 0x20000

def check_burst(addr, n):
    assert 1 <= n <= 16 and addr % 4 == 0, (addr, n)
    assert addr // 64 == (addr + 4*n - 1) // 64, ("burst crosses a 64-byte line", hex(addr), n)

@passive
def axi_wr_slave(axi, mem, fast):
    while True:
        yield axi.aw.ready.eq(1)
        yield
        while not (yield axi.aw.valid):
            yield
        addr, n = (yield axi.aw.addr), (yield axi.aw.len) + 1
        check_burst(addr, n)
        yield axi.aw.ready.eq(0)
        i = 0
        while i < n:
            yield axi.w.ready.eq(fast or rng.random() < 0.8)
            yield
            if (yield axi.w.valid) and (yield axi.w.ready):
                assert (yield axi.w.last) == (i == n - 1), "WLAST"
                strb, dat = (yield axi.w.strb), (yield axi.w.data)
                assert strb != 0
                for b in range(4):
                    if strb & (1 << b):
                        mem[addr + 4*i + b] = (dat >> (8*b)) & 0xff
                i += 1
        yield axi.w.ready.eq(0)
        yield axi.b.valid.eq(1)
        yield
        while not (yield axi.b.ready):
            yield
        yield axi.b.valid.eq(0)

@passive
def axi_rd_slave(axi, mem, fast):
    while True:
        yield axi.ar.ready.eq(1)
        yield
        while not (yield axi.ar.valid):
            yield
        addr, n = (yield axi.ar.addr), (yield axi.ar.len) + 1
        check_burst(addr, n)
        yield axi.ar.ready.eq(0)
        if not fast:
            for _ in range(rng.choice([1, 2, 6])):
                yield
        for i in range(n):
            yield axi.r.valid.eq(1)
            yield axi.r.data.eq(struct.unpack_from("<I", mem, addr + 4*i)[0])
            yield axi.r.last.eq(i == n - 1)
            yield
            while not (yield axi.r.ready):
                yield
            if not fast and rng.random() < 0.2:
                yield axi.r.valid.eq(0)
                yield
        yield axi.r.valid.eq(0)

class DUT(Module):
    def __init__(self):
        self.rd = AXIInterface(data_width=32, address_width=32, id_width=1, mode="r")
        self.wr = AXIInterface(data_width=32, address_width=32, id_width=1, mode="w")
        self.submodules.core = DMACopyCore(self.rd, self.wr)

def copy(dut, src, dst, n):
    c = dut.core
    yield c.src.eq(src); yield c.dst.eq(dst); yield c.length.eq(n)
    yield c.start.eq(1); yield
    yield c.start.eq(0); yield
    cyc = 1
    while (yield c.busy):
        yield; cyc += 1
    return cyc

def tb(dut, mem, results, stats, ncopies):
    ok = True
    for t in range(ncopies):
        n = rng.choice([0, 1, 2, 3, 4, 5, 7, 15, 16, 17, 63, 64, 65, 100, 1460, 1514, rng.randint(1, 3000)])
        src = 0x1000 + rng.randrange(0x4000)
        dst = 0x8000 + rng.randrange(0x4000)
        for i in range(n + 16):
            mem[src - 8 + i] = rng.getrandbits(8)
        guard = bytes(rng.getrandbits(8) for _ in range(n + 16))
        mem[dst - 8:dst + n + 8] = guard
        cyc = yield from copy(dut, src, dst, n)
        exp = guard[:8] + bytes(mem[src:src + n]) + guard[8 + n:]
        got = bytes(mem[dst - 8:dst + n + 8])
        if got != exp:
            ok = False
            print("FAIL copy", t, hex(src), hex(dst), n)
            break
        stats["bytes"] += n; stats["cycles"] += cyc
    results.append((f"{ncopies} random copies (any alignment, 0..3000 bytes), guards intact", ok))

def run(fast):
    dut = DUT()
    mem = bytearray(MEM_SIZE)
    results, stats = [], {"bytes": 0, "cycles": 0}
    run_simulation(dut, [tb(dut, mem, results, stats, 60 if fast else 150),
                         axi_rd_slave(dut.rd, mem, fast), axi_wr_slave(dut.wr, mem, fast)])
    return results, stats

def main():
    results, stats = run(fast=False)
    r2, s2 = run(fast=True)
    fails = 0
    for name, ok in results + r2:
        print(("PASS " if ok else "FAIL ") + name)
        fails += 0 if ok else 1
    print(f"random-latency memory: {stats['cycles'] / max(1, stats['bytes']):.2f} cycles/byte; "
          f"zero-wait memory: {s2['cycles'] / max(1, s2['bytes']):.2f} cycles/byte")
    print("RESULT:", "ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
