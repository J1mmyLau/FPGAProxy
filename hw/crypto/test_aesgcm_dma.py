#!/usr/bin/env python3
#
# Migen simulation of the DMA AES-GCM engine: memory behind two AXI ports (bursts, random latencies,
# byte strobes), checked against the Python reference (ref_aes.py, itself checked against FIPS-197
# and vectors from the `cryptography` package): AES-128 and AES-256, step by step
# (INIT/AAD/UPDATE.../FINAL) and as one-shot AEADs (UPDATE with auto).

import os
import sys
import random
import struct

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from migen import *
from litex.soc.interconnect.axi import AXIInterface

from crypto.aesgcm_dma import AESGCMDMACore
from crypto.chacha20poly1305 import OP_INIT, OP_AAD, OP_UPDATE, OP_FINAL
from crypto import ref_aes

MEM_WORDS = 8192
rng = random.Random(99)

class DUT(Module):
    def __init__(self):
        self.rd_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="r")
        self.wr_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="w")
        self.submodules.core = AESGCMDMACore(self.rd_bus, self.wr_bus)

def check_burst(addr, n):
    assert 1 <= n <= 16 and addr % 4 == 0, (addr, n)
    assert addr // 64 == (addr + 4*n - 1) // 64, ("burst crosses a 64-byte line", hex(addr), n)

@passive
def axi_wr_slave(axi, mem):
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
            yield axi.w.ready.eq(rng.random() < 0.8)
            yield
            if (yield axi.w.valid) and (yield axi.w.ready):
                assert (yield axi.w.last) == (i == n - 1), "WLAST"
                strb, dat = (yield axi.w.strb), (yield axi.w.data)
                for b in range(4):
                    if strb & (1 << b):
                        mem[addr + 4*i + b] = (dat >> (8*b)) & 0xff
                i += 1
        yield axi.w.ready.eq(0)
        for _ in range(rng.choice([0, 1, 3])):
            yield
        yield axi.b.valid.eq(1)
        yield
        while not (yield axi.b.ready):
            yield
        yield axi.b.valid.eq(0)

@passive
def axi_rd_slave(axi, mem):
    while True:
        yield axi.ar.ready.eq(1)
        yield
        while not (yield axi.ar.valid):
            yield
        addr, n = (yield axi.ar.addr), (yield axi.ar.len) + 1
        check_burst(addr, n)
        yield axi.ar.ready.eq(0)
        for _ in range(rng.choice([1, 2, 6])):
            yield
        for i in range(n):
            yield axi.r.valid.eq(1)
            yield axi.r.data.eq(struct.unpack_from("<I", mem, addr + 4*i)[0])
            yield axi.r.last.eq(i == n - 1)
            yield
            while not (yield axi.r.ready):
                yield
            if rng.random() < 0.2:
                yield axi.r.valid.eq(0)
                yield
        yield axi.r.valid.eq(0)

SCATTER = (0x3400, 0x5ff0)              # Free memory for scattered source pieces.

def scatter(mem, data):
    """Split data into random pieces at random places (any alignment), in order: descriptors.
    Up to 16 (all queued before the command) or 40 (the rest fed while it runs)."""
    maxp = rng.choice([16, 40])
    pieces, pos, addr = [], 0, SCATTER[0] + rng.randrange(8)
    while pos < len(data):
        sizes = [1, 2, 3, 5, 7, 13, 31, 64, rng.randrange(1, 200)] if maxp > 16 else \
                [1, 2, 3, 5, 7, 64, 333, 1448, 1460, rng.randrange(1, 600)]
        n = min(len(data) - pos, rng.choice(sizes))
        if len(pieces) == maxp - 1: n = len(data) - pos
        assert addr + n < SCATTER[1]
        mem[addr:addr+n] = data[pos:pos+n]
        pieces.append((addr, n))
        pos += n
        addr += n + rng.randrange(0, 13)
    return pieces

def queue_desc(dut, pieces):
    d = dut.core.sgr.desc.sink
    for addr, n in pieces:
        yield d.valid.eq(1); yield d.addr.eq(addr); yield d.len.eq(n)
        yield
        while not (yield d.ready):
            yield
    yield d.valid.eq(0)

SGSTATS = {}

def command_sg(dut, pieces, dst, length, decrypt=0, auto=0):
    """As the firmware does it: the descriptors that fit queued first, the rest fed while the
    command runs (the reader may run dry and wait for them)."""
    c = dut.core
    if len(pieces) > 16: SGSTATS["fed"] = SGSTATS.get("fed", 0) + 1
    yield from queue_desc(dut, pieces[:16])
    yield c.op.eq(OP_UPDATE); yield c.dst.eq(dst); yield c.length.eq(length)
    yield c.decrypt.eq(decrypt); yield c.auto.eq(auto); yield c.sg.eq(1)
    yield c.start.eq(1); yield
    yield c.start.eq(0); yield
    n = 2
    for k in range(16, len(pieces)):
        for _ in range(rng.choice([0, 0, 5, 40])):    # CPU latency.
            yield; n += 1
        yield from queue_desc(dut, pieces[k:k+1])
        n += 1
    while (yield c.busy):
        yield; n += 1
    yield c.sg.eq(0)
    return n

def command(dut, op, src=0, dst=0, length=0, decrypt=0, auto=0, sg=0):
    c = dut.core
    yield c.op.eq(op); yield c.src.eq(src); yield c.dst.eq(dst)
    yield c.length.eq(length); yield c.decrypt.eq(decrypt); yield c.auto.eq(auto); yield c.sg.eq(sg)
    yield c.start.eq(1); yield
    yield c.start.eq(0); yield
    n = 1
    while (yield c.busy):
        yield; n += 1
    return n

def set_key(c, key, nonce):
    k = key.ljust(32, b"\0")
    for i in range(8): yield c.key[i].eq(struct.unpack_from("<I", k, 4*i)[0])
    for i in range(3): yield c.nonce[i].eq(struct.unpack_from("<I", nonce, 4*i)[0])
    yield c.key256.eq(len(key) == 32)

def aead(dut, mem, key, nonce, aad, data, decrypt, segs, src, dst, stats):
    c = dut.core
    yield from set_key(c, key, nonce)
    yield from command(dut, OP_INIT)
    if aad:
        ao = 0x1000 + rng.randrange(4)
        mem[ao:ao+len(aad)] = aad
        yield from command(dut, OP_AAD, src=ao, length=len(aad))
    mem[src:src+len(data)] = data
    pos = 0
    for s in segs:
        if s and rng.random() < 0.5:         # Source in scattered pieces (descriptors).
            pieces = scatter(mem, bytes(mem[src+pos:src+pos+s]))
            cyc = yield from command_sg(dut, pieces, dst=dst+pos, length=s, decrypt=decrypt)
            stats["bytes"] += s; stats["cycles"] += cyc; stats["sg"] = stats.get("sg", 0) + 1
            pos += s
            continue
        cyc = yield from command(dut, OP_UPDATE, src=src+pos, dst=dst+pos, length=s, decrypt=decrypt)
        stats["bytes"] += s; stats["cycles"] += cyc
        pos += s
    yield from command(dut, OP_FINAL)
    tag = 0
    for i in range(4): tag |= (yield c.tag[32*i:32*(i+1)]) << (32*i)
    return bytes(mem[dst:dst+len(data)]), tag.to_bytes(16, "little")

def segments(n):
    out = []
    while n > 0:
        if n <= 16 or rng.random() < 0.4: out.append(n); break
        s = 16 * rng.randint(1, max(1, min(n // 16, 24)))
        if s >= n: out.append(n); break
        out.append(s); n -= s
    return out or [0]

def tb(dut, mem, results):
    stats = {"bytes": 0, "cycles": 0}
    # Fixed vectors (generated with the cryptography package, see ref_aes.py), both key sizes.
    k = bytes(range(32)); nonce = bytes(range(100, 112)); pt = bytes((i * 7 + 3) & 255 for i in range(77))
    for kl in (16, 32):
        mem[0x6000:0x6100] = b"\xa5" * 256
        ct, tag = yield from aead(dut, mem, k[:kl], nonce, b"vmess-aad-xyz", pt, 0, [32, 45], 0x2000, 0x6000, stats)
        exp_ct, exp_tag = ref_aes.gcm_encrypt(k[:kl], nonce, pt, b"vmess-aad-xyz")
        results.append((f"aes-{8*kl}-gcm vector", ct == exp_ct and tag == exp_tag and bytes(mem[0x6000+77:0x6000+80]) == b"\xa5" * 3))
    for n in range(int(os.environ.get("NTESTS", "10"))):
        key   = bytes(rng.getrandbits(8) for _ in range(rng.choice([16, 32])))
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        aad   = bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 5, 13, 16, 32, 75, 599])))   # (599: a TLS ClientHello, REALITY)
        ln    = rng.choice([1, 3, 17, 63, 64, 65, 129, 333, 1460, 2000])
        pt    = bytes(rng.getrandbits(8) for _ in range(ln))
        segs  = segments(ln)
        src = 0x2000 + rng.randrange(4)
        dst = rng.choice([0x6000 + rng.randrange(4), src])
        mem[0x6000:0x6000+4096] = b"\x5a" * 4096
        before = bytes(mem[dst-4:dst])
        exp_ct, exp_tag = ref_aes.gcm_encrypt(key, nonce, pt, aad)
        ct, tag = yield from aead(dut, mem, key, nonce, aad, pt, 0, segs, src, dst, stats)
        tail_ok = (src == dst or bytes(mem[dst+ln:dst+ln+4]) == b"\x5a" * 4) and bytes(mem[dst-4:dst]) == before
        results.append((f"rand{n} aes-{8*len(key)} enc len={ln} aad={len(aad)} segs={segs} src%4={src%4} dst%4={dst%4} inplace={src==dst}",
                         ct == exp_ct and tag == exp_tag and tail_ok))
        dpt, dtag = yield from aead(dut, mem, key, nonce, aad, exp_ct, 1, segs, src, src, stats)
        results.append((f"rand{n} dec len={ln} (in place)", dpt == pt and dtag == exp_tag))
    # One-shot AEADs (no AAD): UPDATE with auto = INIT + UPDATE + FINAL, as the SS codec uses them.
    ostats = {"bytes": 0, "cycles": 0}
    for n, ln in enumerate([0, 2, 3, 16, 17, 64, 65, 1000, 1460, 4096, 2, 1460]):
        key   = bytes(rng.getrandbits(8) for _ in range(16 if n % 2 else 32))
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        pt    = bytes(rng.getrandbits(8) for _ in range(ln))
        src, dst = 0x2000 + rng.randrange(64), rng.choice([0x6000 + rng.randrange(64), None])
        dst = src if dst is None else dst
        mem[0x6000:0x6000+8192] = b"\x5a" * 8192
        before = bytes(mem[dst-4:dst])
        exp_ct, exp_tag = ref_aes.gcm_encrypt(key, nonce, pt, b"")
        c = dut.core
        yield from set_key(c, key, nonce)
        mem[src:src+ln] = pt
        pieces = scatter(mem, pt) if ln and n % 2 else None
        if pieces:
            cyc = yield from command_sg(dut, pieces, dst=dst, length=ln, auto=1)
        else:
            cyc = yield from command(dut, OP_UPDATE, src=src, dst=dst, length=ln, auto=1)
        ostats["bytes"] += ln; ostats["cycles"] += cyc
        if pieces: ostats["sg"] = ostats.get("sg", 0) + 1
        tag = 0
        for i in range(4): tag |= (yield c.tag[32*i:32*(i+1)]) << (32*i)
        tail_ok = (src == dst or bytes(mem[dst+ln:dst+ln+4]) == b"\x5a" * 4) and bytes(mem[dst-4:dst]) == before
        ok = bytes(mem[dst:dst+ln]) == exp_ct and tag.to_bytes(16, "little") == exp_tag and tail_ok
        # Decrypt in place, one shot.
        cyc = yield from command(dut, OP_UPDATE, src=dst, dst=dst, length=ln, decrypt=1, auto=1)
        tag = 0
        for i in range(4): tag |= (yield c.tag[32*i:32*(i+1)]) << (32*i)
        ok = ok and bytes(mem[dst:dst+ln]) == pt and tag.to_bytes(16, "little") == exp_tag
        results.append((f"one-shot{n} aes-{8*len(key)} enc+dec len={ln} src%4={src%4} dst%4={dst%4} inplace={src==dst} sg={len(pieces) if pieces else 0} ({cyc} cycles)", ok))
    results.append(("stats", stats))
    results.append(("ostats", ostats))

def main():
    dut = DUT()
    mem = bytearray(4 * MEM_WORDS)
    results = []
    run_simulation(dut, [tb(dut, mem, results), axi_rd_slave(dut.rd_bus, mem),
                         axi_wr_slave(dut.wr_bus, mem)])
    fails = 0
    for name, ok in results:
        if name in ("stats", "ostats"):
            what = "UPDATE" if name == "stats" else "one-shot AEAD"
            if name == "stats": print(f"SG commands with descriptors fed while running: {SGSTATS.get('fed', 0)}")
            print(f"{what}: {ok['cycles'] / max(1, ok['bytes']):.2f} cycles/byte with random bus "
                  f"latencies ({ok['bytes']} bytes, {ok.get('sg', 0)} SG commands)")
            continue
        print(("PASS " if ok else "FAIL ") + name)
        fails += 0 if ok else 1
    print("RESULT:", "ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
