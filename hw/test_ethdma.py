#!/usr/bin/env python3
#
# Simulation of the Ethernet DMA engines against random-latency Wishbone memories:
#   RX: frames (random lengths, CRC errors, bursts while the CPU holds every buffer) -> buffer
#       contents (2-byte pad + frame), lengths, checksums, drops, buffer order.
#   TX: scatter-gather frames (1..4 descriptors at any byte alignment), checksum insertion,
#       random MAC backpressure -> exact frames, frame counter.
#   Real IPv4/TCP frames check the checksum conventions used by the driver (pseudo-header seed,
#   RX verification).

import os
import sys
import random
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from migen import *
from litex.soc.interconnect.axi import AXIInterface
from ethdma import EthRxDMA, EthTxDMA, BUF_SIZE

rng = random.Random(7)
MEM_SIZE = 0x40000
RX_BASE  = 0x10000
NBUFS    = 8

def csum_le(b):
    if len(b) % 2: b = b + b"\0"
    s = sum(struct.unpack("<%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return s

def check_burst(addr, n, full_lines=False):
    assert 1 <= n <= 16 and addr % 4 == 0, (addr, n)
    if full_lines:
        assert n == 16 and addr % 64 == 0, ("RX burst not a whole line", hex(addr), n)
    assert addr // 64 == (addr + 4*n - 1) // 64, ("burst crosses a 64-byte line", hex(addr), n)

@passive
def axi_wr_slave(axi, mem, stats):
    while True:
        yield axi.aw.ready.eq(1)
        yield
        while not (yield axi.aw.valid):
            yield
        addr, n = (yield axi.aw.addr), (yield axi.aw.len) + 1
        assert (yield axi.aw.burst) == 1 and (yield axi.aw.size) == 2
        check_burst(addr, n, full_lines=True)
        stats["wbursts"] += 1
        yield axi.aw.ready.eq(0)
        i = 0
        while i < n:
            yield axi.w.ready.eq(rng.random() < 0.85)
            yield
            if (yield axi.w.valid) and (yield axi.w.ready):
                assert (yield axi.w.strb) == 0xf, "partial write"
                assert (yield axi.w.last) == (i == n - 1), "WLAST"
                struct.pack_into("<I", mem, addr + 4*i, (yield axi.w.data))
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
def axi_rd_slave(axi, mem, stats):
    while True:
        yield axi.ar.ready.eq(1)
        yield
        while not (yield axi.ar.valid):
            yield
        addr, n = (yield axi.ar.addr), (yield axi.ar.len) + 1
        assert (yield axi.ar.burst) == 1 and (yield axi.ar.size) == 2
        check_burst(addr, n)
        stats["rbursts"] += 1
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

# Real TCP frame ------------------------------------------------------------------------------------

def ip_tcp_frame(payload_len, seed):
    r = random.Random(seed)
    src, dst = bytes(r.getrandbits(8) for _ in range(4)), bytes(r.getrandbits(8) for _ in range(4))
    payload = bytes(r.getrandbits(8) for _ in range(payload_len))
    tcp = struct.pack(">HHIIBBHHH", r.getrandbits(16), 443, r.getrandbits(32), r.getrandbits(32),
                      5 << 4, 0x18, 8192, 0, 0) + payload
    tot = 20 + len(tcp)
    ip = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, tot, r.getrandbits(16), 0x4000, 64, 6, 0, src, dst))
    ip[10:12] = struct.pack(">H", (~csum_le_be(bytes(ip))) & 0xffff)
    pseudo = src + dst + struct.pack(">BBH", 0, 6, len(tcp))
    tcp = bytearray(tcp)
    tcp[16:18] = struct.pack(">H", (~csum_le_be(pseudo + bytes(tcp))) & 0xffff)
    eth = bytes(r.getrandbits(8) for _ in range(12)) + b"\x08\x00"
    return eth + bytes(ip) + bytes(tcp), src, dst

def csum_le_be(b):
    """Standard (big-endian) Internet checksum sum."""
    if len(b) % 2: b = b + b"\0"
    s = sum(struct.unpack(">%dH" % (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return s

def pseudo_le(frame):
    """Driver's pseudo-header sum (memory order, lwIP convention)."""
    ihl = (frame[14] & 0xf)*4
    tot = struct.unpack(">H", frame[16:18])[0]
    s  = sum(struct.unpack("<HH", frame[26:30])) + sum(struct.unpack("<HH", frame[30:34]))
    s += struct.unpack("<H", struct.pack(">H", frame[23]))[0]
    s += struct.unpack("<H", struct.pack(">H", tot - ihl))[0]
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return s

# RX -----------------------------------------------------------------------------------------------

class RxDUT(Module):
    def __init__(self):
        self.bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="w")
        self.submodules.rx = EthRxDMA(self.bus, nbufs=NBUFS)

def rx_frames():
    frames = []
    for i in range(40):
        n = rng.choice([14, 15, 60, 61, 62, 63, 64, 100, 1514, rng.randint(14, 1514)])
        frames.append((bytes(rng.getrandbits(8) for _ in range(n)), rng.random() < 0.1, False))
    for i in range(3):
        frames.append((ip_tcp_frame(rng.randint(0, 1400), i)[0], False, False))
    # Burst while the CPU holds every buffer: some of these are dropped.
    for i in range(30):   # > 8 buffers + the 8 KB frame FIFO.
        frames.append((bytes(rng.getrandbits(8) for _ in range(rng.randint(1000, 1514))), False, True))
    return frames

def rx_mac(dut, frames, state):
    sink = dut.rx.sink
    for data, err, burst in frames:
        if burst and not state["hold"]:
            state["hold"] = True
        words = [data[i:i+4] for i in range(0, len(data), 4)]
        for i, w in enumerate(words):
            last = i == len(words) - 1
            yield sink.valid.eq(1)
            yield sink.data.eq(int.from_bytes(w.ljust(4, b"\0"), "little"))
            yield sink.last.eq(last)
            yield sink.be.eq((1 << len(w)) - 1)
            yield sink.error.eq(0xf if (last and err) else 0)
            yield
            assert (yield sink.ready)
            yield sink.valid.eq(0)
            for _ in range(rng.choice([2, 2, 2, 3])):     # 1 Gbit/s at 100 MHz: 3.2 cycles/word.
                yield
        for _ in range(rng.randint(3, 20)):
            yield
    state["mac_done"] = True
    for _ in range(3000):
        yield
    state["hold"] = False

def rx_cpu(dut, mem, frames, state, results):
    rx = dut.rx
    yield rx.base.eq(RX_BASE)
    given = []
    for i in range(NBUFS):
        yield rx.free.sink.valid.eq(1)
        yield rx.free.sink.idx.eq(i)
        yield
        given.append(i)
    yield rx.free.sink.valid.eq(0)
    later, got, idle, ok = [], [], 0, True
    while not (state["mac_done"] and not state["hold"] and idle > 4000):
        yield
        idle = 0 if state["hold"] else idle + 1
        if later and not state["hold"] and rng.random() < 0.3:
            idx = later.pop(0)
            yield rx.free.sink.valid.eq(1); yield rx.free.sink.idx.eq(idx); yield
            yield rx.free.sink.valid.eq(0)
            given.append(idx)
        if (yield rx.done.source.valid):
            idle = 0
            n, err, cs = (yield rx.done.source.len), (yield rx.done.source.err), (yield rx.done.source.csum)
            idx = given.pop(0)
            b = bytes(mem[RX_BASE + idx*BUF_SIZE : RX_BASE + idx*BUF_SIZE + 2 + n])
            got.append((b[2:], cs, err, b[:2]))
            yield rx.done.source.ready.eq(1); yield
            yield rx.done.source.ready.eq(0)
            later.append(idx)
    # Expected: non-error frames, in order; burst frames may be dropped (subsequence).
    exp = [(d, burst) for d, err, burst in frames if not err]
    j = 0
    for data, cs, err, pad in got:
        while j < len(exp) and exp[j][0] != data:
            if not exp[j][1]:
                ok = False; print("missing non-burst frame", j, "len", len(exp[j][0]), "after got", len([1 for g in got if g]))
            j += 1
        if j == len(exp):
            ok = False; print("unexpected frame"); break
        if pad != b"\0\0" or err or cs != csum_le(data[14:]):
            ok = False; print("bad entry", len(data), hex(cs), hex(csum_le(data[14:])), pad, err)
        j += 1
    drops = (yield rx.drops)
    nerr = sum(1 for d, e, b in frames if e)
    nburst_lost = sum(1 for d, e, b in frames if b) - sum(1 for g in got if any(g[0] == d for d, e, b in frames if b))
    results.append(("RX frames written at buffer+2, in order, lengths/pad ok", ok))
    results.append((f"RX checksums (byte 14 on) match ({len(got)} frames)", ok))
    results.append((f"RX drops = CRC errors + burst overflow ({drops} = {nerr} + {nburst_lost})",
                    drops == nerr + nburst_lost and nburst_lost > 0))
    tcp_ok = all(((csum_le(d[14:]) + pseudo_le(d)) % 0xffff in (0, 0xffff)) or
                 ((lambda s: (s & 0xffff) + (s >> 16))(csum_le(d[14:]) + pseudo_le(d)) == 0xffff)
                 for d, e, b in frames if len(d) > 34 and d[12:14] == b"\x08\x00" and d[23] == 6)
    hw_tcp = [cs for data, cs, err, pad in got if len(data) > 34 and data[12:14] == b"\x08\x00" and data[23] == 6]
    tcp_ok = len(hw_tcp) == 3 and all(
        (lambda s: (s & 0xffff) + (s >> 16))(cs + pseudo_le(data)) == 0xffff
        for data, cs, err, pad in got if len(data) > 34 and data[12:14] == b"\x08\x00" and data[23] == 6)
    results.append(("RX real TCP frames verify with hw sum + pseudo-header", tcp_ok))

# TX -----------------------------------------------------------------------------------------------

class TxDUT(Module):
    def __init__(self):
        self.bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="r")
        self.submodules.tx = EthTxDMA(self.bus)

def tx_build(mem):
    """Frames as descriptors scattered in memory; returns (descs per frame, expected bytes)."""
    frames, ptr = [], 0x20000
    for i in range(36):
        if i < 3:
            f, _, _ = ip_tcp_frame(rng.randint(0, 1400), 100 + i)
            std = bytes(f)
            f = bytearray(f)
            f[50:52] = struct.pack("<H", pseudo_le(f))      # Driver: seed = pseudo-header sum.
            start, off, en = 34, 50, 1
            expected = std
        else:
            n = rng.choice([1, 2, 3, 5, 14, 60, 61, rng.randint(1, 1514), 1514])
            f = bytearray(rng.getrandbits(8) for _ in range(n))
            en = n >= 4 and rng.random() < 0.6
            start = rng.randrange(0, min(n - 2, 200), 2) if en else 0
            off = rng.randrange(start, min(n - 1, 254), 2) if en else 0
            e = bytearray(f)
            if en:
                s = csum_le(bytes(e[start:]))
                c = 0xffff if s == 0xffff else (~s) & 0xffff
                e[off:off+2] = struct.pack("<H", c)
            expected = bytes(e)
        # Split into chunks at random byte addresses.
        cuts = sorted(rng.sample(range(1, len(f)), min(rng.randint(0, 3), len(f) - 1))) if len(f) > 1 else []
        bounds = [0] + cuts + [len(f)]
        descs = []
        for a, b in zip(bounds, bounds[1:]):
            ptr += rng.randint(0, 7)
            mem[ptr:ptr + (b - a)] = f[a:b]
            descs.append(dict(addr=ptr, len=b - a, eof=int(b == len(f)),
                              csum_start=start, csum_off=off, csum_en=int(en)))
            ptr += b - a
        frames.append((descs, expected))
    return frames

def tx_feed(dut, frames):
    d = dut.tx.desc.sink
    for descs, _ in frames:
        for desc in descs:
            yield d.valid.eq(1)
            for k, v in desc.items():
                yield getattr(d, k).eq(v)
            yield
            while not (yield d.ready):
                yield
            yield d.valid.eq(0)
            for _ in range(rng.choice([0, 0, 1, 10])):
                yield

def tx_mac(dut, frames, results):
    src = dut.tx.source
    out, cur = [], b""
    cycles = 0
    while len(out) < len(frames):
        yield src.ready.eq(rng.random() < 0.7)
        yield
        cycles += 1
        assert cycles < 400000, "TX timeout"
        if (yield src.valid) and (yield src.ready):
            w = (yield src.data).to_bytes(4, "little")
            if not (yield src.last):
                assert (yield src.be) == 15
            if (yield src.last):
                be = (yield src.be)
                assert be in (1, 3, 7, 15), be
                cur += w[:be.bit_length()]
                out.append(cur); cur = b""
            else:
                cur += w
    ok = all(o == e for o, (_, e) in zip(out, frames))
    for i, (o, (_, e)) in enumerate(zip(out, frames)):
        if o != e:
            diff = [k for k in range(min(len(o), len(e))) if o[k] != e[k]]
            print("TX frame", i, "len", len(o), len(e), "descs", [(hex(d["addr"]), d["len"]) for d in frames[i][0]],
                  "csum", frames[i][0][0]["csum_en"], frames[i][0][0]["csum_start"], frames[i][0][0]["csum_off"],
                  "first diff bytes", diff[:8], len(diff))
    results.append((f"TX scatter-gather frames exact, checksums inserted ({len(out)} frames)", ok))
    results.append(("TX real TCP frames: inserted checksum = standard checksum",
                    all(o == e for o, (_, e) in zip(out[:3], frames[:3]))))
    results.append(("TX frame counter", (yield dut.tx.frames) == len(frames)))

def main():
    results = []
    mem = bytearray(MEM_SIZE)
    dut = RxDUT()
    frames = rx_frames()
    state = {"mac_done": False, "hold": False}
    stats = {"wbursts": 0, "rbursts": 0}
    run_simulation(dut, [rx_mac(dut, frames, state), rx_cpu(dut, mem, frames, state, results),
                         axi_wr_slave(dut.bus, mem, stats)])
    mem = bytearray(MEM_SIZE)
    dut = TxDUT()
    frames = tx_build(mem)
    run_simulation(dut, [tx_feed(dut, frames), tx_mac(dut, frames, results), axi_rd_slave(dut.bus, mem, stats)])
    print(f"AXI bursts: {stats['wbursts']} write, {stats['rbursts']} read")
    fails = 0
    for name, ok in results:
        print(("PASS " if ok else "FAIL ") + name)
        fails += 0 if ok else 1
    print("RESULT:", "ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
