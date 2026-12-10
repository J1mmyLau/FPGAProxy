#!/usr/bin/env python3
#
# Migen simulation of the NAT fast path (natfast.py): frames on both ports with random gaps and
# back-pressure, a flow table written like the firmware does (tcp_nat.c), concurrent table writes.
# Checks: hits rewritten (MACs, TTL, address / port, IPv4 and TCP checksums recomputed from scratch,
# a wrong TCP checksum stays wrong by the same amount, payload intact) and sent to the other port;
# everything else (no entry, SYN / FIN / RST, TTL 1, fragments, IP options, other MAC / address,
# non-IPv4, short frames, fast path disabled) reaches the CPU unchanged; byte / frame counters.

import os
import sys
import random
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from migen import *

from natfast import NATFastpath, FIELDS, E_BITS, NENTRIES

rng = random.Random(int(os.environ.get("SEED", "7")))

MAC = [bytes.fromhex("02000000aa00"), bytes.fromhex("02000000bb01")]   # LAN, WAN ports.
WAN_IP = bytes([10, 0, 0, 2])
GW_MAC = bytes.fromhex("0200000000fe")

def le(b): return int.from_bytes(b, "little")

def csum_add(a, b):
    s = a + b
    return (s & 0xffff) + (s >> 16)

def ones_sum(data):
    """One's complement sum of little-endian halfwords (memory order), folded."""
    if len(data) & 1: data = data + b"\0"
    s = 0
    for k in range(0, len(data), 2):
        s = csum_add(s, data[k] | data[k + 1] << 8)
    return s

def delta(old, new):
    """RFC 1624 delta (sum of ~m + m') of memory-order halfwords."""
    d = 0
    for k in range(0, len(old), 2):
        d = csum_add(d, (~(old[k] | old[k + 1] << 8)) & 0xffff)
        d = csum_add(d, new[k] | new[k + 1] << 8)
    return d

TTL_DELTA = 0xfffe        # Memory-order halfword (TTL, proto) decremented by one.

def nat_hash(x):
    return (x ^ (x >> 9) ^ (x >> 18) ^ (x >> 27)) & 511

def entry(**f):
    v = 0
    for k, x in f.items():
        o, n = FIELDS[k]
        assert 0 <= x < (1 << n), k
        v |= x << o
    return v

def ip_csum(h):
    return (~ones_sum(h)) & 0xffff

def tcp_csum_ok(frame):
    """Verification sum of the TCP segment (0xffff if valid)."""
    ihl = (frame[14] & 15) * 4
    tot = struct.unpack(">H", frame[16:18])[0]
    seg = frame[14 + ihl:14 + tot]
    pseudo = frame[26:34] + bytes([0, 6]) + struct.pack(">H", len(seg))
    return csum_add(ones_sum(pseudo), ones_sum(seg))

def make_frame(dst_mac, src_mac, sip, dip, sport, dport, payload=b"", flags=0x10, ttl=64, frag=0,
               ihl=5, ethertype=0x0800, bad_tcp=0, bad_ip=False):
    opts = bytes(4 * (ihl - 5))
    tcp = struct.pack(">HHIIBBHHH", sport, dport, rng.getrandbits(32), rng.getrandbits(32),
                      5 << 4, flags, rng.getrandbits(16), 0, 0) + payload
    tot = 4 * ihl + len(tcp)
    iph = struct.pack(">BBHHHBBH", 0x40 | ihl, 0, tot, rng.getrandbits(16), frag, ttl, 6, 0) + sip + dip + opts
    iph = iph[:10] + struct.pack("<H", ip_csum(iph) ^ (0x1234 if bad_ip else 0)) + iph[12:]
    pseudo = sip + dip + bytes([0, 6]) + struct.pack(">H", len(tcp))
    c = (~csum_add(ones_sum(pseudo), ones_sum(tcp))) & 0xffff
    c = (c + bad_tcp) & 0xffff
    tcp = tcp[:16] + struct.pack("<H", c) + tcp[18:]
    f = dst_mac + src_mac + struct.pack(">H", ethertype) + iph + tcp
    return f + bytes(max(0, 60 - len(f)))

def rand_ip(): return bytes([rng.choice([1, 93, 151, 203]), rng.getrandbits(8), rng.getrandbits(8), rng.randrange(1, 255)])

# Flows ------------------------------------------------------------------------------------------

class Flow:
    def __init__(self):
        self.cip   = bytes([192, 168, 10, rng.randrange(100, 200)])
        self.cport = rng.randrange(1024, 65536)
        self.rip   = rand_ip()
        self.rport = rng.choice([80, 443, rng.randrange(1, 65536)])
        self.wport = rng.randrange(16384, 49152)
        self.cmac  = bytes([2]) + rng.randbytes(5)
        p = lambda v: struct.pack(">H", v)
        self.e0 = dict(a=le(self.cip), b=le(self.rip), pa=le(p(self.cport)), pb=le(p(self.rport)),
                       np=le(p(self.wport)), mac=le(GW_MAC),
                       dip=csum_add(delta(self.cip, WAN_IP), TTL_DELTA),
                       dtcp=delta(self.cip + p(self.cport), WAN_IP + p(self.wport)), dir=0, valid=1)
        self.e1 = dict(a=le(self.rip), b=le(self.cip), pa=le(p(self.rport)), pb=le(p(self.wport)),
                       np=le(p(self.cport)), mac=le(self.cmac),
                       dip=csum_add(delta(WAN_IP, self.cip), TTL_DELTA),
                       dtcp=delta(WAN_IP + p(self.wport), self.cip + p(self.cport)), dir=1, valid=1)
        self.h0 = nat_hash(self.e0["a"] ^ self.e0["b"] ^ (self.e0["pa"] | self.e0["pb"] << 16))
        self.h1 = nat_hash(self.e1["a"] ^ (self.e1["pa"] | self.e1["pb"] << 16))

flows = []
used = set()
while len(flows) < 24:
    f = Flow()
    if f.h0 in used or f.h1 in used or f.h0 == f.h1:
        continue
    used |= {f.h0, f.h1}
    flows.append(f)

# Traffic: (port, frame, expected: None -> CPU unchanged, else (egress frame checker args)).

def payload(): return rng.randbytes(rng.choice([0, 1, 2, 3, 5, 64, 333, 1460]))

KINDS = ["up", "down"] * 6 + ["syn", "fin", "rst", "ttl1", "frag", "opts", "port", "mac", "wanip", "arp",
                              "nomatch", "badtcp", "badip", "short"]

def traffic_for(enabled):
    out = []
    for _ in range(80):
        fl = rng.choice(flows)
        kind = rng.choice(KINDS)
        d = {"up": 0, "down": 1, "wanip": 1, "nomatch": 0}.get(kind, rng.getrandbits(1))
        if d == 0:
            dst, src, sip, dip, sp, dp = MAC[0], fl.cmac, fl.cip, fl.rip, fl.cport, fl.rport
        else:
            dst, src, sip, dip, sp, dp = MAC[1], GW_MAC, fl.rip, WAN_IP, fl.rport, fl.wport
        kw = {}
        hit = kind in ("up", "down", "badtcp", "badip", "short")
        if kind == "syn":    kw["flags"] = 0x02
        if kind == "fin":    kw["flags"] = 0x11
        if kind == "rst":    kw["flags"] = 0x14
        if kind == "ttl1":   kw["ttl"] = 1
        if kind == "frag":   kw["frag"] = rng.choice([0x2000, 0x0001, 0x2010])
        if kind == "opts":   kw["ihl"] = 6
        if kind == "port":   sp = sp ^ 1
        if kind == "mac":    dst = bytes.fromhex("ffffffffffff")
        if kind == "wanip":  dip = bytes([10, 0, 0, 3])
        if kind == "nomatch": dip = rand_ip()
        if kind == "badtcp": kw["bad_tcp"] = rng.randrange(1, 0xffff)
        if kind == "badip":  kw["bad_ip"] = True
        if kind == "arp":
            frame = dst + src + b"\x08\x06" + rng.randbytes(46)
        else:
            frame = make_frame(dst, src, sip, dip, sp, dp, b"" if kind == "short" else payload(), **kw)
        out.append((d, frame, (fl, kind) if (hit and enabled) else None))
    return out

# DUT --------------------------------------------------------------------------------------------

dut = NATFastpath()

def set_csr(csr, v):
    yield csr.storage.eq(v)

def write_entry(idx, v):
    for k in range(7):
        yield dut._tbl_data[k].storage.eq((v >> (32 * k)) & 0xffffffff)
    yield dut._tbl_addr.storage.eq(idx)
    yield dut._tbl_we.re.eq(1)
    yield
    yield dut._tbl_we.re.eq(0)
    yield

phases  = []          # Traffic of each phase (control fills it, the feeders send it).
fed     = [[False, False], [False, False]]
installed = False

def feed(i):
    sink = dut.sink[i]
    for ph in range(2):
        while len(phases) <= ph:
            yield
        for d, frame, _ in phases[ph]:
            if d != i:
                continue
            words = [frame[k:k + 4] for k in range(0, len(frame), 4)]
            for k, wb in enumerate(words):
                while rng.random() < 0.2:
                    yield sink.valid.eq(0)
                    yield
                yield sink.valid.eq(1)
                yield sink.data.eq(le(wb.ljust(4, b"\0")))
                yield sink.nb.eq(len(wb) - 1)
                yield sink.last.eq(k == len(words) - 1)
                yield
                while not (yield sink.ready):
                    yield
            yield sink.valid.eq(0)
            for _ in range(rng.choice([0, 0, 1, 5])):
                yield
        fed[ph][i] = True

received = {("cpu", 0): [], ("cpu", 1): [], ("tx", 0): [], ("tx", 1): []}

@passive
def collect(kind, i):
    ep = dut.to_cpu[i] if kind == "cpu" else dut.to_tx[i]
    cur = b""
    while True:
        yield ep.ready.eq(rng.random() < 0.7)
        yield
        if (yield ep.valid) and (yield ep.ready):
            d = (yield ep.data)
            if kind == "cpu":
                nb = (yield ep.nb) + 1
            else:
                be = (yield ep.be)
                assert be in (1, 3, 7, 15), be
                nb = bin(be).count("1")
                assert (yield ep.error) == 0
            last = (yield ep.last)
            if not last:
                assert nb == 4
            cur += d.to_bytes(4, "little")[:nb]
            if last:
                received[(kind, i)].append(cur)
                cur = b""

@passive
def table_noise():
    """CPU writes to entries no flow uses, during the traffic."""
    free = [k for k in range(NENTRIES) if k not in used]
    while not installed:
        yield
    while True:
        for _ in range(rng.randrange(20, 200)):
            yield
        yield from write_entry(rng.choice(free), entry(a=rng.getrandbits(32), b=rng.getrandbits(32),
                                                       valid=1, dir=rng.getrandbits(1)))

def control():
    yield from set_csr(dut._wan_ip, le(WAN_IP))
    yield from set_csr(dut._mac0_lo, le(MAC[0][:4])); yield from set_csr(dut._mac0_hi, le(MAC[0][4:]))
    yield from set_csr(dut._mac1_lo, le(MAC[1][:4])); yield from set_csr(dut._mac1_hi, le(MAC[1][4:]))
    for f in flows:
        yield from write_entry(f.h0, entry(**f.e0))
        yield from write_entry(f.h1, entry(**f.e1))
    global installed
    installed = True
    total = 0
    for ph, enabled in enumerate((0, 1)):
        yield from set_csr(dut._ctrl, enabled)
        yield
        t = traffic_for(enabled)
        total += len(t)
        phases.append(t)
        while not all(fed[ph]):
            yield
        for _ in range(20000):
            if sum(len(v) for v in received.values()) == total:
                break
            yield
        for _ in range(50):
            yield
    # Counters.
    global counters
    counters = {}
    for f in flows:
        for port, h in ((0, f.h0), (1, f.h1)):
            yield dut._cnt_sel.storage.eq(port << 9 | h)
            yield; yield
            counters[(port, h)] = (yield dut._cnt.status)
    counters["fwd"] = ((yield dut._fwd0.status), (yield dut._fwd1.status))

def check():
    errors = 0
    kinds = {}
    for t in phases:
        for d, frame, exp in t:
            kinds[frame] = (d, exp[1] if exp else None)
    for t in phases:
        exp_cpu = [fr for d, fr, e in t if e is None]
    allcpu = [fr for t in phases for d, fr, e in t if e is None]
    for k in ("cpu", "tx"):
        for i in (0, 1):
            for fr in received[(k, i)]:
                if k == "cpu" and fr not in allcpu:
                    print("to CPU but expected forwarded:", kinds.get(fr, "unknown frame"), len(fr), fr[:60].hex())
    got = {k: list(v) for k, v in received.items()}
    fwd = [0, 0]
    nbytes = {}
    for t in phases:
        for d, frame, exp in t:
            if exp is None:
                r = got[("cpu", d)].pop(0)
                if r != frame:
                    print("CPU frame differs", d, frame[:20].hex(), r[:20].hex()); errors += 1
                continue
            fl, kind = exp
            r = got[("tx", 1 - d)].pop(0)
            fwd[d] += 1
            h = fl.h0 if d == 0 else fl.h1
            nbytes[(d, h)] = nbytes.get((d, h), 0) + struct.unpack(">H", frame[16:18])[0] - 20 - (frame[46] >> 4) * 4
            e = bytearray(frame)
            if d == 0:
                e[0:6], e[6:12] = GW_MAC, MAC[1]
                e[26:30] = WAN_IP
                e[34:36] = struct.pack(">H", fl.wport)
            else:
                e[0:6], e[6:12] = fl.cmac, MAC[0]
                e[30:34] = fl.cip
                e[36:38] = struct.pack(">H", fl.cport)
            e[22] -= 1
            ipok = ones_sum(bytes(frame[14:34])) == 0xffff
            e[24:26] = b"\0\0"
            c = ip_csum(bytes(e[14:34]))
            if not ipok:
                # A wrong checksum stays wrong by the same amount: compare verification sums.
                if ones_sum(bytes(r[14:34])) != ones_sum(bytes(frame[14:34])):
                    print("IP checksum error not preserved"); errors += 1
                e[24:26] = r[24:26]
            else:
                e[24:26] = struct.pack("<H", c)
            before = tcp_csum_ok(frame)
            after = tcp_csum_ok(r)
            if before != after:
                print("TCP verification sum changed", kind, hex(before), hex(after)); errors += 1
            e[50:52] = r[50:52]
            if bytes(e) != r:
                print("forwarded frame differs", kind, d)
                for k in range(0, min(len(e), 64), 4):
                    if e[k:k+4] != r[k:k+4]:
                        print("  word", k // 4, bytes(e[k:k+4]).hex(), r[k:k+4].hex())
                errors += 1
    for k, v in got.items():
        if v:
            print("unexpected frames", k, len(v)); errors += 1
    if tuple(fwd) != counters["fwd"]:
        print("fwd counters", fwd, counters["fwd"]); errors += 1
    for (port, h), n in nbytes.items():
        if counters[(port, h)] != n:
            print("byte counter", port, h, n, counters[(port, h)]); errors += 1
    print(f"{sum(len(t) for t in phases)} frames, forwarded {fwd}, errors {errors}")
    return errors

if __name__ == "__main__":
    gens = [control(), table_noise(), feed(0), feed(1)] + [collect(k, i) for k in ("cpu", "tx") for i in (0, 1)]
    run_simulation(dut, gens, vcd_name=None)
    sys.exit(1 if check() else 0)
