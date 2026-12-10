#!/usr/bin/env python3
#
# Migen simulation of the ChaCha20-Poly1305 core against the Python reference (RFC 8439):
# RFC test vector + random keys/nonces/AAD/lengths, segmented UPDATEs, encrypt and decrypt.

import os
import sys
import random
import struct

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from migen import *

from crypto.chacha20poly1305 import ChaCha20Poly1305Core, OP_INIT, OP_AAD, OP_UPDATE, OP_FINAL
from crypto import ref

AAD_OFF = 0       # Bytes.
MSG_OFF = 1024    # Bytes.

def put_bytes(dut, off, data):
    data = data + b"\x00" * (-len(data) % 4)
    for i in range(0, len(data), 4):
        yield dut.mem_in[(off + i) // 4].eq(struct.unpack("<I", data[i:i+4])[0])

def get_bytes(dut, off, n):
    out = b""
    for i in range(0, n + (-n % 4), 4):
        out += struct.pack("<I", (yield dut.mem_out[(off + i) // 4]))
    return out[:n]

def command(dut, op, offset=0, length=0, decrypt=0):
    yield dut.op.eq(op)
    yield dut.offset.eq(offset // 4)
    yield dut.length.eq(length)
    yield dut.decrypt.eq(decrypt)
    yield dut.start.eq(1)
    yield
    yield dut.start.eq(0)
    yield
    cycles = 1
    while (yield dut.busy):
        yield
        cycles += 1
    return cycles

def aead(dut, key, nonce, aad, data, decrypt, segments, stats):
    for i in range(8):
        yield dut.key[i].eq(struct.unpack_from("<I", key, 4*i)[0])
    for i in range(3):
        yield dut.nonce[i].eq(struct.unpack_from("<I", nonce, 4*i)[0])
    yield dut.ctr.eq(1)
    yield from command(dut, OP_INIT)
    if aad:
        yield from put_bytes(dut, AAD_OFF, aad)
        yield from command(dut, OP_AAD, AAD_OFF, len(aad))
    out = b""
    pos = 0
    for seg in segments:
        chunk = data[pos:pos+seg]
        yield from put_bytes(dut, MSG_OFF, chunk)
        c = yield from command(dut, OP_UPDATE, MSG_OFF, len(chunk), decrypt)
        stats["bytes"] += len(chunk); stats["cycles"] += c
        out += (yield from get_bytes(dut, MSG_OFF, len(chunk)))
        pos += seg
    assert pos == len(data)
    yield from command(dut, OP_FINAL)
    tag = 0
    for i in range(4):
        tag |= (yield dut.tag[32*i:32*(i+1)]) << (32*i)
    return out, tag.to_bytes(16, "little")

def random_segments(n, rng):
    segs = []
    while n > 0:
        if n <= 64 or rng.random() < 0.3:
            segs.append(n); break
        s = 64 * rng.randint(1, max(1, min(n // 64, 4)))
        if s >= n:
            segs.append(n); break
        segs.append(s); n -= s
    return segs or [0]

def testbench(dut, results):
    stats = {"bytes": 0, "cycles": 0}
    # RFC 8439 2.8.2, single UPDATE then 2 segments.
    for segs in ([len(ref.RFC8439_PT)], [64, len(ref.RFC8439_PT) - 64]):
        ct, tag = yield from aead(dut, ref.RFC8439_KEY, ref.RFC8439_NONCE, ref.RFC8439_AAD,
            ref.RFC8439_PT, 0, segs, stats)
        exp_ct, exp_tag = ref.aead_encrypt(ref.RFC8439_KEY, ref.RFC8439_NONCE, ref.RFC8439_PT,
            ref.RFC8439_AAD)
        ok = (ct == exp_ct) and (tag == exp_tag) and (tag == ref.RFC8439_TAG)
        results.append(("rfc8439 enc segs=%s" % segs, ok))
        pt, tag = yield from aead(dut, ref.RFC8439_KEY, ref.RFC8439_NONCE, ref.RFC8439_AAD,
            exp_ct, 1, segs, stats)
        results.append(("rfc8439 dec segs=%s" % segs, pt == ref.RFC8439_PT and tag == exp_tag))

    rng = random.Random(1234)
    for n in range(int(os.environ.get("NTESTS", "12"))):
        key   = bytes(rng.getrandbits(8) for _ in range(32))
        nonce = bytes(rng.getrandbits(8) for _ in range(12))
        aad   = bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 0, 5, 12, 13, 32])))
        ln    = rng.choice([0, 1, 15, 16, 17, 63, 64, 65, 127, 200, 333, 512])
        pt    = bytes(rng.getrandbits(8) for _ in range(ln))
        segs  = random_segments(ln, rng)
        exp_ct, exp_tag = ref.aead_encrypt(key, nonce, pt, aad)
        ct, tag = yield from aead(dut, key, nonce, aad, pt, 0, segs, stats)
        results.append((f"rand{n} enc len={ln} aad={len(aad)} segs={segs}", ct == exp_ct and tag == exp_tag))
        dpt, dtag = yield from aead(dut, key, nonce, aad, exp_ct, 1, segs, stats)
        results.append((f"rand{n} dec len={ln}", dpt == pt and dtag == exp_tag))
    results.append(("stats", stats))

def main():
    dut = ChaCha20Poly1305Core(buf_words=1024)
    results = []
    run_simulation(dut, testbench(dut, results))
    fails = 0
    for name, ok in results:
        if name == "stats":
            print(f"UPDATE throughput: {ok['cycles'] / max(1, ok['bytes']):.2f} cycles/byte "
                  f"(incl. command overhead, {ok['bytes']} bytes)")
            continue
        print(("PASS " if ok else "FAIL ") + name)
        fails += 0 if ok else 1
    print("RESULT:", "ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
