#!/usr/bin/env python3
# Independent Shadowsocks AEAD (chacha20-ietf-poly1305) decoder: hashlib/hmac + RFC 8439 reference.
# Decodes a client stream produced by test_ss and checks the target address and payload.
import hashlib, hmac, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "hw"))
from crypto import ref

def evp_bytes_to_key(pw, n):
    d, out = b"", b""
    while len(out) < n:
        d = hashlib.md5(d + pw).digest(); out += d
    return out[:n]

def hkdf_sha1(salt, ikm, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha1).digest()
    t, okm, i = b"", b"", 1
    while len(okm) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha1).digest(); okm += t; i += 1
    return okm[:n]

wire, plain = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
key = evp_bytes_to_key(b"test-password", 32)
salt, pos = wire[:32], 32
sub = hkdf_sha1(salt, key, b"ss-subkey", 32)
nonce, out = 0, b""
while pos < len(wire):
    n = nonce.to_bytes(12, "little")
    l = ref.aead_decrypt(sub, n, wire[pos:pos+2], wire[pos+2:pos+18]); nonce += 1
    assert l is not None, "length tag"
    ln = int.from_bytes(l, "big"); pos += 18
    n = nonce.to_bytes(12, "little")
    p = ref.aead_decrypt(sub, n, wire[pos:pos+ln], wire[pos+ln:pos+ln+16]); nonce += 1
    assert p is not None, "payload tag"
    out += p; pos += ln + 16
hdr = b"\x03\x0bexample.com\x01\xbb"
ok = out.startswith(hdr) and out[len(hdr):] == plain
print(("PASS" if ok else "FAIL") + f" python decoder: {nonce//2} chunks, {len(out)-len(hdr)} bytes")
sys.exit(0 if ok else 1)
