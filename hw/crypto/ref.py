#
# Reference (pure Python) ChaCha20 / Poly1305 / ChaCha20-Poly1305 AEAD (RFC 8439).
# Used to check the hardware engine and to generate test vectors.
#

import struct

MASK32 = 0xffffffff

def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & MASK32

def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & MASK32; x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK32; x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK32; x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK32; x[b] = _rotl(x[b] ^ x[c], 7)

def chacha20_block_words(key, counter, nonce):
    """key: 32 bytes, counter: int, nonce: 12 bytes -> 16 little-endian keystream words."""
    state = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    state += list(struct.unpack("<8I", key)) + [counter & MASK32] + list(struct.unpack("<3I", nonce))
    x = list(state)
    for _ in range(10):
        _qr(x, 0, 4,  8, 12); _qr(x, 1, 5,  9, 13); _qr(x, 2, 6, 10, 14); _qr(x, 3, 7, 11, 15)
        _qr(x, 0, 5, 10, 15); _qr(x, 1, 6, 11, 12); _qr(x, 2, 7,  8, 13); _qr(x, 3, 4,  9, 14)
    return [(x[i] + state[i]) & MASK32 for i in range(16)]

def chacha20_block(key, counter, nonce):
    return struct.pack("<16I", *chacha20_block_words(key, counter, nonce))

def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i+64], ks))
    return bytes(out)

P1305 = (1 << 130) - 5

def poly1305_mac(msg, key):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:32], "little")
    h = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i+16]
        n = int.from_bytes(blk, "little") + (1 << (8 * len(blk)))
        h = ((h + n) * r) % P1305
    return ((h + s) & ((1 << 128) - 1)).to_bytes(16, "little")

def _pad16(b):
    return b"" if len(b) % 16 == 0 else b"\x00" * (16 - len(b) % 16)

def aead_encrypt(key, nonce, plaintext, aad=b""):
    otk = chacha20_block(key, 0, nonce)[:32]
    ct  = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct, poly1305_mac(mac_data, otk)

def aead_decrypt(key, nonce, ciphertext, tag, aad=b""):
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + \
        struct.pack("<QQ", len(aad), len(ciphertext))
    if poly1305_mac(mac_data, otk) != tag:
        return None
    return chacha20_xor(key, 1, nonce, ciphertext)

# RFC 8439 section 2.8.2 test vector -----------------------------------------------------------

RFC8439_KEY   = bytes(range(0x80, 0xa0))
RFC8439_NONCE = bytes.fromhex("070000004041424344454647")
RFC8439_AAD   = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
RFC8439_PT    = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                 b"for the future, sunscreen would be it.")
RFC8439_CT_PREFIX = bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2")
RFC8439_TAG   = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

def self_test():
    ct, tag = aead_encrypt(RFC8439_KEY, RFC8439_NONCE, RFC8439_PT, RFC8439_AAD)
    assert ct[:16] == RFC8439_CT_PREFIX, ct[:16].hex()
    assert tag == RFC8439_TAG, tag.hex()
    assert aead_decrypt(RFC8439_KEY, RFC8439_NONCE, ct, tag, RFC8439_AAD) == RFC8439_PT
    return True

if __name__ == "__main__":
    print("RFC 8439 AEAD reference:", "OK" if self_test() else "FAIL")
