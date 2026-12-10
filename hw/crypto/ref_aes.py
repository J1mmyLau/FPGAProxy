#
# Reference (pure Python) AES encryption and AES-GCM (SP 800-38D, 96-bit nonces), used to check
# the hardware engine. Slow and simple on purpose.
#

def _xtime(a):
    return ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff

def _gmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a, b = _xtime(a), b >> 1
    return r

def _make_sbox():
    s = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if _gmul(x, y) == 1)
        b = inv
        r = inv
        for i in range(1, 5):
            r ^= ((b << i) | (b >> (8 - i))) & 0xff
        s[x] = r ^ 0x63
    return s

SBOX = _make_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

def expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4*i:4*i+4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4*r:4*r+4], []) for r in range(nr + 1)]

def encrypt_block(key, block):
    rks = expand_key(key)
    s = [a ^ b for a, b in zip(block, rks[0])]
    for r in range(1, len(rks)):
        s = [SBOX[b] for b in s]
        s = [s[(i % 4) + 4 * (((i // 4) + (i % 4)) % 4)] for i in range(16)]      # ShiftRows
        if r != len(rks) - 1:
            t = []
            for c in range(4):
                a = s[4*c:4*c+4]
                t += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                      a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                      _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = t
        s = [a ^ b for a, b in zip(s, rks[r])]
    return bytes(s)

def _gf_mul(x, y):
    R = 0xe1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1: z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z

def ghash(h, data):
    hi, y = int.from_bytes(h, "big"), 0
    for i in range(0, len(data), 16):
        blk = data[i:i+16].ljust(16, b"\0")
        y = _gf_mul(y ^ int.from_bytes(blk, "big"), hi)
    return y

def gcm_encrypt(key, nonce, pt, aad=b""):
    h = encrypt_block(key, bytes(16))
    ct = bytearray()
    for i in range(0, len(pt), 16):
        ks = encrypt_block(key, nonce + (2 + i // 16).to_bytes(4, "big"))
        ct += bytes(a ^ b for a, b in zip(pt[i:i+16], ks))
    pad = lambda b: b + bytes(-len(b) % 16)
    s = ghash(h, pad(aad) + pad(bytes(ct)) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    tag = (s ^ int.from_bytes(encrypt_block(key, nonce + b"\0\0\0\1"), "big")).to_bytes(16, "big")
    return bytes(ct), tag

if __name__ == "__main__":
    k = bytes(range(32))
    assert encrypt_block(k[:16], bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert encrypt_block(k, bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "8ea2b7ca516745bfeafc49904b496089"
    pt = bytes((i * 7 + 3) & 255 for i in range(77))
    n = bytes(range(100, 112))
    ct, tag = gcm_encrypt(k[:16], n, pt, b"vmess-aad-xyz")
    assert (ct + tag).hex() == "19685fbdc42495cea07c1e40d1944e8043f2f9771d3f40fe5fdd08577b3c222f5916a3dc741e2a85917a0e76babc014b88c77c1bf2703cac481c98fd6b30d0dca750c3d573517f7edca537c225b7d6d5cc7189bccc0753983d104b6a80"
    ct, tag = gcm_encrypt(k, n, pt, b"vmess-aad-xyz")
    assert (ct + tag).hex() == "4b11cf7e66cf7baa052016b88d3b0f9131b8878204fa6ed60c6315883c6d70947703b138b3149610e6d1510fca7c8f834801f98f4f3c3cac71633576482f1036cb460ad609add6f1706de45306dbbbf9d69e785886dc51314d44e1bd35"
    print("ref_aes: FIPS-197 and GCM vectors OK")
