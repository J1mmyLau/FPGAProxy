/*
 * proxy-core: hashes and small helpers for the newer protocols (C99, 32-bit friendly).
 *   SHA-256 / HMAC-SHA256 / HKDF-SHA256, SHA-512 / HMAC-SHA512, BLAKE3 (single chunk: key
 *   derivation), SHAKE128,
 *   CRC-32, FNV-1a, base64, UUID parsing.
 */
#include <string.h>
#include "pc_crypto.h"

#define ROTR32(v, n) (((v) >> (n)) | ((v) << (32 - (n))))

static uint32_t ld32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void st32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t ld32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void st32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* SHA-256 -------------------------------------------------------------------------------------- */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
static const uint32_t IV256[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

void (*pc_sha256_block_hw)(uint32_t h[8], const uint8_t block[64]);

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    if (pc_sha256_block_hw) { pc_sha256_block_hw(h, p); return; }
    uint32_t w[64], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 16; i++) w[i] = ld32be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i-15], 7) ^ ROTR32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROTR32(w[i-2], 17) ^ ROTR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void pc_sha256_init(pc_sha256_t *c) { memcpy(c->h, IV256, 32); c->len = 0; c->n = 0; }

/* SHA-224: SHA-256 with its own IV, the first 28 bytes of pc_sha256_final(). */
void pc_sha224_init(pc_sha256_t *c) {
    static const uint32_t IV224[8] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                       0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
    memcpy(c->h, IV224, 32); c->len = 0; c->n = 0;
}

void pc_sha256_update(pc_sha256_t *c, const uint8_t *m, size_t len) {
    c->len += len;
    while (len) {
        if (!c->n && len >= 64) { sha256_block(c->h, m); m += 64; len -= 64; continue; }
        size_t k = 64 - c->n < len ? 64 - c->n : len;
        memcpy(c->buf + c->n, m, k); c->n += k; m += k; len -= k;
        if (c->n == 64) { sha256_block(c->h, c->buf); c->n = 0; }
    }
}

void pc_sha256_final(pc_sha256_t *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    c->buf[c->n++] = 0x80;                          /* Padding in place (not byte by byte). */
    if (c->n > 56) { memset(c->buf + c->n, 0, 64 - c->n); sha256_block(c->h, c->buf); c->n = 0; }
    memset(c->buf + c->n, 0, 56 - c->n);
    for (int i = 0; i < 8; i++) c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_block(c->h, c->buf);
    c->n = 0;
    for (int i = 0; i < 8; i++) st32be(out + 4 * i, c->h[i]);
}

void pc_sha256(const uint8_t *m, size_t len, uint8_t out[32]) {
    pc_sha256_t c; pc_sha256_init(&c); pc_sha256_update(&c, m, len); pc_sha256_final(&c, out);
}

void pc_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[32]) {
    uint8_t k[64] = {0}, pad[64], inner[32];
    pc_sha256_t c;
    if (klen > 64) pc_sha256(key, klen, k); else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    pc_sha256_init(&c); pc_sha256_update(&c, pad, 64); pc_sha256_update(&c, m, len); pc_sha256_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    pc_sha256_init(&c); pc_sha256_update(&c, pad, 64); pc_sha256_update(&c, inner, 32); pc_sha256_final(&c, out);
}

void pc_hkdf_sha256(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                    const uint8_t *info, size_t infolen, uint8_t *okm, size_t olen) {
    uint8_t prk[32], t[32 + 255 + 1], blk[32];
    size_t tl = 0, done = 0;
    pc_hmac_sha256(salt, slen, ikm, ilen, prk);
    for (uint8_t i = 1; done < olen; i++) {
        memcpy(t + tl, info, infolen);       /* T(i) = HMAC(PRK, T(i-1) | info | i) */
        t[tl + infolen] = i;
        pc_hmac_sha256(prk, 32, t, tl + infolen + 1, blk);
        size_t k = olen - done < 32 ? olen - done : 32;
        memcpy(okm + done, blk, k); done += k;
        memcpy(t, blk, 32); tl = 32;
    }
}

/* SHA-512 / HMAC-SHA512 (REALITY certificate check) ------------------------------------------- */

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};
static const uint64_t IV512[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
};
#define ROTR64(v, n) (((v) >> (n)) | ((v) << (64 - (n))))

static void sha512_block(uint64_t h[8], const uint8_t *p) {
    uint64_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 16; i++) w[i] = (uint64_t)ld32be(p + 8 * i) << 32 | ld32be(p + 8 * i + 4);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROTR64(w[i-15], 1) ^ ROTR64(w[i-15], 8) ^ (w[i-15] >> 7);
        uint64_t s1 = ROTR64(w[i-2], 19) ^ ROTR64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 80; i++) {
        uint64_t t1 = k + (ROTR64(e, 14) ^ ROTR64(e, 18) ^ ROTR64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        uint64_t t2 = (ROTR64(a, 28) ^ ROTR64(a, 34) ^ ROTR64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void pc_sha512_init(pc_sha512_t *c) { memcpy(c->h, IV512, 64); c->len = 0; c->n = 0; }
static const uint64_t IV384[8] = {
    0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
    0x67332667ffc00b31ull, 0x8eb44a8768581511ull, 0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull,
};
void pc_sha384_init(pc_sha512_t *c) { memcpy(c->h, IV384, 64); c->len = 0; c->n = 0; }

void pc_sha512_update(pc_sha512_t *c, const uint8_t *m, size_t len) {
    c->len += len;
    while (len) {
        if (!c->n && len >= 128) { sha512_block(c->h, m); m += 128; len -= 128; continue; }
        size_t k = 128 - c->n < len ? 128 - c->n : len;
        memcpy(c->buf + c->n, m, k); c->n += k; m += k; len -= k;
        if (c->n == 128) { sha512_block(c->h, c->buf); c->n = 0; }
    }
}

void pc_sha512_final(pc_sha512_t *c, uint8_t out[64]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, l[16] = {0};
    pc_sha512_update(c, &pad, 1);
    while (c->n != 112) pc_sha512_update(c, &z, 1);
    for (int i = 0; i < 8; i++) l[8 + i] = (uint8_t)(bits >> (56 - 8 * i));
    pc_sha512_update(c, l, 16);
    for (int i = 0; i < 8; i++) { st32be(out + 8 * i, (uint32_t)(c->h[i] >> 32)); st32be(out + 8 * i + 4, (uint32_t)c->h[i]); }
}

void pc_hmac_sha512(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[64]) {
    uint8_t k[128] = {0}, pad[128], inner[64];
    pc_sha512_t c;
    if (klen > 128) { pc_sha512_init(&c); pc_sha512_update(&c, key, klen); pc_sha512_final(&c, k); }
    else memcpy(k, key, klen);
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x36;
    pc_sha512_init(&c); pc_sha512_update(&c, pad, 128); pc_sha512_update(&c, m, len); pc_sha512_final(&c, inner);
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x5c;
    pc_sha512_init(&c); pc_sha512_update(&c, pad, 128); pc_sha512_update(&c, inner, 64); pc_sha512_final(&c, out);
}

/* BLAKE3 (inputs up to one 1 KB chunk, outputs up to 32 bytes: all key derivation needs) -------- */

enum { B3_CHUNK_START = 1, B3_CHUNK_END = 2, B3_ROOT = 8, B3_DERIVE_CTX = 32, B3_DERIVE_MAT = 64 };
static const uint8_t B3_PERM[16] = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};

#define B3G(a, b, c, d, x, y) \
    s[a] += s[b] + (x); s[d] = ROTR32(s[d] ^ s[a], 16); s[c] += s[d]; s[b] = ROTR32(s[b] ^ s[c], 12); \
    s[a] += s[b] + (y); s[d] = ROTR32(s[d] ^ s[a], 8);  s[c] += s[d]; s[b] = ROTR32(s[b] ^ s[c], 7);

static void b3_compress(uint32_t cv[8], const uint8_t block[64], uint32_t blen, uint32_t flags) {
    uint32_t s[16], m[16], t[16];
    for (int i = 0; i < 16; i++) m[i] = ld32le(block + 4 * i);
    memcpy(s, cv, 32); memcpy(s + 8, IV256, 16);
    s[12] = 0; s[13] = 0; s[14] = blen; s[15] = flags;          /* Chunk counter 0. */
    for (int r = 0; r < 7; r++) {
        B3G(0, 4, 8, 12, m[0], m[1])   B3G(1, 5, 9, 13, m[2], m[3])
        B3G(2, 6, 10, 14, m[4], m[5])  B3G(3, 7, 11, 15, m[6], m[7])
        B3G(0, 5, 10, 15, m[8], m[9])  B3G(1, 6, 11, 12, m[10], m[11])
        B3G(2, 7, 8, 13, m[12], m[13]) B3G(3, 4, 9, 14, m[14], m[15])
        for (int i = 0; i < 16; i++) t[i] = m[B3_PERM[i]];
        memcpy(m, t, 64);
    }
    for (int i = 0; i < 8; i++) cv[i] = s[i] ^ s[i + 8];
}

/* Hash `len` <= 1024 bytes with key words `key` and mode flags; out <= 32 bytes. */
static void b3_hash(const uint32_t key[8], uint32_t mode, const uint8_t *in, size_t len,
                    uint8_t *out, size_t olen) {
    uint32_t cv[8];
    uint8_t block[64];
    memcpy(cv, key, 32);
    size_t off = 0;
    do {
        size_t n = len - off > 64 ? 64 : len - off;
        uint32_t flags = mode | (off == 0 ? B3_CHUNK_START : 0);
        memset(block, 0, 64); if (n) memcpy(block, in + off, n);
        off += n;
        if (off == len) flags |= B3_CHUNK_END | B3_ROOT;
        b3_compress(cv, block, (uint32_t)n, flags);
    } while (off < len);
    uint8_t full[32];
    for (int i = 0; i < 8; i++) st32le(full + 4 * i, cv[i]);
    memcpy(out, full, olen);
}

void pc_blake3(const uint8_t *in, size_t len, uint8_t out[32]) {
    b3_hash(IV256, 0, in, len, out, 32);
}

void pc_blake3_derive_key(const char *context, const uint8_t *material, size_t mlen,
                          uint8_t *out, size_t olen) {
    uint8_t ck[32];
    uint32_t key[8];
    b3_hash(IV256, B3_DERIVE_CTX, (const uint8_t *)context, strlen(context), ck, 32);
    for (int i = 0; i < 8; i++) key[i] = ld32le(ck + 4 * i);
    b3_hash(key, B3_DERIVE_MAT, material, mlen, out, olen);
}

/* SHAKE128 ------------------------------------------------------------------------------------- */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
    0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};
static const uint8_t KECCAK_ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t KECCAK_PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
#define ROTL64(v, n) (((v) << (n)) | ((v) >> (64 - (n))))

static void keccakf(uint64_t st[25]) {
    uint64_t bc[5], t;
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = KECCAK_PILN[i];
            bc[0] = st[j]; st[j] = ROTL64(t, KECCAK_ROTC[i]); t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= KECCAK_RC[r];
    }
}

#define SHAKE128_RATE 168

static void keccak_xor_byte(uint64_t st[25], size_t i, uint8_t b) { st[i / 8] ^= (uint64_t)b << (8 * (i % 8)); }

void pc_shake128_init(pc_shake128_t *s, const uint8_t *seed, size_t len) {
    memset(s->st, 0, sizeof(s->st));
    size_t i = 0;
    while (len) {                      /* Absorb (seeds are short: usually < one block). */
        keccak_xor_byte(s->st, i++, *seed++); len--;
        if (i == SHAKE128_RATE) { keccakf(s->st); i = 0; }
    }
    keccak_xor_byte(s->st, i, 0x1f);
    keccak_xor_byte(s->st, SHAKE128_RATE - 1, 0x80);
    keccakf(s->st);
    s->pos = 0;
}

void pc_shake128_read(pc_shake128_t *s, uint8_t *out, size_t len) {
    while (len--) {
        if (s->pos == SHAKE128_RATE) { keccakf(s->st); s->pos = 0; }
        *out++ = (uint8_t)(s->st[s->pos / 8] >> (8 * (s->pos % 8)));
        s->pos++;
    }
}

/* CRC-32 (IEEE), FNV-1a ------------------------------------------------------------------------ */

uint32_t pc_crc32(const uint8_t *p, size_t len) {
    uint32_t c = 0xffffffffu;
    while (len--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}

uint32_t pc_fnv1a32(const uint8_t *p, size_t len) {
    uint32_t h = 0x811c9dc5u;
    while (len--) { h ^= *p++; h *= 0x01000193u; }
    return h;
}

/* Base64 / UUID -------------------------------------------------------------------------------- */

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t pc_base64_encode(const uint8_t *in, size_t len, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < len ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < len ? in[i + 2] : 0);
        out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63];
        out[o++] = i + 1 < len ? B64[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < len ? B64[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

/* Standard or URL-safe alphabet, padding optional. Returns the length or -1. */
long pc_base64_decode(const char *in, uint8_t *out, size_t cap) {
    uint32_t acc = 0; int bits = 0; size_t o = 0;
    for (; *in && *in != '='; in++) {
        int v;
        char ch = *in;
        if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
        else if (ch == '+' || ch == '-') v = 62;
        else if (ch == '/' || ch == '_') v = 63;
        else return -1;
        acc = acc << 6 | (uint32_t)v; bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    return (long)o;
}

int pc_uuid_parse(const char *s, uint8_t out[16]) {
    int n = 0;
    for (; *s && n < 32; s++) {
        int v;
        if (*s == '-') continue;
        if (*s >= '0' && *s <= '9') v = *s - '0';
        else if (*s >= 'a' && *s <= 'f') v = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') v = *s - 'A' + 10;
        else return -1;
        if (n & 1) out[n / 2] |= (uint8_t)v; else out[n / 2] = (uint8_t)(v << 4);
        n++;
    }
    return (n == 32 && !*s) ? 0 : -1;
}
