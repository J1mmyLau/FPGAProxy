/*
 * proxy-core: portable crypto primitives. Straightforward C99 written for 32-bit targets
 * (RV32IMAC): 26-bit limb Poly1305 (64-bit products), word-wise ChaCha20.
 */
#include <string.h>
#include "pc_crypto.h"

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

static uint32_t ld32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void st32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t ld32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void st32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

/* ChaCha20 ------------------------------------------------------------------------------------- */

#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);

static void chacha20_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3], x4 = in[4], x5 = in[5], x6 = in[6],
             x7 = in[7], x8 = in[8], x9 = in[9], x10 = in[10], x11 = in[11], x12 = in[12],
             x13 = in[13], x14 = in[14], x15 = in[15];
    for (int i = 0; i < 10; i++) {
        QR(x0, x4, x8,  x12) QR(x1, x5, x9,  x13) QR(x2, x6, x10, x14) QR(x3, x7, x11, x15)
        QR(x0, x5, x10, x15) QR(x1, x6, x11, x12) QR(x2, x7, x8,  x13) QR(x3, x4, x9,  x14)
    }
    st32le(out +  0, x0  + in[0]);  st32le(out +  4, x1  + in[1]);
    st32le(out +  8, x2  + in[2]);  st32le(out + 12, x3  + in[3]);
    st32le(out + 16, x4  + in[4]);  st32le(out + 20, x5  + in[5]);
    st32le(out + 24, x6  + in[6]);  st32le(out + 28, x7  + in[7]);
    st32le(out + 32, x8  + in[8]);  st32le(out + 36, x9  + in[9]);
    st32le(out + 40, x10 + in[10]); st32le(out + 44, x11 + in[11]);
    st32le(out + 48, x12 + in[12]); st32le(out + 52, x13 + in[13]);
    st32le(out + 56, x14 + in[14]); st32le(out + 60, x15 + in[15]);
}

void pc_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint32_t st[16];
    uint8_t ks[64];
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) st[4 + i] = ld32le(key + 4 * i);
    st[12] = counter;
    for (int i = 0; i < 3; i++) st[13 + i] = ld32le(nonce + 4 * i);
    while (len > 0) {
        size_t n = len < 64 ? len : 64;
        chacha20_block(st, ks);
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
        st[12]++;
        in += n; out += n; len -= n;
    }
}

/* HChaCha20 (XChaCha20 subkey): 20 rounds over constants | key | nonce16, words 0-3 and 12-15. */
void pc_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]) {
    uint32_t x[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; i++) x[4 + i] = ld32le(key + 4 * i);
    for (int i = 0; i < 4; i++) x[12 + i] = ld32le(nonce + 4 * i);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]) QR(x[1], x[5], x[9],  x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8],  x[13]) QR(x[3], x[4], x[9],  x[14])
    }
    for (int i = 0; i < 4; i++) { st32le(out + 4 * i, x[i]); st32le(out + 16 + 4 * i, x[12 + i]); }
}

/* Poly1305 (26-bit limbs) ---------------------------------------------------------------------- */

void pc_poly1305_init(pc_poly1305_t *st, const uint8_t key[32]) {
    st->r[0] = (ld32le(key +  0)     ) & 0x3ffffff;
    st->r[1] = (ld32le(key +  3) >> 2) & 0x3ffff03;
    st->r[2] = (ld32le(key +  6) >> 4) & 0x3ffc0ff;
    st->r[3] = (ld32le(key +  9) >> 6) & 0x3f03fff;
    st->r[4] = (ld32le(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; i++) st->h[i] = 0;
    for (int i = 0; i < 4; i++) st->pad[i] = ld32le(key + 16 + 4 * i);
    st->leftover = 0;
}

static void poly1305_blocks(pc_poly1305_t *st, const uint8_t *m, size_t bytes, uint32_t hibit) {
    const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    while (bytes >= 16) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;
        h0 += (ld32le(m +  0)     ) & 0x3ffffff;
        h1 += (ld32le(m +  3) >> 2) & 0x3ffffff;
        h2 += (ld32le(m +  6) >> 4) & 0x3ffffff;
        h3 += (ld32le(m +  9) >> 6) & 0x3ffffff;
        h4 += (ld32le(m + 12) >> 8) | hibit;
        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;
        m += 16; bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

void pc_poly1305_update(pc_poly1305_t *st, const uint8_t *m, size_t len) {
    if (st->leftover) {
        size_t want = 16 - st->leftover;
        if (want > len) want = len;
        memcpy(st->buf + st->leftover, m, want);
        st->leftover += want; m += want; len -= want;
        if (st->leftover < 16) return;
        poly1305_blocks(st, st->buf, 16, 1u << 24);
        st->leftover = 0;
    }
    if (len >= 16) {
        size_t full = len & ~(size_t)15;
        poly1305_blocks(st, m, full, 1u << 24);
        m += full; len -= full;
    }
    if (len) {
        memcpy(st->buf, m, len);
        st->leftover = len;
    }
}

void pc_poly1305_final(pc_poly1305_t *st, uint8_t mac[16]) {
    uint32_t h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
    uint64_t f;
    if (st->leftover) {
        size_t i = st->leftover;
        st->buf[i++] = 1;
        for (; i < 16; i++) st->buf[i] = 0;
        poly1305_blocks(st, st->buf, 16, 0);
    }
    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);
    mask = (g4 >> 31) - 1;          /* All ones when h >= p. */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    h0 = (h0      ) | (h1 << 26);
    h1 = (h1 >>  6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 <<  8);
    f = (uint64_t)h0 + st->pad[0];             h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;
    st32le(mac + 0, h0); st32le(mac + 4, h1); st32le(mac + 8, h2); st32le(mac + 12, h3);
    memset(st, 0, sizeof(*st));
}

/* ChaCha20-Poly1305 ---------------------------------------------------------------------------- */

static const uint8_t zeros16[16];

static void chachapoly_mac(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad,
                           size_t adlen, const uint8_t *ct, size_t len, uint8_t tag[16]) {
    uint8_t otk[64] = {0}, lens[16];
    pc_poly1305_t st;
    pc_chacha20_xor(key, 0, nonce, otk, otk, 64);
    pc_poly1305_init(&st, otk);
    pc_poly1305_update(&st, ad, adlen);
    if (adlen & 15) pc_poly1305_update(&st, zeros16, 16 - (adlen & 15));
    pc_poly1305_update(&st, ct, len);
    if (len & 15) pc_poly1305_update(&st, zeros16, 16 - (len & 15));
    st32le(lens + 0, (uint32_t)adlen); st32le(lens + 4, 0);
    st32le(lens + 8, (uint32_t)len);   st32le(lens + 12, 0);
    pc_poly1305_update(&st, lens, 16);
    pc_poly1305_final(&st, tag);
    memset(otk, 0, sizeof(otk));
}

void pc_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                        uint8_t *out, uint8_t tag[16]) {
    pc_chacha20_xor(key, 1, nonce, in, out, len);
    chachapoly_mac(key, nonce, ad, adlen, out, len, tag);
}

int pc_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                       const uint8_t tag[16], uint8_t *out) {
    uint8_t calc[16];
    chachapoly_mac(key, nonce, ad, adlen, in, len, calc);
    if (pc_memneq(calc, tag, 16)) return -1;
    pc_chacha20_xor(key, 1, nonce, in, out, len);
    return 0;
}

int pc_memneq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d != 0;
}

/* MD5 ------------------------------------------------------------------------------------------ */

static const uint32_t md5_k[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};
static const uint8_t md5_s[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

static void md5_block(uint32_t h[4], const uint8_t *p) {
    uint32_t w[16], a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 16; i++) w[i] = ld32le(p + 4 * i);
    for (int i = 0; i < 64; i++) {
        uint32_t f; int g;
        if (i < 16)      { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d;          g = (3 * i + 5) & 15; }
        else             { f = c ^ (b | ~d);       g = (7 * i) & 15; }
        f += a + md5_k[i] + w[g];
        a = d; d = c; c = b;
        b += ROTL32(f, md5_s[i]);
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
}

void pc_md5(const uint8_t *m, size_t len, uint8_t out[16]) {
    uint32_t h[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    uint8_t blk[64];
    size_t n = len;
    while (n >= 64) { md5_block(h, m); m += 64; n -= 64; }
    memset(blk, 0, 64);
    memcpy(blk, m, n);
    blk[n] = 0x80;
    if (n >= 56) { md5_block(h, blk); memset(blk, 0, 64); }
    st32le(blk + 56, (uint32_t)(len << 3)); st32le(blk + 60, (uint32_t)((uint64_t)len >> 29));
    md5_block(h, blk);
    for (int i = 0; i < 4; i++) st32le(out + 4 * i, h[i]);
}

/* SHA-1 / HMAC / HKDF -------------------------------------------------------------------------- */

/* One round; w: this round's schedule word. */
#define SHA1_R(f, k) do { uint32_t t_ = ROTL32(a, 5) + (f) + e + (k) + w; \
                          e = d; d = c; c = ROTL32(b, 30); b = a; a = t_; } while (0)
/* Schedule word i >= 16, in a 16-word ring. */
#define SHA1_W(i) (w = W[(i) & 15] = ROTL32(W[((i) - 3) & 15] ^ W[((i) - 8) & 15] ^ \
                                            W[((i) - 14) & 15] ^ W[(i) & 15], 1))

/* Four loops of 20 rounds without branches on the round number. */
static void sha1_block(uint32_t h[5], const uint8_t *p) {
    uint32_t W[16], w, a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    int i;
    for (i = 0; i < 16; i++) { w = W[i] = ld32be(p + 4 * i); SHA1_R(d ^ (b & (c ^ d)), 0x5a827999); }
    for (; i < 20; i++) { SHA1_W(i); SHA1_R(d ^ (b & (c ^ d)), 0x5a827999); }
    for (; i < 40; i++) { SHA1_W(i); SHA1_R(b ^ c ^ d, 0x6ed9eba1); }
    for (; i < 60; i++) { SHA1_W(i); SHA1_R((b & c) | (d & (b | c)), 0x8f1bbcdc); }
    for (; i < 80; i++) { SHA1_W(i); SHA1_R(b ^ c ^ d, 0xca62c1d6); }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void pc_sha1_init(pc_sha1_t *c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476;
    c->h[4] = 0xc3d2e1f0; c->len = 0; c->n = 0;
}

void pc_sha1_update(pc_sha1_t *c, const uint8_t *m, size_t len) {
    c->len += len;
    while (len > 0) {
        size_t k = 64 - c->n;
        if (k > len) k = len;
        memcpy(c->buf + c->n, m, k);
        c->n += k; m += k; len -= k;
        if (c->n == 64) { sha1_block(c->h, c->buf); c->n = 0; }
    }
}

void pc_sha1_final(pc_sha1_t *c, uint8_t out[20]) {
    uint64_t bits = c->len << 3;
    c->buf[c->n++] = 0x80;                          /* Padding in place (not byte by byte). */
    if (c->n > 56) { memset(c->buf + c->n, 0, 64 - c->n); sha1_block(c->h, c->buf); c->n = 0; }
    memset(c->buf + c->n, 0, 56 - c->n);
    st32be(c->buf + 56, (uint32_t)(bits >> 32)); st32be(c->buf + 60, (uint32_t)bits);
    sha1_block(c->h, c->buf);
    c->n = 0;
    for (int i = 0; i < 5; i++) st32be(out + 4 * i, c->h[i]);
}

void pc_sha1(const uint8_t *m, size_t len, uint8_t out[20]) {
    pc_sha1_t c;
    pc_sha1_init(&c); pc_sha1_update(&c, m, len); pc_sha1_final(&c, out);
}

void pc_hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *m, size_t len, uint8_t out[20]) {
    uint8_t k[64] = {0}, ipad[64], opad[64], ih[20];
    pc_sha1_t c;
    if (klen > 64) pc_sha1(key, klen, k); else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    pc_sha1_init(&c); pc_sha1_update(&c, ipad, 64); pc_sha1_update(&c, m, len); pc_sha1_final(&c, ih);
    pc_sha1_init(&c); pc_sha1_update(&c, opad, 64); pc_sha1_update(&c, ih, 20); pc_sha1_final(&c, out);
}

void pc_hkdf_sha1(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen,
                  const uint8_t *info, size_t infolen, uint8_t *okm, size_t olen) {
    uint8_t prk[20], t[20], msg[20 + 64 + 1];
    size_t tlen = 0, done = 0;
    pc_hmac_sha1(salt, slen, ikm, ilen, prk);
    for (uint8_t i = 1; done < olen; i++) {
        size_t mlen = 0;
        memcpy(msg, t, tlen); mlen += tlen;
        memcpy(msg + mlen, info, infolen); mlen += infolen;   /* infolen <= 64 */
        msg[mlen++] = i;
        pc_hmac_sha1(prk, 20, msg, mlen, t);
        tlen = 20;
        size_t k = olen - done < 20 ? olen - done : 20;
        memcpy(okm + done, t, k);
        done += k;
    }
}

void pc_evp_bytes_to_key(const char *password, uint8_t *key, size_t klen) {
    uint8_t d[16], buf[16 + 256];
    size_t plen = strlen(password), done = 0, dlen = 0;
    if (plen > 256) plen = 256;
    while (done < klen) {
        memcpy(buf, d, dlen);
        memcpy(buf + dlen, password, plen);
        pc_md5(buf, dlen + plen, d);
        dlen = 16;
        size_t k = klen - done < 16 ? klen - done : 16;
        memcpy(key + done, d, k);
        done += k;
    }
}
