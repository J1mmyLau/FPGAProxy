/*
 * proxy-core: AES (encryption only: CTR/GCM need nothing else) and AES-GCM (SP 800-38D, 96-bit
 * nonces). One 1 KB T-table built at first use, GHASH with Shoup's 4-bit tables. Software
 * fallback for the FPGA engine; also used for short protocol headers (VMess).
 */
#include <string.h>
#include "pc_crypto.h"

static uint8_t  sbox[256];
static uint32_t te[256];            /* te[x] = (2s, s, s, 3s) big-endian, s = sbox[x]. */
static int      tables_ready;

#define ROTL8(x, n) ((uint8_t)(((x) << (n)) | ((x) >> (8 - (n)))))
#define ROTR32(v, n) (((v) >> (n)) | ((v) << (32 - (n))))

static void aes_tables(void) {
    uint8_t p = 1, q = 1;
    do {                                       /* p walks the field by x3, q by x3^-1. */
        p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1b : 0));
        q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
        if (q & 0x80) q ^= 0x09;
        sbox[p] = (uint8_t)(q ^ ROTL8(q, 1) ^ ROTL8(q, 2) ^ ROTL8(q, 3) ^ ROTL8(q, 4) ^ 0x63);
    } while (p != 1);
    sbox[0] = 0x63;
    for (int i = 0; i < 256; i++) {
        uint32_t s = sbox[i], s2 = (s << 1) ^ ((s & 0x80) ? 0x11b : 0);
        te[i] = (s2 << 24) | (s << 16) | (s << 8) | (s2 ^ s);
    }
    tables_ready = 1;
}

static uint32_t ld32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void st32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint32_t subword(uint32_t w) {
    return ((uint32_t)sbox[w >> 24] << 24) | ((uint32_t)sbox[(w >> 16) & 255] << 16) |
           ((uint32_t)sbox[(w >> 8) & 255] << 8) | sbox[w & 255];
}

int pc_aes_init(pc_aes_t *a, const uint8_t *key, size_t klen) {
    if (!tables_ready) aes_tables();
    int nk = (int)(klen / 4);
    if (klen != 16 && klen != 24 && klen != 32) return -1;
    a->nr = nk + 6;
    uint32_t *w = a->rk, rcon = 0x01;
    for (int i = 0; i < nk; i++) w[i] = ld32be(key + 4 * i);
    for (int i = nk; i < 4 * (a->nr + 1); i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0) {
            t = subword((t << 8) | (t >> 24)) ^ (rcon << 24);
            rcon = (rcon << 1) ^ ((rcon & 0x80) ? 0x11b : 0);
        } else if (nk > 6 && i % nk == 4) t = subword(t);
        w[i] = w[i - nk] ^ t;
    }
    return 0;
}

void pc_aes_encrypt(const pc_aes_t *a, const uint8_t in[16], uint8_t out[16]) {
    const uint32_t *rk = a->rk;
    uint32_t s0 = ld32be(in) ^ rk[0], s1 = ld32be(in + 4) ^ rk[1];
    uint32_t s2 = ld32be(in + 8) ^ rk[2], s3 = ld32be(in + 12) ^ rk[3];
    for (int r = 1; r < a->nr; r++) {
        rk += 4;
        uint32_t t0 = te[s0 >> 24] ^ ROTR32(te[(s1 >> 16) & 255], 8) ^ ROTR32(te[(s2 >> 8) & 255], 16) ^ ROTR32(te[s3 & 255], 24) ^ rk[0];
        uint32_t t1 = te[s1 >> 24] ^ ROTR32(te[(s2 >> 16) & 255], 8) ^ ROTR32(te[(s3 >> 8) & 255], 16) ^ ROTR32(te[s0 & 255], 24) ^ rk[1];
        uint32_t t2 = te[s2 >> 24] ^ ROTR32(te[(s3 >> 16) & 255], 8) ^ ROTR32(te[(s0 >> 8) & 255], 16) ^ ROTR32(te[s1 & 255], 24) ^ rk[2];
        uint32_t t3 = te[s3 >> 24] ^ ROTR32(te[(s0 >> 16) & 255], 8) ^ ROTR32(te[(s1 >> 8) & 255], 16) ^ ROTR32(te[s2 & 255], 24) ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;
#define FIN(a0, a1, a2, a3) (((uint32_t)sbox[(a0) >> 24] << 24) ^ ((uint32_t)sbox[((a1) >> 16) & 255] << 16) ^ \
                             ((uint32_t)sbox[((a2) >> 8) & 255] << 8) ^ sbox[(a3) & 255])
    st32be(out,      FIN(s0, s1, s2, s3) ^ rk[0]);
    st32be(out + 4,  FIN(s1, s2, s3, s0) ^ rk[1]);
    st32be(out + 8,  FIN(s2, s3, s0, s1) ^ rk[2]);
    st32be(out + 12, FIN(s3, s0, s1, s2) ^ rk[3]);
#undef FIN
}

/* Decryption of single blocks (Shadowsocks 2022 UDP headers): byte-wise inverse cipher. */
static uint8_t inv_sbox[256];
static int inv_ready;

static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }
    return r;
}

void pc_aes_decrypt(const pc_aes_t *a, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    if (!inv_ready) { for (int i = 0; i < 256; i++) inv_sbox[sbox[i]] = (uint8_t)i; inv_ready = 1; }
    memcpy(s, in, 16);
    for (int r = a->nr; ; r--) {
        for (int c = 0; c < 4; c++)                        /* AddRoundKey(r) */
            for (int i = 0; i < 4; i++) s[4 * c + i] ^= (uint8_t)(a->rk[4 * r + c] >> (24 - 8 * i));
        if (r == 0) break;
        if (r != a->nr)                                    /* InvMixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t *m = s + 4 * c, a0 = m[0], a1 = m[1], a2 = m[2], a3 = m[3];
                m[0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                m[1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                m[2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                m[3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
            }
        for (int c = 0; c < 4; c++)                        /* InvShiftRows + InvSubBytes */
            for (int i = 0; i < 4; i++) t[4 * ((c + i) & 3) + i] = inv_sbox[s[4 * c + i]];
        memcpy(s, t, 16);
    }
    memcpy(out, s, 16);
}

/* GCM ------------------------------------------------------------------------------------------ */

static const uint16_t last4[16] = {
    0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
    0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0,
};

typedef struct {
    pc_aes_t aes;
    uint64_t hl[16], hh[16];
} gcm_t;

static void gcm_setup(gcm_t *g, const uint8_t *key, size_t klen) {
    uint8_t h[16] = {0};
    pc_aes_init(&g->aes, key, klen);
    pc_aes_encrypt(&g->aes, h, h);
    uint64_t vh = (uint64_t)ld32be(h) << 32 | ld32be(h + 4);
    uint64_t vl = (uint64_t)ld32be(h + 8) << 32 | ld32be(h + 12);
    g->hl[8] = vl; g->hh[8] = vh;
    g->hl[0] = 0;  g->hh[0] = 0;
    for (int i = 4; i > 0; i >>= 1) {
        uint32_t t = (uint32_t)(vl & 1) * 0xe1000000u;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ ((uint64_t)t << 32);
        g->hl[i] = vl; g->hh[i] = vh;
    }
    for (int i = 2; i <= 8; i *= 2)
        for (int j = 1; j < i; j++) {
            g->hh[i + j] = g->hh[i] ^ g->hh[j];
            g->hl[i + j] = g->hl[i] ^ g->hl[j];
        }
}

/* x = x * H */
static void gcm_mult(const gcm_t *g, uint8_t x[16]) {
    uint8_t lo = x[15] & 15, hi;
    uint64_t zh = g->hh[lo], zl = g->hl[lo];
    for (int i = 15; i >= 0; i--) {
        lo = x[i] & 15; hi = x[i] >> 4;
        if (i != 15) {
            uint8_t rem = (uint8_t)(zl & 15);
            zl = (zh << 60) | (zl >> 4);
            zh = (zh >> 4) ^ ((uint64_t)last4[rem] << 48);
            zh ^= g->hh[lo]; zl ^= g->hl[lo];
        }
        uint8_t rem = (uint8_t)(zl & 15);
        zl = (zh << 60) | (zl >> 4);
        zh = (zh >> 4) ^ ((uint64_t)last4[rem] << 48);
        zh ^= g->hh[hi]; zl ^= g->hl[hi];
    }
    st32be(x, (uint32_t)(zh >> 32)); st32be(x + 4, (uint32_t)zh);
    st32be(x + 8, (uint32_t)(zl >> 32)); st32be(x + 12, (uint32_t)zl);
}

static void ghash(const gcm_t *g, uint8_t y[16], const uint8_t *p, size_t len) {
    while (len) {
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) y[i] ^= p[i];
        gcm_mult(g, y);
        p += n; len -= n;
    }
}

static void gcm_crypt(const gcm_t *g, const uint8_t nonce[12], const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t ctr[16], ks[16];
    uint32_t c = 2;
    memcpy(ctr, nonce, 12);
    while (len) {
        st32be(ctr + 12, c++);
        pc_aes_encrypt(&g->aes, ctr, ks);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
        in += n; out += n; len -= n;
    }
}

static void gcm_tag(const gcm_t *g, const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                    const uint8_t *ct, size_t len, uint8_t tag[16]) {
    uint8_t y[16] = {0}, lens[16], j0[16];
    ghash(g, y, ad, adlen);
    ghash(g, y, ct, len);
    uint64_t ab = (uint64_t)adlen * 8, cb = (uint64_t)len * 8;
    st32be(lens, (uint32_t)(ab >> 32)); st32be(lens + 4, (uint32_t)ab);
    st32be(lens + 8, (uint32_t)(cb >> 32)); st32be(lens + 12, (uint32_t)cb);
    ghash(g, y, lens, 16);
    memcpy(j0, nonce, 12); st32be(j0 + 12, 1);
    pc_aes_encrypt(&g->aes, j0, j0);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ j0[i];
}

/* The key schedule + H tables are cached for the last key (sessions reuse one key per direction). */
static gcm_t   cache;
static uint8_t cache_key[32];
static size_t  cache_klen;

static const gcm_t *gcm_get(const uint8_t *key, size_t klen) {
    if (cache_klen != klen || memcmp(cache_key, key, klen)) {
        gcm_setup(&cache, key, klen);
        memcpy(cache_key, key, klen); cache_klen = klen;
    }
    return &cache;
}

void pc_aes_gcm_seal(const uint8_t *key, size_t klen, const uint8_t nonce[12],
                     const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                     uint8_t *out, uint8_t tag[16]) {
    const gcm_t *g = gcm_get(key, klen);
    gcm_crypt(g, nonce, in, len, out);
    gcm_tag(g, nonce, ad, adlen, out, len, tag);
}

int pc_aes_gcm_open(const uint8_t *key, size_t klen, const uint8_t nonce[12],
                    const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                    const uint8_t tag[16], uint8_t *out) {
    uint8_t calc[16];
    const gcm_t *g = gcm_get(key, klen);
    gcm_tag(g, nonce, ad, adlen, in, len, calc);
    if (pc_memneq(calc, tag, 16)) return -1;
    gcm_crypt(g, nonce, in, len, out);
    return 0;
}
