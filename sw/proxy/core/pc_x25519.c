/*
 * proxy-core: X25519 (RFC 7748), Montgomery ladder over GF(2^255 - 19).
 * Field elements: 10 signed limbs of alternating 26/25 bits (radix 2^25.5); products are 64-bit
 * (RV32: mul + mulhu). Constant-time ladder (conditional swaps by masking).
 */
#include <string.h>
#include "pc_crypto.h"

typedef int32_t fe[10];
static const int W[10] = {26, 25, 26, 25, 26, 25, 26, 25, 26, 25};

/* t[0..9] (64-bit) -> limbs, carries wrapped around (2^255 = 19). */
static void fe_carry64(fe h, int64_t t[10]) {
    for (int pass = 0; pass < 2; pass++)
        for (int k = 0; k < 10; k++) {
            int64_t c = t[k] >> W[k];
            t[k] -= c * ((int64_t)1 << W[k]);
            if (k < 9) t[k + 1] += c; else t[0] += 19 * c;
        }
    for (int k = 0; k < 10; k++) h[k] = (int32_t)t[k];
}

static void fe_add(fe h, const fe f, const fe g) {
    int64_t t[10];
    for (int i = 0; i < 10; i++) t[i] = (int64_t)f[i] + g[i];
    fe_carry64(h, t);
}

static void fe_sub(fe h, const fe f, const fe g) {
    int64_t t[10];
    for (int i = 0; i < 10; i++) t[i] = (int64_t)f[i] - g[i];
    fe_carry64(h, t);
}

static void fe_mul(fe h, const fe f, const fe g) {
    int64_t t[19] = {0}, r[10];
    int32_t f2[10];
    for (int i = 0; i < 10; i++) f2[i] = (i & 1) ? 2 * f[i] : f[i];      /* odd x odd: x2 */
    for (int i = 0; i < 10; i++)
        for (int j = 0; j < 10; j++)
            t[i + j] += (int64_t)((i & j & 1) ? f2[i] : f[i]) * g[j];
    for (int k = 18; k >= 10; k--) t[k - 10] += 19 * t[k];
    for (int k = 0; k < 10; k++) r[k] = t[k];
    fe_carry64(h, r);
}

static void fe_mul_small(fe h, const fe f, int32_t c) {
    int64_t t[10];
    for (int i = 0; i < 10; i++) t[i] = (int64_t)f[i] * c;
    fe_carry64(h, t);
}

static void fe_frombytes(fe h, const uint8_t s[32]) {
    static const int off[10] = {0, 26, 51, 77, 102, 128, 153, 179, 204, 230};
    for (int i = 0; i < 10; i++) {
        uint64_t v = 0;
        int b = off[i] / 8;
        for (int k = 0; k < 8 && b + k < 32; k++) v |= (uint64_t)s[b + k] << (8 * k);
        v >>= off[i] % 8;
        h[i] = (int32_t)(v & ((1u << W[i]) - 1));
    }
    h[9] &= (1 << 25) - 1;                                  /* Bit 255 ignored. */
}

static void fe_tobytes(uint8_t s[32], const fe f) {
    static const int off[10] = {0, 26, 51, 77, 102, 128, 153, 179, 204, 230};
    int64_t t[10], u[10];
    fe h;
    for (int i = 0; i < 10; i++) t[i] = f[i];
    fe_carry64(h, t);                                       /* 0 <= limbs < 2^w: h < 2^255 + small. */
    for (int i = 0; i < 10; i++) t[i] = h[i];
    for (int pass = 0; pass < 3; pass++)
        for (int k = 0; k < 10; k++) {
            int64_t c = t[k] >> W[k];
            t[k] -= c * ((int64_t)1 << W[k]);
            if (k < 9) t[k + 1] += c; else t[0] += 19 * c;
        }
    /* h mod p: h + 19 >= 2^255 iff h >= p. */
    for (int i = 0; i < 10; i++) u[i] = t[i];
    u[0] += 19;
    for (int k = 0; k < 9; k++) { int64_t c = u[k] >> W[k]; u[k] -= c * ((int64_t)1 << W[k]); u[k + 1] += c; }
    int64_t top = u[9] >> 25;
    u[9] &= (1 << 25) - 1;
    int64_t *r = top ? u : t;
    memset(s, 0, 32);
    for (int i = 0; i < 10; i++) {
        uint64_t v = (uint64_t)r[i] << (off[i] % 8);
        for (int k = 0; k < 5 && off[i] / 8 + k < 32; k++) s[off[i] / 8 + k] |= (uint8_t)(v >> (8 * k));
    }
}

static void fe_cswap(fe f, fe g, int32_t b) {
    int32_t m = -b;
    for (int i = 0; i < 10; i++) { int32_t x = m & (f[i] ^ g[i]); f[i] ^= x; g[i] ^= x; }
}

static void fe_invert(fe out, const fe z) {          /* z^(p-2) = z^(2^255 - 21) */
    fe t0, t1, t2, t3;
    int i;
    fe_mul(t0, z, z);                                 /* 2 */
    fe_mul(t1, t0, t0); fe_mul(t1, t1, t1);           /* 8 */
    fe_mul(t1, z, t1);                                /* 9 */
    fe_mul(t0, t0, t1);                               /* 11 */
    fe_mul(t2, t0, t0);                               /* 22 */
    fe_mul(t1, t1, t2);                               /* 2^5 - 1 */
    fe_mul(t2, t1, t1); for (i = 1; i < 5; i++) fe_mul(t2, t2, t2);
    fe_mul(t1, t2, t1);                               /* 2^10 - 1 */
    fe_mul(t2, t1, t1); for (i = 1; i < 10; i++) fe_mul(t2, t2, t2);
    fe_mul(t2, t2, t1);                               /* 2^20 - 1 */
    fe_mul(t3, t2, t2); for (i = 1; i < 20; i++) fe_mul(t3, t3, t3);
    fe_mul(t2, t3, t2);                               /* 2^40 - 1 */
    fe_mul(t2, t2, t2); for (i = 1; i < 10; i++) fe_mul(t2, t2, t2);
    fe_mul(t1, t2, t1);                               /* 2^50 - 1 */
    fe_mul(t2, t1, t1); for (i = 1; i < 50; i++) fe_mul(t2, t2, t2);
    fe_mul(t2, t2, t1);                               /* 2^100 - 1 */
    fe_mul(t3, t2, t2); for (i = 1; i < 100; i++) fe_mul(t3, t3, t3);
    fe_mul(t2, t3, t2);                               /* 2^200 - 1 */
    fe_mul(t2, t2, t2); for (i = 1; i < 50; i++) fe_mul(t2, t2, t2);
    fe_mul(t1, t2, t1);                               /* 2^250 - 1 */
    fe_mul(t1, t1, t1); for (i = 1; i < 5; i++) fe_mul(t1, t1, t1);   /* 2^255 - 2^5 */
    fe_mul(out, t1, t0);                              /* 2^255 - 21 */
}

int (*pc_x25519_hw)(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int (*pc_x25519_start)(const uint8_t scalar[32], const uint8_t point[32]);
int (*pc_x25519_poll)(uint8_t out[32]);

void pc_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    if (pc_x25519_hw && pc_x25519_hw(out, scalar, point) == 0) return;
    uint8_t k[32];
    fe x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb, t;
    memcpy(k, scalar, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    fe_frombytes(x1, point);
    memset(x2, 0, sizeof(fe)); x2[0] = 1;
    memset(z2, 0, sizeof(fe));
    memcpy(x3, x1, sizeof(fe));
    memset(z3, 0, sizeof(fe)); z3[0] = 1;
    int32_t swap = 0;
    for (int pos = 254; pos >= 0; pos--) {
        int32_t bit = (k[pos / 8] >> (pos & 7)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
        swap = bit;
        fe_add(a, x2, z2); fe_mul(aa, a, a);
        fe_sub(b, x2, z2); fe_mul(bb, b, b);
        fe_sub(e, aa, bb);
        fe_add(c, x3, z3); fe_sub(d, x3, z3);
        fe_mul(da, d, a);  fe_mul(cb, c, b);
        fe_add(t, da, cb); fe_mul(x3, t, t);
        fe_sub(t, da, cb); fe_mul(t, t, t); fe_mul(z3, x1, t);
        fe_mul(x2, aa, bb);
        fe_mul_small(t, e, 121665); fe_add(t, aa, t); fe_mul(z2, e, t);
    }
    fe_cswap(x2, x3, swap); fe_cswap(z2, z3, swap);
    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);
}

void pc_x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    static const uint8_t nine[32] = {9};
    pc_x25519(out, scalar, nine);
}
