/*
 * pc_rsa.c big-number arithmetic: pc_bn_mod against constructed x = q n + r (random and edge
 * moduli / quotients), then pc_rsa_modexp_sw against square-and-reduce with pc_bn_mod.
 *   gcc -I../core -o test_bn test_bn.c ../core/pc_rsa.c ../core/pc_hash.c ... (run_unit.sh)
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pc_crypto.h"

static uint64_t st = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return (uint32_t)(st >> 16); }

static int fails, checks;

/* r = a * b (al, bl limbs; r has al + bl limbs). */
static void mul(uint32_t *r, const uint32_t *a, int al, const uint32_t *b, int bl) {
    memset(r, 0, (size_t)(al + bl) * 4);
    for (int i = 0; i < al; i++) {
        uint64_t c = 0;
        for (int j = 0; j < bl; j++) { c += (uint64_t)a[i] * b[j] + r[i + j]; r[i + j] = (uint32_t)c; c >>= 32; }
        r[i + bl] = (uint32_t)c;
    }
}

static void add(uint32_t *x, int xl, const uint32_t *r, int k) {
    uint64_t c = 0;
    for (int i = 0; i < xl; i++) { c += (uint64_t)x[i] + (i < k ? r[i] : 0); x[i] = (uint32_t)c; c >>= 32; }
}

static void make_n(uint32_t *n, int k, int kind) {
    for (int i = 0; i < k; i++) n[i] = rnd();
    if (kind == 1) n[k - 1] = 0x80000000u;             /* normalized, smallest top limb */
    else if (kind == 2) n[k - 1] = 0xffffffffu;
    else if (kind == 3) n[k - 1] = 1;                  /* shift by 31 */
    else if (kind == 4) { for (int i = 0; i < k; i++) n[i] = 0xffffffffu; }
    if (!n[k - 1]) n[k - 1] = 1;
    n[0] |= 1;
}

static void check(const char *what, const uint32_t *a, const uint32_t *b, int k) {
    checks++;
    if (memcmp(a, b, (size_t)k * 4)) { fails++; printf("FAIL %s (k %d)\n", what, k); }
}

int main(void) {
    static uint32_t n[128], q[140], r[128], x[270], got[128], y[128], t[260];
    static const int ks[] = { 1, 2, 3, 16, 64, 65, 128 };
    for (unsigned ki = 0; ki < sizeof(ks) / sizeof(ks[0]); ki++) {
        int k = ks[ki];
        for (int trial = 0; trial < 40; trial++) {
            make_n(n, k, trial % 5);
            int ql = 1 + (int)(rnd() % (k + 10 > 130 ? 130 : (unsigned)k + 10));
            if (k + ql > 258) ql = 258 - k;
            for (int i = 0; i < ql; i++) q[i] = rnd();
            if (trial % 7 == 1) for (int i = 0; i < ql; i++) q[i] = 0xffffffffu;
            /* r < n: random below n's top limb, or n - 1, or 0. */
            for (int i = 0; i < k; i++) r[i] = rnd();
            r[k - 1] = n[k - 1] > 1 ? rnd() % n[k - 1] : 0;
            if (trial % 6 == 2) { memcpy(r, n, (size_t)k * 4); r[0] -= 1; }
            if (trial % 6 == 3) memset(r, 0, (size_t)k * 4);
            mul(x, q, ql, n, k);
            add(x, ql + k, r, k);
            pc_bn_mod(got, x, ql + k, n, k);
            check("bn_mod", got, r, k);
        }
    }
    /* Modular exponentiation (RSA sizes). */
    static const int ek[] = { 16, 32, 64, 96, 128 };
    for (unsigned ki = 0; ki < sizeof(ek) / sizeof(ek[0]); ki++) {
        int k = ek[ki];
        for (int trial = 0; trial < 3; trial++) {
            make_n(n, k, trial == 2 ? 2 : 0);
            n[k - 1] |= 0x80000000u;
            for (int i = 0; i < k; i++) x[i] = rnd();
            x[k - 1] &= 0x7fffffffu;                   /* < n */
            uint64_t e = trial == 1 ? 3 : 65537;
            pc_rsa_modexp_sw(n, k, x, e, got);
            memcpy(y, x, (size_t)k * 4);               /* y = x^e by squarings / multiplications */
            for (int b = 62; b >= 0; b--) {
                if (!(e >> (b + 1))) continue;
                mul(t, y, k, y, k); pc_bn_mod(y, t, 2 * k, n, k);
                if (e >> b & 1) { mul(t, y, k, x, k); pc_bn_mod(y, t, 2 * k, n, k); }
            }
            check("modexp", got, y, k);
        }
    }
    printf("bn: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
