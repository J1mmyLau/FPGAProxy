/* RSA engine driver (hw/crypto/rsa.py): x^e mod n for the RSA verifications (pc_rsa_hw) runs on the
 * engine once the boot self-test (against the software) passed.
 *
 * The engine multiplies in Montgomery form modulo n~ = n' n (n' = -n^-1 mod 2^17) with s limbs of
 * 17 bits (R = 2^(17 s) > 4 n~, s a multiple of its elements): slot 7 = n~, slot 0 = 2 R mod n,
 * slot 1 = x, slot 2 = 1; EXP(slot 0, 17 s) = R^2 (mod n), MUL(slot 3 = x R), EXP(slot 3, e),
 * MUL(slot 6 = . * 1) = x^e (mod n), < n~ + 1: reduced mod n here. R^2 of the last moduli is kept
 * (the server's key signs every handshake's CertificateVerify): 19 multiplications instead of 31.
 * While it runs (~0.2-0.35 ms for a 2048-bit modulus, ~0.6 ms for 4096 bits) received frames are
 * staged as during the AEAD commands. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <generated/csr.h>
#include <generated/soc.h>

#include "pc_aead.h"
#include "pc_crypto.h"
#include "router.h"

uint32_t pc_cycles(void);

int rsa_hw_us, rsa_sw_us, rsa_hw_bits;   /* Boot measurement (0: not run). */
uint32_t rsa_hw_ops, rsa_r2_hits;         /* Public operations on the engine; R^2 cached. */

#ifdef CSR_RSA_BASE

#define LW   17
#define LM   ((1u << LW) - 1)
#define SMAX 256
enum { MUL = 0, EXP = 1 };

static int npe;

/* x (k 32-bit limbs) -> s limbs of 17 bits at slot (the address increments on each write). */
static void put_num(int slot, const uint32_t *x, int k, int s) {
    uint64_t acc = 0;
    int nb = 0, i = 0;
    rsa_adr_write((uint32_t)slot * SMAX);
    for (int j = 0; j < s; j++) {
        while (nb < LW) { acc |= (uint64_t)(i < k ? x[i] : 0) << nb; i++; nb += 32; }
        rsa_wdata_write((uint32_t)acc & LM);
        acc >>= LW; nb -= LW;
    }
}

/* s limbs of 17 bits at slot -> kout 32-bit limbs. */
static void get_num(int slot, int s, uint32_t *out, int kout) {
    uint64_t acc = 0;
    int nb = 0, o = 0;
    memset(out, 0, (size_t)kout * 4);
    for (int j = 0; j < s; j++) {
        rsa_adr_write((uint32_t)(slot * SMAX + j));
        acc |= (uint64_t)rsa_rdata_read() << nb;
        nb += LW;
        while (nb >= 32 && o < kout) { out[o++] = (uint32_t)acc; acc >>= 32; nb -= 32; }
    }
    if (o < kout) out[o] = (uint32_t)acc;
}

static int run(int op, int d, int a, int b, uint32_t e) {
    rsa_cmd_write((uint32_t)(op | d << 1 | a << 4 | b << 7));
    rsa_exp_write(e);
    rsa_start_write(1);
    int more = pc_aead_busy_hook != NULL, first = 1;
    uint32_t st, t0 = pc_cycles();
    while ((st = rsa_status_read()) & 1)
        if (more) { more = pc_aead_busy_hook(first); first = 0; }
    pc_aead_wait_cycles += pc_cycles() - t0; pc_aead_waits++;   /* (With the AEAD waits.) */
    return (int)(st >> 1) & 7;
}

/* R^2 (as the engine's limbs) of the last moduli. */
#define R2_N 4
static struct { int k, s; uint32_t n[128]; uint32_t r2[SMAX]; } r2c[R2_N];
static int r2_next;

static void put_limbs(int slot, const uint32_t *l, int s) {
    rsa_adr_write((uint32_t)slot * SMAX);
    for (int j = 0; j < s; j++) rsa_wdata_write(l[j]);
}

static int engine(const uint32_t *n, int k, const uint32_t *x, uint32_t e, uint32_t *out) {
    static int active;                     /* (Not from within a busy hook.) */
    static uint32_t nt[129], big[140];
    if (active || !e || k < 1 || k > 128) return -1;
    int bits = k * 32;
    while (bits && !(n[(bits - 1) / 32] >> ((bits - 1) % 32) & 1)) bits--;
    int s = (bits + LW + 2 + LW - 1) / LW;
    s = (s + npe - 1) / npe * npe;
    if (s > SMAX || !(n[0] & 1)) return -1;
    active = 1;
    uint32_t inv = 1;
    for (int i = 0; i < 5; i++) inv *= 2 - n[0] * inv;              /* n^-1 mod 2^32 */
    uint32_t np = (0u - inv) & LM;
    uint64_t c = 0;
    for (int i = 0; i < k; i++) { c += (uint64_t)n[i] * np; nt[i] = (uint32_t)c; c >>= 32; }
    nt[k] = (uint32_t)c;
    put_num(7, nt, k + 1, s);
    put_num(1, x, k, s);
    rsa_adr_write(2 * SMAX);
    for (int j = 0; j < s; j++) rsa_wdata_write(j == 0);
    rsa_nlimbs_write((uint32_t)s);
    int ci = 0;
    while (ci < R2_N && !(r2c[ci].k == k && r2c[ci].s == s && !memcmp(r2c[ci].n, n, (size_t)k * 4))) ci++;
    int r2 = 4;
    if (ci < R2_N) {
        put_limbs(4, r2c[ci].r2, s);
        rsa_r2_hits++;
    } else {
        int pb = LW * s + 1, xl = pb / 32 + 1;                       /* 2 R mod n */
        memset(big, 0, (size_t)xl * 4);
        big[pb / 32] = 1u << (pb % 32);
        pc_bn_mod(nt, big, xl, n, k);
        put_num(0, nt, k, s);
        r2 = run(EXP, 0, 0, 0, (uint32_t)(LW * s));
        ci = r2_next; r2_next = (r2_next + 1) % R2_N;
        r2c[ci].k = 0;
        for (int j = 0; j < s; j++) { rsa_adr_write((uint32_t)(r2 * SMAX + j)); r2c[ci].r2[j] = rsa_rdata_read(); }
        memcpy(r2c[ci].n, n, (size_t)k * 4); r2c[ci].s = s; r2c[ci].k = k;
    }
    run(MUL, 3, 1, r2, 0);
    int acc = run(EXP, 0, 3, 0, e);
    run(MUL, 6, acc, 2, 0);
    int ol = (LW * s + 31) / 32;
    get_num(6, s, big, ol);
    pc_bn_mod(out, big, ol, n, k);
    rsa_hw_ops++;
    active = 0;
    return 0;
}

/* Self-test: x^65537 mod n against the software for pseudo-random odd n of the given sizes. */
static int self_test(int k, int *hw_us, int *sw_us) {
    static uint32_t n[128], x[128], a[128], a2[128], b[128];
    uint32_t r = 0x2545f491u ^ (uint32_t)k;
    for (int i = 0; i < k; i++) {
        r ^= r << 13; r ^= r >> 17; r ^= r << 5; n[i] = r;
        r ^= r << 13; r ^= r >> 17; r ^= r << 5; x[i] = r;
    }
    n[0] |= 1; n[k - 1] |= 0x80000000u; x[k - 1] &= 0x7fffffffu;
    uint32_t t0 = pc_cycles();
    int rc = engine(n, k, x, 65537, a);
    uint32_t t1 = pc_cycles();
    pc_rsa_modexp_sw(n, k, x, 65537, b);
    uint32_t t2 = pc_cycles();
    rc |= engine(n, k, x, 65537, a2);      /* (Again: R^2 from the cache.) */
    uint32_t t3 = pc_cycles();
    *hw_us = (int)((t3 - t2) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    *sw_us = (int)((t2 - t1) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    (void)t0;
    return rc == 0 && !memcmp(a, b, (size_t)k * 4) && !memcmp(a2, b, (size_t)k * 4);
}

void rsa_hw_init(int full) {
    npe = (int)rsa_npe_read();
    if (npe < 1 || npe > SMAX) { printf("rsa: engine absent\n"); return; }
    int hu, su, ok;
    if (full) {                            /* 2048 and 4096 bits (4 and 8 passes of 32 elements). */
        int h4, s4;
        ok = self_test(64, &hu, &su) & self_test(128, &h4, &s4);
        rsa_hw_bits = 2048;
        if (ok) printf("rsa: 4096-bit public operation %d us (software %d us)\n", h4, s4);
    } else {                               /* (Simulation: 1024 bits.) */
        ok = self_test(32, &hu, &su);
        rsa_hw_bits = 1024;
    }
    rsa_hw_us = hu; rsa_sw_us = su;
    rsa_hw_ops = 0; rsa_r2_hits = 0;
    if (ok) pc_rsa_hw = engine;
    printf("rsa: engine %s (%d elements), %d-bit public operation %d us (software %d us)\n",
        ok ? "OK" : "FAILED self-test (software used)", npe, rsa_hw_bits, hu, su);
}

#else

void rsa_hw_init(int full) { (void)full; }

#endif
