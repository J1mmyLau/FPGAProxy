/*
 * proxy-core: TLS 1.3 key schedule helpers shared by the TLS plug-ins (VLESS + REALITY, Trojan).
 * Header-only (static inline): SHA-256 / SHA-384 transcript hashes, HMAC keys kept as their padded
 * hash states, HKDF-Expand-Label, the early secret without PSK, record nonces.
 */
#ifndef PC_TLS13_H
#define PC_TLS13_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pc_crypto.h"

typedef struct { int hl; union { pc_sha256_t a; pc_sha512_t b; }; } th_t;   /* SHA-256 or SHA-384 */
typedef struct { th_t i, o; } hk_t;                                          /* HMAC key */

static inline void t13_st16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static inline void th_init(th_t *t, int hl) {
    t->hl = hl;
    if (hl == 32) pc_sha256_init(&t->a); else pc_sha384_init(&t->b);
}
static inline void th_update(th_t *t, const uint8_t *m, size_t n) {
    if (t->hl == 32) pc_sha256_update(&t->a, m, n); else pc_sha512_update(&t->b, m, n);
}
static inline void th_final(th_t *t, uint8_t *out) {
    uint8_t f[64];
    if (t->hl == 32) { pc_sha256_final(&t->a, out); return; }
    pc_sha512_final(&t->b, f); memcpy(out, f, 48);
}

/* An HMAC key (at most hl bytes) as the hash states after its inner / outer pad (hk_t): a secret
 * that keys several HMACs (a traffic secret: key, iv, finished) costs its two pad blocks once. */
static inline void hk_init(hk_t *k, int hl, const uint8_t *key, size_t klen) {
    uint8_t pad[128];
    size_t bs = hl == 32 ? 64 : 128;
    memset(pad, 0x36, bs); for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    th_init(&k->i, hl); th_update(&k->i, pad, bs);
    memset(pad, 0x5c, bs); for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    th_init(&k->o, hl); th_update(&k->o, pad, bs);
    memset(pad, 0, sizeof(pad));
}
static inline void hk_mac(const hk_t *k, const uint8_t *m, size_t n, uint8_t *out) {
    uint8_t inner[48];
    th_t t = k->i;
    th_update(&t, m, n); th_final(&t, inner);
    t = k->o;
    th_update(&t, inner, (size_t)t.hl); th_final(&t, out);
}
static inline void hmac(int hl, const uint8_t *key, size_t klen, const uint8_t *m, size_t n, uint8_t *out) {
    hk_t k;
    hk_init(&k, hl, key, klen); hk_mac(&k, m, n, out);
    memset(&k, 0, sizeof(k));
}

/* HKDF-Expand-Label (outputs <= hl: one HMAC block) under a prepared secret. `out` may alias `ctx`. */
static inline void expand_label(const hk_t *k, const char *label, const uint8_t *ctx,
                                size_t clen, uint8_t *out, size_t olen) {
    uint8_t info[2 + 1 + 6 + 16 + 1 + 48 + 1], t[48];
    size_t ll = strlen(label), n = 0;
    t13_st16(info, olen); n = 2;
    info[n++] = (uint8_t)(6 + ll);
    memcpy(info + n, "tls13 ", 6); n += 6;
    memcpy(info + n, label, ll); n += ll;
    info[n++] = (uint8_t)clen;
    if (clen) memcpy(info + n, ctx, clen);
    n += clen;
    info[n++] = 1;
    hk_mac(k, info, n, t);
    memcpy(out, t, olen);
}

static inline void hash_empty(int hl, uint8_t *out) {
    static uint8_t cache[2][48], ready[2];
    int i = hl == 48;
    if (!ready[i]) { th_t t; th_init(&t, hl); th_final(&t, cache[i]); ready[i] = 1; }
    memcpy(out, cache[i], (size_t)hl);
}

/* Derive-Secret(Early-Secret (no PSK), "derived", "") per hash. */
static inline void early_derived(int hl, uint8_t *out) {
    static uint8_t cache[2][48], ready[2];
    int i = hl == 48;
    if (!ready[i]) {
        uint8_t z[48] = {0}, early[48], eh[48];
        hk_t k;
        hmac(hl, z, (size_t)hl, z, (size_t)hl, early);              /* HKDF-Extract(0, 0) */
        hash_empty(hl, eh);
        hk_init(&k, hl, early, (size_t)hl);
        expand_label(&k, "derived", eh, (size_t)hl, cache[i], (size_t)hl);
        ready[i] = 1;
    }
    memcpy(out, cache[i], (size_t)hl);
}

static inline void rec_nonce(const uint8_t iv[12], uint64_t seq, uint8_t n[12]) {
    memcpy(n, iv, 12);
    for (int i = 0; i < 8; i++) n[4 + i] ^= (uint8_t)(seq >> (56 - 8 * i));
}

#endif
