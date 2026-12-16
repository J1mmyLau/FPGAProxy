/*
 * proxy-core: RSA signature verification (public key only), for TLS certificate chains and the TLS
 * 1.3 CertificateVerify: RSASSA-PKCS1-v1_5 and RSASSA-PSS (MGF1, the same hash), SHA-256 / 384 / 512.
 * Moduli up to 4096 bits; s^e mod n by Montgomery multiplication (32-bit limbs, CIOS), e of at
 * most 64 bits (65537 in practice: 17 multiplications), or on an engine (pc_rsa_hw: the FPGA's,
 * rsa_hw.c). Variable time: only public values.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pc_crypto.h"

#define LIMBS 128                         /* 4096 bits */

typedef struct { uint32_t n[LIMBS], r2[LIMBS]; uint32_t n0; int k; } mont_t;

/* Big-endian bytes -> k limbs (little-endian), 0 if the value does not fit. */
static int from_bytes(uint32_t *x, int k, const uint8_t *b, size_t len) {
    memset(x, 0, (size_t)k * 4);
    for (size_t i = 0; i < len; i++) {
        size_t bit = (len - 1 - i) * 8;
        if (bit / 32 >= (size_t)k) { if (b[i]) return 0; continue; }
        x[bit / 32] |= (uint32_t)b[i] << (bit % 32);
    }
    return 1;
}

static int cmp(const uint32_t *a, const uint32_t *b, int k) {
    for (int i = k - 1; i >= 0; i--) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

static uint32_t sub(uint32_t *a, const uint32_t *b, int k) {        /* a -= b, borrow */
    uint64_t br = 0;
    for (int i = 0; i < k; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - br;
        a[i] = (uint32_t)d; br = (d >> 32) & 1;
    }
    return (uint32_t)br;
}

/* r (k limbs) = x (xl limbs) mod n (k limbs, top limb nonzero): Knuth's algorithm D, base 2^32
 * (Hacker's Delight divmnu). xl <= 2 * LIMBS + 2. */
void pc_bn_mod(uint32_t *r, const uint32_t *x, int xl, const uint32_t *n, int k) {
    static uint32_t u[2 * LIMBS + 4], v[LIMBS];
    while (xl > 0 && !x[xl - 1]) xl--;
    if (xl < k) {                                                    /* x < n */
        for (int i = 0; i < k; i++) r[i] = i < xl ? x[i] : 0;
        return;
    }
    if (k == 1) {
        uint64_t rem = 0;
        for (int i = xl - 1; i >= 0; i--) rem = ((rem << 32) | x[i]) % n[0];
        r[0] = (uint32_t)rem;
        return;
    }
    int sh = __builtin_clz(n[k - 1]);
    for (int i = k - 1; i > 0; i--) v[i] = n[i] << sh | (sh ? n[i - 1] >> (32 - sh) : 0);
    v[0] = n[0] << sh;
    u[xl] = sh ? x[xl - 1] >> (32 - sh) : 0;
    for (int i = xl - 1; i > 0; i--) u[i] = x[i] << sh | (sh ? x[i - 1] >> (32 - sh) : 0);
    u[0] = x[0] << sh;
    for (int j = xl - k; j >= 0; j--) {
        uint64_t num = (uint64_t)u[j + k] << 32 | u[j + k - 1];
        uint64_t qh = num / v[k - 1], rh = num - qh * v[k - 1];
        while (qh >> 32 || qh * v[k - 2] > (rh << 32 | u[j + k - 2])) {
            qh--; rh += v[k - 1];
            if (rh >> 32) break;
        }
        int64_t t, b = 0;
        for (int i = 0; i < k; i++) {
            uint64_t p = qh * v[i];
            t = (int64_t)u[i + j] - b - (int64_t)(p & 0xffffffffu);
            u[i + j] = (uint32_t)t;
            b = (int64_t)(p >> 32) - (t >> 32);
        }
        t = (int64_t)u[j + k] - b;
        u[j + k] = (uint32_t)t;
        if (t < 0) {                                                 /* (Rare: qh one too big.) */
            uint64_t c = 0;
            for (int i = 0; i < k; i++) { c += (uint64_t)u[i + j] + v[i]; u[i + j] = (uint32_t)c; c >>= 32; }
            u[j + k] += (uint32_t)c;
        }
    }
    for (int i = 0; i < k; i++) r[i] = u[i] >> sh | (sh ? u[i + 1] << (32 - sh) : 0);
}

/* r = a * b * R^-1 mod n (r may alias a or b). */
static void mont_mul(const mont_t *m, uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uint32_t t[LIMBS + 2];
    int k = m->k;
    memset(t, 0, (size_t)(k + 2) * 4);
    for (int i = 0; i < k; i++) {
        uint64_t c = 0;
        uint32_t bi = b[i];
        for (int j = 0; j < k; j++) { c += (uint64_t)a[j] * bi + t[j]; t[j] = (uint32_t)c; c >>= 32; }
        c += t[k]; t[k] = (uint32_t)c; t[k + 1] = (uint32_t)(c >> 32);
        uint32_t q = t[0] * m->n0;
        c = ((uint64_t)q * m->n[0] + t[0]) >> 32;
        for (int j = 1; j < k; j++) { c += (uint64_t)q * m->n[j] + t[j]; t[j - 1] = (uint32_t)c; c >>= 32; }
        c += t[k]; t[k - 1] = (uint32_t)c;
        t[k] = t[k + 1] + (uint32_t)(c >> 32);
    }
    if (t[k] || cmp(t, m->n, k) >= 0) sub(t, m->n, k);
    memcpy(r, t, (size_t)k * 4);
}

/* Modulus: n odd, its top limb nonzero, at least 512 bits. */
static int mont_parse(mont_t *m, const uint8_t *n, size_t nlen) {
    while (nlen && !n[0]) { n++; nlen--; }
    if (!nlen || nlen > LIMBS * 4 || !(n[nlen - 1] & 1)) return -1;
    m->k = (int)((nlen + 3) / 4);
    from_bytes(m->n, m->k, n, nlen);
    int bits = m->k * 32;
    while (!(m->n[(bits - 1) / 32] >> ((bits - 1) % 32) & 1)) bits--;
    return bits < 512 ? -1 : 0;
}

/* -n^-1 mod 2^32 and R^2 mod n (R = 2^(32 k)). */
static void mont_setup(mont_t *m) {
    static uint32_t x[2 * LIMBS + 1];
    uint32_t inv = 1, n0 = m->n[0];
    for (int i = 0; i < 5; i++) inv *= 2 - n0 * inv;                    /* n0^-1 mod 2^32 */
    m->n0 = (uint32_t)0 - inv;
    memset(x, 0, (size_t)(2 * m->k + 1) * 4);
    x[2 * m->k] = 1;
    pc_bn_mod(m->r2, x, 2 * m->k + 1, m->n, m->k);
}

int (*pc_rsa_hw)(const uint32_t *n, int k, const uint32_t *x, uint32_t e, uint32_t *out);

static void modexp_sw(mont_t *m, const uint32_t *x, uint64_t ev, uint32_t *out) {
    static uint32_t s[LIMBS], one[LIMBS];
    mont_setup(m);
    mont_mul(m, s, x, m->r2);                                            /* x R mod n */
    memcpy(out, s, (size_t)m->k * 4);
    int top = 63;
    while (!(ev >> top & 1)) top--;
    for (int i = top - 1; i >= 0; i--) {
        mont_mul(m, out, out, out);
        if (ev >> i & 1) mont_mul(m, out, out, s);
    }
    memset(one, 0, sizeof(one)); one[0] = 1;
    mont_mul(m, out, out, one);                                          /* out of Montgomery form */
}

void pc_rsa_modexp_sw(const uint32_t *n, int k, const uint32_t *x, uint64_t e, uint32_t *out) {
    static mont_t m;
    memcpy(m.n, n, (size_t)k * 4);
    m.k = k;
    modexp_sw(&m, x, e, out);
}

/* out (nlen' bytes, the modulus length without leading zeros) = sig^e mod n. */
static long rsa_public(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                       const uint8_t *sig, size_t slen, uint8_t *out) {
    static mont_t m;                       /* (Static: 1 KB; single-threaded callers.) */
    static uint32_t s[LIMBS], acc[LIMBS];
    while (nlen && !n[0]) { n++; nlen--; }
    while (elen && !e[0]) { e++; elen--; }
    if (!elen || elen > 8 || mont_parse(&m, n, nlen) < 0) return -1;
    if (!from_bytes(s, m.k, sig, slen) || cmp(s, m.n, m.k) >= 0) return -1;
    uint64_t ev = 0;
    for (size_t i = 0; i < elen; i++) ev = ev << 8 | e[i];
    if (ev < 3 || !(ev & 1)) return -1;
    if (!(pc_rsa_hw && !(ev >> 32) && pc_rsa_hw(m.n, m.k, s, (uint32_t)ev, acc) == 0))
        modexp_sw(&m, s, ev, acc);
    for (size_t i = 0; i < nlen; i++) {
        size_t bit = (nlen - 1 - i) * 8;
        out[i] = (uint8_t)(acc[bit / 32] >> (bit % 32));
    }
    return (long)nlen;
}

static void hash(int hl, const uint8_t *m, size_t n, uint8_t *out) {
    if (hl == 32) { pc_sha256(m, n, out); return; }
    pc_sha512_t c;
    uint8_t f[64];
    if (hl == 48) pc_sha384_init(&c); else pc_sha512_init(&c);
    pc_sha512_update(&c, m, n); pc_sha512_final(&c, f);
    memcpy(out, f, (size_t)hl);
}

int pc_rsa_verify_pkcs1(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, int hl,
                        const uint8_t *digest, const uint8_t *sig, size_t slen) {
    static const uint8_t di[3][19] = {
        { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
        { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
        { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 } };
    static uint8_t em[LIMBS * 4];
    if (hl != 32 && hl != 48 && hl != 64) return -1;
    long k = rsa_public(n, nlen, e, elen, sig, slen, em);
    if (k < 0 || (size_t)k < 2 + 8 + 1 + 19 + (size_t)hl) return -1;
    size_t ps = (size_t)k - 3 - 19 - (size_t)hl, i = 2;
    if (em[0] != 0 || em[1] != 1) return -1;
    for (; i < 2 + ps; i++) if (em[i] != 0xff) return -1;
    if (em[i++] != 0) return -1;
    if (memcmp(em + i, di[hl == 32 ? 0 : hl == 48 ? 1 : 2], 19)) return -1;
    return pc_memneq(em + i + 19, digest, (size_t)hl) ? -1 : 0;
}

/* RFC 8017 9.1.2 with sLen = hLen (as TLS 1.3 requires for rsa_pss_rsae_*). */
int pc_rsa_verify_pss(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, int hl,
                      const uint8_t *digest, const uint8_t *sig, size_t slen) {
    static uint8_t em[LIMBS * 4];
    if (hl != 32 && hl != 48 && hl != 64) return -1;
    while (nlen && !n[0]) { n++; nlen--; }
    if (!nlen) return -1;
    long k = rsa_public(n, nlen, e, elen, sig, slen, em);
    if (k < 0) return -1;
    int top = 7;
    while (top >= 0 && !(n[0] >> top & 1)) top--;
    size_t mod_bits = ((size_t)k - 1) * 8 + (size_t)top + 1, em_bits = mod_bits - 1;
    size_t em_len = (em_bits + 7) / 8, h = (size_t)hl, db_len = em_len - h - 1;
    const uint8_t *e_m = em + ((size_t)k - em_len);
    if ((size_t)k > em_len && em[0]) return -1;
    if (em_len < 2 * h + 2 || e_m[em_len - 1] != 0xbc) return -1;
    uint8_t db[LIMBS * 4], mask[64], cnt[64 + 4], mp[8 + 64 + 64], hh[64];
    unsigned zbits = (unsigned)(8 * em_len - em_bits);
    if (zbits && (e_m[0] >> (8 - zbits))) return -1;
    const uint8_t *H = e_m + db_len;
    for (size_t off = 0, c = 0; off < db_len; c++) {                        /* MGF1 */
        memcpy(cnt, H, h);
        cnt[h] = (uint8_t)(c >> 24); cnt[h + 1] = (uint8_t)(c >> 16); cnt[h + 2] = (uint8_t)(c >> 8); cnt[h + 3] = (uint8_t)c;
        hash(hl, cnt, h + 4, mask);
        for (size_t i = 0; i < h && off < db_len; i++, off++) db[off] = e_m[off] ^ mask[i];
    }
    if (zbits) db[0] &= (uint8_t)(0xff >> zbits);
    size_t ps = db_len - h - 1;
    for (size_t i = 0; i < ps; i++) if (db[i]) return -1;
    if (db[ps] != 1) return -1;
    memset(mp, 0, 8); memcpy(mp + 8, digest, h); memcpy(mp + 8 + h, db + ps + 1, h);
    hash(hl, mp, 8 + 2 * h, hh);
    return pc_memneq(hh, H, h) ? -1 : 0;
}
