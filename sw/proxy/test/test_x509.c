/*
 * Unit tests: SHA-224, RSA signature verification (PKCS#1 v1.5, PSS) and X.509 chains, against
 * vectors made by OpenSSL (test/mkx509.sh writes them into the directory given):
 *   rsa{2048,3072,4096}.{n,e}            public keys (big-endian)
 *   msg, sig-{pkcs1,pss}-{256,384,512}-<bits>   signatures of msg
 *   (test/mkx509.sh)
 *   root.der (RSA-4096 CA), int.der (RSA-2048 CA), leaf.der (RSA-2048: trojan.test, *.wild.test,
 *   10.1.2.3), direct.der (leaf signed by the root), other-root.der, expired.der, noca-int.der /
 *   noca-leaf.der (an issuer without cA)
 *   test_x509 <dir>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pc_crypto.h"
#include "pc_x509.h"

/* (The rest of proxy-core is linked too: its platform hooks.) */
int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return 0; }

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS "); else { printf("FAIL "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static uint8_t *load(const char *dir, const char *name, size_t *n) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "rb");
    if (!f) { printf("FAIL missing %s\n", p); exit(1); }
    fseek(f, 0, SEEK_END); long l = ftell(f); rewind(f);
    uint8_t *b = malloc((size_t)l + 1);
    *n = fread(b, 1, (size_t)l, f); fclose(f);
    return b;
}

static void digest(int hl, const uint8_t *m, size_t n, uint8_t *out) {
    if (hl == 32) { pc_sha256(m, n, out); return; }
    pc_sha512_t c; uint8_t f[64];
    if (hl == 48) pc_sha384_init(&c); else pc_sha512_init(&c);
    pc_sha512_update(&c, m, n); pc_sha512_final(&c, f); memcpy(out, f, (size_t)hl);
}

static int chain(const char *dir, const char *const *names, int k, const char *host, int64_t now, const char **why) {
    const uint8_t *der[4]; size_t len[4]; int64_t exp;
    for (int i = 0; i < k; i++) der[i] = load(dir, names[i], &len[i]);
    *why = "";
    return pc_x509_verify_chain(der, len, k, host, now, &exp, why);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: test_x509 <dir>\n"); return 2; }
    const char *dir = argv[1];
    /* SHA-224("abc") (FIPS 180-2). */
    {
        static const uint8_t want[28] = { 0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
                                          0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7 };
        pc_sha256_t t; uint8_t d[32];
        pc_sha224_init(&t); pc_sha256_update(&t, (const uint8_t *)"abc", 3); pc_sha256_final(&t, d);
        CHECK(!memcmp(d, want, 28), "SHA-224 FIPS 180-2 vector");
    }
    /* RSA */
    size_t ml; uint8_t *msg = load(dir, "msg", &ml);
    static const int bits[3] = { 2048, 3072, 4096 }, hls[3] = { 32, 48, 64 };
    for (int b = 0; b < 3; b++) {
        char nn[64]; size_t nl, el;
        snprintf(nn, sizeof(nn), "rsa%d.n", bits[b]); uint8_t *n = load(dir, nn, &nl);
        snprintf(nn, sizeof(nn), "rsa%d.e", bits[b]); uint8_t *e = load(dir, nn, &el);
        for (int h = 0; h < 3; h++) {
            uint8_t d[64]; size_t sl;
            digest(hls[h], msg, ml, d);
            for (int pss = 0; pss < 2; pss++) {
                snprintf(nn, sizeof(nn), "sig-%s-%d-%d", pss ? "pss" : "pkcs1", hls[h] * 8, bits[b]);
                uint8_t *sig = load(dir, nn, &sl);
                int (*v)(const uint8_t *, size_t, const uint8_t *, size_t, int, const uint8_t *, const uint8_t *, size_t) =
                    pss ? pc_rsa_verify_pss : pc_rsa_verify_pkcs1;
                int ok = v(n, nl, e, el, hls[h], d, sig, sl) == 0;
                d[0] ^= 1; int bad_d = v(n, nl, e, el, hls[h], d, sig, sl) != 0; d[0] ^= 1;
                sig[sl / 2] ^= 0x10; int bad_s = v(n, nl, e, el, hls[h], d, sig, sl) != 0; sig[sl / 2] ^= 0x10;
                int other = (pss ? pc_rsa_verify_pkcs1 : pc_rsa_verify_pss)(n, nl, e, el, hls[h], d, sig, sl) != 0;
                CHECK(ok && bad_d && bad_s && other, "RSA-%d %s SHA-%d: valid, wrong digest / signature / padding refused",
                      bits[b], pss ? "PSS" : "PKCS#1 v1.5", hls[h] * 8);
                free(sig);
            }
        }
        free(n); free(e);
    }
    /* X.509 */
    size_t rl; uint8_t *root = load(dir, "root.der", &rl);
    const char *why;
    pc_x509_t L;                                  /* (Times from the leaf: made now, for 10 years.) */
    { size_t ll; uint8_t *l = load(dir, "leaf.der", &ll); CHECK(pc_x509_parse(l, ll, &L) == 0 && L.rsa && !L.ca, "leaf parses: RSA key, not a CA"); }
    int64_t now = L.not_before + 2 * 86400;
    const char *full[3] = { "leaf.der", "int.der", "root.der" }, *two[2] = { "leaf.der", "int.der" };
    CHECK(chain(dir, two, 2, "trojan.test", now, &why) < 0 && !strcmp(why, "certificate chain does not end at a trusted root"),
          "chain to an unknown root refused (%s)", why);
    CHECK(pc_x509_add_root(root, rl) == 0, "extra trust anchor added");
    CHECK(chain(dir, two, 2, "trojan.test", now, &why) == 0, "leaf <- intermediate <- trusted root %s", why);
    CHECK(chain(dir, full, 3, "TROJAN.test.", now, &why) == 0, "chain with the root itself, name case / trailing dot %s", why);
    CHECK(chain(dir, two, 2, "a.wild.test", now, &why) == 0, "wildcard *.wild.test matches a.wild.test %s", why);
    CHECK(chain(dir, two, 2, "a.b.wild.test", now, &why) < 0, "wildcard does not match two labels (%s)", why);
    CHECK(chain(dir, two, 2, "wild.test", now, &why) < 0, "wildcard does not match the bare domain (%s)", why);
    CHECK(chain(dir, two, 2, "other.test", now, &why) < 0, "other name refused (%s)", why);
    CHECK(chain(dir, two, 2, "10.1.2.3", now, &why) == 0, "IP address SAN %s", why);
    CHECK(chain(dir, two, 2, "10.1.2.4", now, &why) < 0, "other IP refused (%s)", why);
    CHECK(chain(dir, two, 2, "trojan.test", L.not_after + 86400, &why) < 0, "after notAfter refused (%s)", why);
    CHECK(chain(dir, two, 2, "trojan.test", L.not_before - 86400, &why) < 0, "before notBefore refused (%s)", why);
    const char *one[1] = { "leaf.der" }, *direct[1] = { "direct.der" }, *swapped[3] = { "leaf.der", "root.der", "int.der" };
    CHECK(chain(dir, one, 1, "trojan.test", now, &why) < 0, "intermediate missing refused (%s)", why);
    CHECK(chain(dir, direct, 1, "trojan.test", now, &why) == 0, "leaf signed by the trusted root directly %s", why);
    CHECK(chain(dir, swapped, 3, "trojan.test", now, &why) < 0, "chain out of order refused (%s)", why);
    const char *exp2[2] = { "expired.der", "int.der" }, *noca[2] = { "noca-leaf.der", "noca-int.der" };
    CHECK(chain(dir, exp2, 2, "trojan.test", now, &why) < 0, "expired leaf refused (%s)", why);
    CHECK(chain(dir, noca, 2, "trojan.test", now, &why) < 0, "issuer without cA refused (%s)", why);
    {   /* A flipped bit in the leaf's signed part. */
        size_t ll, il; uint8_t *leaf = load(dir, "leaf.der", &ll), *in = load(dir, "int.der", &il);
        pc_x509_t c; pc_x509_parse(leaf, ll, &c);
        ((uint8_t *)c.tbs)[c.tbs_len - 40] ^= 1;
        const uint8_t *der[2] = { leaf, in }; size_t len[2] = { ll, il }; int64_t ex;
        CHECK(pc_x509_verify_chain(der, len, 2, "trojan.test", now, &ex, &why) < 0, "tampered leaf refused (%s)", why);
    }
    {
        size_t ol; uint8_t *o = load(dir, "other-root.der", &ol);
        const uint8_t *der[2]; size_t len[2]; int64_t ex;
        der[0] = load(dir, "leaf.der", &len[0]); der[1] = o; len[1] = ol;
        CHECK(pc_x509_verify_chain(der, len, 2, "trojan.test", now, &ex, &why) < 0, "wrong issuer refused (%s)", why);
    }
    /* The built-in anchors parse as RSA keys of sensible size. */
    int ok = pc_x509_n_roots >= 5;
    for (int i = 0; i < pc_x509_n_roots; i++) ok &= pc_x509_roots[i].n_len >= 256 && pc_x509_roots[i].e_len >= 1;
    CHECK(ok, "%d built-in RSA trust anchors", pc_x509_n_roots);
    printf(fails ? "RESULT: %d FAILED\n" : "RESULT: ALL PASS\n", fails);
    return fails != 0;
}
