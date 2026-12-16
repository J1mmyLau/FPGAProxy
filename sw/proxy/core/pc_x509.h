/*
 * proxy-core: X.509 certificate chains of TLS servers (DER), RSA keys and signatures only.
 */
#ifndef PC_X509_H
#define PC_X509_H

#include <stddef.h>
#include <stdint.h>

/* The fields of a certificate (pointers into its DER). */
typedef struct {
    const uint8_t *tbs, *issuer, *subject, *sig, *n, *e, *san;
    size_t   tbs_len, issuer_len, subject_len, sig_len, n_len, e_len, san_len;
    int      sig_hl;            /* Signature: sha{256,384,512}WithRSAEncryption: 32 / 48 / 64; 0: other. */
    int      rsa;               /* The key is RSA (n, e set). */
    int      ca;                /* basicConstraints cA. */
    int64_t  not_before, not_after;
} pc_x509_t;

/* A trust anchor: its subject (DER Name) and RSA key. */
typedef struct {
    const char    *name;
    const uint8_t *subject; size_t subject_len;
    const uint8_t *n;       size_t n_len;
    const uint8_t *e;       size_t e_len;
} pc_x509_root_t;

extern const pc_x509_root_t pc_x509_roots[];     /* pc_roots.c (scripts/mkroots.py) */
extern const int pc_x509_n_roots;

int pc_x509_parse(const uint8_t *der, size_t len, pc_x509_t *c);          /* 0 or -1 */
/* The name (SNI) is one of the certificate's DNS names (subjectAltName; "*." one label) or IPv4. */
int pc_x509_host_ok(const pc_x509_t *c, const char *host);

/* Checks a server's chain: certs[0] the server's (for `host`), each one signed by the next (or by a
 * trust anchor), valid at `now` (UNIX seconds), ending at a trust anchor. 0 or -1 with *why set.
 * *expires: when the first of them expires (for a cache of verified chains). */
int pc_x509_verify_chain(const uint8_t *const *certs, const size_t *lens, int n, const char *host,
                         int64_t now, int64_t *expires, const char **why);

/* An extra trust anchor (a self-signed certificate, e.g. tests' own CA); the DER is not copied. */
int pc_x509_add_root(const uint8_t *der, size_t len);

#endif
