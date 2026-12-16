/*
 * proxy-core: X.509 (DER) for TLS clients: parse a certificate, match the server name, verify a
 * server's chain up to a trust anchor (pc_roots.c, plus pc_x509_add_root()). RSA only:
 * sha{256,384,512}WithRSAEncryption signatures, RSA keys. The chain is checked as the server sent it
 * (each certificate signed by the next, issuer = the next one's subject, which must be a CA), until
 * one is a trust anchor or is signed by one. Extensions other than subjectAltName and
 * basicConstraints are not interpreted.
 */
#include <string.h>
#include "pc_x509.h"
#include "pc_crypto.h"

/* DER: the value of the TLV at p with tag `tag` (NULL if not that / malformed), its length in *len. */
static const uint8_t *tlv(const uint8_t *p, const uint8_t *e, uint8_t tag, size_t *len) {
    if (e - p < 2 || p[0] != tag) return NULL;
    size_t l = p[1];
    p += 2;
    if (l & 0x80) {
        int k = (int)(l & 0x7f);
        if (k < 1 || k > 3 || e - p < k) return NULL;
        for (l = 0; k--; ) l = l << 8 | *p++;
    }
    if ((size_t)(e - p) < l) return NULL;
    *len = l;
    return p;
}

static const uint8_t *tlv_any(const uint8_t *p, const uint8_t *e, uint8_t *tag, size_t *len) {
    if (e - p < 1) return NULL;
    *tag = p[0];
    return tlv(p, e, p[0], len);
}

static int64_t days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int yoe = (int)(y - era * 400);
    int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* UTCTime YYMMDDHHMMSSZ / GeneralizedTime YYYYMMDDHHMMSSZ -> UNIX seconds. */
static int parse_time(uint8_t tag, const uint8_t *t, size_t n, int64_t *out) {
    int v[7], k = 0, y;
    size_t yl = tag == 0x17 ? 2 : tag == 0x18 ? 4 : 0;
    if (!yl || n != yl + 11 || t[n - 1] != 'Z') return -1;
    for (size_t i = 0; i < n - 1; i++) if (t[i] < '0' || t[i] > '9') return -1;
    y = 0;
    for (size_t i = 0; i < yl; i++) y = y * 10 + (t[i] - '0');
    if (yl == 2) y += y >= 50 ? 1900 : 2000;
    for (size_t i = yl; i + 1 < n; i += 2) v[k++] = (t[i] - '0') * 10 + (t[i + 1] - '0');
    if (v[0] < 1 || v[0] > 12 || v[1] < 1 || v[1] > 31 || v[2] > 23 || v[3] > 59 || v[4] > 60) return -1;
    *out = days_from_civil(y, v[0], v[1]) * 86400 + v[2] * 3600 + v[3] * 60 + v[4];
    return 0;
}

static const uint8_t OID_RSA[9] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };

static int sig_alg(const uint8_t *o, size_t l) {
    if (l != 9 || memcmp(o, OID_RSA, 8)) return 0;
    return o[8] == 0x0b ? 32 : o[8] == 0x0c ? 48 : o[8] == 0x0d ? 64 : 0;
}

static int parse_exts(pc_x509_t *c, const uint8_t *p, const uint8_t *e) {
    size_t l;
    const uint8_t *x = tlv(p, e, 0x30, &l), *xe;
    if (!x) return -1;
    for (xe = x + l; x < xe; ) {
        size_t el, ol, vl, bl;
        const uint8_t *ex = tlv(x, xe, 0x30, &el), *exe, *o, *r, *v;
        if (!ex) return -1;
        exe = ex + el;
        if (!(o = tlv(ex, exe, 0x06, &ol))) return -1;
        r = o + ol;
        if (r < exe && r[0] == 0x01) { const uint8_t *b = tlv(r, exe, 0x01, &bl); if (!b) return -1; r = b + bl; }
        if (!(v = tlv(r, exe, 0x04, &vl))) return -1;
        if (ol == 3 && o[0] == 0x55 && o[1] == 0x1d && o[2] == 0x11) {          /* subjectAltName */
            const uint8_t *g = tlv(v, v + vl, 0x30, &bl);
            if (!g) return -1;
            c->san = g; c->san_len = bl;
        } else if (ol == 3 && o[0] == 0x55 && o[1] == 0x1d && o[2] == 0x13) {   /* basicConstraints */
            const uint8_t *b = tlv(v, v + vl, 0x30, &bl);
            if (!b) return -1;
            if (bl >= 3 && b[0] == 0x01 && b[1] == 1 && b[2]) c->ca = 1;
        }
        x = exe;
    }
    return 0;
}

int pc_x509_parse(const uint8_t *der, size_t len, pc_x509_t *c) {
    const uint8_t *e = der + len, *p, *q, *qe, *v, *t;
    size_t l, tl, ol;
    uint8_t tag;
    memset(c, 0, sizeof(*c));
    if (!(p = tlv(der, e, 0x30, &l))) return -1;                       /* Certificate */
    e = p + l;
    if (!(q = tlv(p, e, 0x30, &l))) return -1;                         /* tbsCertificate */
    c->tbs = p; c->tbs_len = (size_t)(q + l - p);
    qe = q + l;
    if (!(v = tlv(qe, e, 0x30, &l)) || !(t = tlv(v, v + l, 0x06, &ol))) return -1;
    c->sig_hl = sig_alg(t, ol);
    p = v + l;
    if (!(v = tlv(p, e, 0x03, &l)) || l < 1 || v[0]) return -1;
    c->sig = v + 1; c->sig_len = l - 1;
    p = q;
    if (p < qe && p[0] == 0xa0) { if (!(v = tlv(p, qe, 0xa0, &l))) return -1; p = v + l; }   /* version */
    if (!(v = tlv(p, qe, 0x02, &l))) return -1;                       /* serialNumber */
    p = v + l;
    if (!(v = tlv(p, qe, 0x30, &l))) return -1;                       /* signature */
    p = v + l;
    if (!(v = tlv(p, qe, 0x30, &l))) return -1;                       /* issuer */
    c->issuer = p; c->issuer_len = (size_t)(v + l - p);
    p = v + l;
    if (!(v = tlv(p, qe, 0x30, &l))) return -1;                       /* validity */
    if (!(t = tlv_any(v, v + l, &tag, &tl)) || parse_time(tag, t, tl, &c->not_before)) return -1;
    if (!(t = tlv_any(t + tl, v + l, &tag, &tl)) || parse_time(tag, t, tl, &c->not_after)) return -1;
    p = v + l;
    if (!(v = tlv(p, qe, 0x30, &l))) return -1;                       /* subject */
    c->subject = p; c->subject_len = (size_t)(v + l - p);
    p = v + l;
    if (!(v = tlv(p, qe, 0x30, &l))) return -1;                       /* subjectPublicKeyInfo */
    {
        const uint8_t *se = v + l, *a, *b, *k, *n, *x;
        size_t al, bl, kl, nl, xl;
        if (!(a = tlv(v, se, 0x30, &al)) || !(t = tlv(a, a + al, 0x06, &ol))) return -1;
        if (!(b = tlv(a + al, se, 0x03, &bl)) || bl < 1 || b[0]) return -1;
        if (ol == 9 && !memcmp(t, OID_RSA, 9)) {
            if (!(k = tlv(b + 1, b + bl, 0x30, &kl)) || !(n = tlv(k, k + kl, 0x02, &nl)) ||
                !(x = tlv(n + nl, k + kl, 0x02, &xl))) return -1;
            while (nl && !n[0]) { n++; nl--; }
            while (xl && !x[0]) { x++; xl--; }
            c->n = n; c->n_len = nl; c->e = x; c->e_len = xl; c->rsa = nl > 0 && xl > 0;
        }
    }
    for (p = v + l; p < qe; p = v + l) {                                /* [1], [2], [3] extensions */
        if (!(v = tlv_any(p, qe, &tag, &l))) return -1;
        if (tag == 0xa3 && parse_exts(c, v, v + l) < 0) return -1;
    }
    return 0;
}

static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static int name_eq(const uint8_t *a, size_t al, const char *b, size_t bl) {
    if (al != bl) return 0;
    for (size_t i = 0; i < al; i++) if (lc(a[i]) != lc((unsigned char)b[i])) return 0;
    return 1;
}

static int ipv4(const char *s, uint8_t ip[4]) {
    int k = 0;
    unsigned v = 0, digits = 0;
    for (;; s++) {
        if (*s >= '0' && *s <= '9') { v = v * 10 + (unsigned)(*s - '0'); if (++digits > 3 || v > 255) return 0; continue; }
        if (!digits || k == 4 || (*s != '.' && *s)) return 0;
        ip[k++] = (uint8_t)v; v = 0; digits = 0;
        if (!*s) return k == 4;
    }
}

int pc_x509_host_ok(const pc_x509_t *c, const char *host) {
    size_t hl = strlen(host);
    uint8_t ip[4];
    int is_ip = ipv4(host, ip);
    if (hl && host[hl - 1] == '.') hl--;
    for (const uint8_t *g = c->san, *ge = c->san + c->san_len; g && g < ge; ) {
        uint8_t tag;
        size_t l;
        const uint8_t *v = tlv_any(g, ge, &tag, &l);
        if (!v) return 0;
        if (tag == 0x82 && !is_ip) {                                     /* dNSName */
            if (name_eq(v, l, host, hl)) return 1;
            if (l > 2 && v[0] == '*' && v[1] == '.') {                    /* One label. */
                size_t d = 0;                                             /* (No memchr in the firmware's libc.) */
                while (d < hl && host[d] != '.') d++;
                if (d && d < hl && name_eq(v + 1, l - 1, host + d, hl - d)) return 1;
            }
        } else if (tag == 0x87 && is_ip && l == 4 && !memcmp(v, ip, 4)) return 1;   /* iPAddress */
        g = v + l;
    }
    return 0;
}

#define EXTRA_MAX 4
static pc_x509_root_t extra[EXTRA_MAX];
static int n_extra;

int pc_x509_add_root(const uint8_t *der, size_t len) {
    pc_x509_t c;
    if (n_extra == EXTRA_MAX || pc_x509_parse(der, len, &c) < 0 || !c.rsa) return -1;
    extra[n_extra++] = (pc_x509_root_t){ "extra", c.subject, c.subject_len, c.n, c.n_len, c.e, c.e_len };
    return 0;
}

static const pc_x509_root_t *root(int i) {
    return i < pc_x509_n_roots ? &pc_x509_roots[i] : i < pc_x509_n_roots + n_extra ? &extra[i - pc_x509_n_roots] : NULL;
}

static void digest(int hl, const uint8_t *m, size_t n, uint8_t *out) {
    if (hl == 32) { pc_sha256(m, n, out); return; }
    pc_sha512_t c;
    uint8_t f[64];
    if (hl == 48) pc_sha384_init(&c); else pc_sha512_init(&c);
    pc_sha512_update(&c, m, n); pc_sha512_final(&c, f);
    memcpy(out, f, (size_t)hl);
}

static int signed_by(const pc_x509_t *c, const uint8_t *n, size_t nl, const uint8_t *e, size_t el) {
    uint8_t d[64];
    if (!c->sig_hl) return 0;
    digest(c->sig_hl, c->tbs, c->tbs_len, d);
    return pc_rsa_verify_pkcs1(n, nl, e, el, c->sig_hl, d, c->sig, c->sig_len) == 0;
}

static int same(const uint8_t *a, size_t al, const uint8_t *b, size_t bl) { return al == bl && !memcmp(a, b, al); }

int pc_x509_verify_chain(const uint8_t *const *certs, const size_t *lens, int n, const char *host,
                         int64_t now, int64_t *expires, const char **why) {
    pc_x509_t cur, nxt;
    const pc_x509_root_t *r;
    if (n < 1) { *why = "no certificate"; return -1; }
    if (pc_x509_parse(certs[0], lens[0], &cur) < 0) { *why = "server certificate: cannot parse"; return -1; }
    if (!pc_x509_host_ok(&cur, host)) { *why = "server certificate is not for this server name"; return -1; }
    int64_t exp = cur.not_after;
    for (int i = 0; ; i++) {
        if (now < cur.not_before || now > cur.not_after) { *why = "certificate expired or not yet valid"; return -1; }
        if (cur.not_after < exp) exp = cur.not_after;
        for (int k = 0; (r = root(k)); k++)                             /* It is a trust anchor. */
            if (cur.rsa && same(r->subject, r->subject_len, cur.subject, cur.subject_len) &&
                same(r->n, r->n_len, cur.n, cur.n_len)) { *expires = exp; return 0; }
        for (int k = 0; (r = root(k)); k++)                             /* Signed by one. */
            if (same(r->subject, r->subject_len, cur.issuer, cur.issuer_len) &&
                signed_by(&cur, r->n, r->n_len, r->e, r->e_len)) { *expires = exp; return 0; }
        if (i + 1 >= n || i >= 7) { *why = "certificate chain does not end at a trusted root"; return -1; }
        if (pc_x509_parse(certs[i + 1], lens[i + 1], &nxt) < 0) { *why = "chain certificate: cannot parse"; return -1; }
        if (!same(nxt.subject, nxt.subject_len, cur.issuer, cur.issuer_len)) { *why = "certificate chain out of order"; return -1; }
        if (!nxt.ca) { *why = "issuer certificate is not a CA"; return -1; }
        if (!nxt.rsa || !cur.sig_hl) { *why = "certificate chain: only RSA keys / signatures are supported"; return -1; }
        if (!signed_by(&cur, nxt.n, nxt.n_len, nxt.e, nxt.e_len)) { *why = "certificate signature invalid"; return -1; }
        cur = nxt;
    }
}
