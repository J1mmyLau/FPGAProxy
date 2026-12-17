/*
 * proxy-core plug-in: Trojan (trojan-gfw / trojan-go / sing-box / Xray / mihomo servers), TCP.
 *
 * TLS 1.3 to the server (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
 * on the AEAD engines, X25519 on its engine), with the server checked as configured:
 *   default           its certificate chain up to a built-in trust anchor (pc_x509.c: RSA roots of
 *                     Let's Encrypt, ZeroSSL / Sectigo, Google, DigiCert, GlobalSign), the server name
 *                     (sni, else server), validity (needs the clock: no connection before NTP);
 *                     a verified chain is remembered (8 entries) until it expires.
 *   fingerprint:      the SHA-256 of its certificate (hex, ':' allowed), instead of the chain.
 *   then (both)       CertificateVerify: rsa_pss_rsae_sha256/384/512 under the certificate's key
 *                     (proves the server holds it). RSA keys only (ECDSA certificates: not yet).
 *   skip-cert-verify  no check at all (anyone on the path can take the password and the traffic).
 * Trojan: the first application data = hex(SHA-224(password)) CRLF | cmd 1 (CONNECT) | SOCKS5
 * address | CRLF | payload; the server answers with the destination's bytes (no header).
 * Config (mihomo): type: trojan, password, sni (or servername), skip-cert-verify, fingerprint, alpn
 * (default none, as Surge and sing-box: servers sharing port 443 with a web site may send clients
 * that offer h2 / http/1.1 to the site), network: tcp; udp, client-fingerprint: ignored (no UDP
 * over Trojan yet).
 */
#include <stddef.h>
#include <string.h>
#include "pc_proto.h"
#include "pc_aead.h"
#include "pc_crypto.h"
#include "pc_tls13.h"
#include "pc_x509.h"

#define REC_MAX     16384                /* Plaintext per record. */
#define REC_OVH     (5 + 1 + 16)         /* Header, content type, tag. */
#define CH_MAX      512
#define HS_MSG_MAX  (64 * 1024)          /* Server handshake messages (certificate chains). */
#define KEY_MAX     512                  /* RSA-4096 */

typedef struct {
    char    pw[56];                      /* hex SHA-224 of the password */
    uint8_t pin[32], have_pin, skip, have_pw, alpn_len, alpn_set;
    uint8_t alpn[40];                    /* ALPN protocol list (length-prefixed names). */
    char    sni[128];
} tj_cfg_t;

/* Handshake state (heap, freed once the handshake is done). */
typedef struct {
    uint8_t  eph[32];
    uint8_t  hl, got, key_e_len;         /* Hash length (0: suite not known yet); messages seen. */
    uint8_t  waiting;                    /* ClientHello made, X25519 with the server's share to come. */
    uint16_t ch_len, key_n_len;
    uint32_t msg_len, msg_cap;
    pc_sha256_t t256;
    pc_sha512_t t384;
    hk_t     k_hs, k_shs;                /* Handshake secret, server handshake traffic secret. */
    uint8_t  c_hs[48];                   /* Client handshake traffic secret. */
    uint8_t  key_n[KEY_MAX], key_e[8];   /* The server certificate's key. */
    uint8_t *msg;                        /* Handshake messages being assembled (heap, grows). */
    uint8_t  ch[CH_MAX];
} tj_hs_t;

enum { PH_SH, PH_ENC, PH_DONE };

typedef struct {
    /* What rx() / tx() steps change (snap_size). */
    uint8_t  rx_body, phase, ch_sent, fin_sent, req_sent;
    uint8_t  rx_hdr[5];
    uint16_t rx_len;
    uint64_t tx_seq, rx_seq;
    /* Set once, or in handshake rx() steps (they produce no output: never undone). */
    tj_hs_t *hs;
    const tj_cfg_t *cfg;
    const pc_aead_alg_t *alg;
    const char *host;                    /* Server name checked (cfg->sni). */
    uint8_t  fin_len;
    uint16_t req_len;
    uint8_t  tx_key[32], tx_iv[12], rx_key[32], rx_iv[12];
    uint8_t  fin[6 + REC_OVH + 4 + 48];  /* ChangeCipherSpec | client Finished record. */
    uint8_t  req[56 + 2 + 1 + 1 + 1 + 255 + 2 + 2];
} tj_sess_t;

/* Last failure (diagnostics) and counters: handshakes done, chains verified, chains from the cache. */
const char *pc_trojan_error = "";
uint32_t pc_trojan_stats[3];
/* Cost of the last certificate chain check (a cache miss) and of the last CertificateVerify, in
 * cycles of the platform's counter (the router's pc_cycles(); 0 where there is none). */
uint32_t pc_trojan_cycles[2];
uint32_t pc_cycles(void);
__attribute__((weak)) uint32_t pc_cycles(void) { return 0; }

static inline void st16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void st24(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 16); st16(p + 1, v); }
static inline uint16_t ld16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline size_t ld24(const uint8_t *p) { return (size_t)p[0] << 16 | (size_t)ld16(p + 1); }
static inline uint8_t *p16(uint8_t *o, unsigned v) { st16(o, v); return o + 2; }

static int fail(const char *why) { pc_trojan_error = why; return -1; }

/* Key schedule, transcript, records ---------------------------------------------------------------- */

static void traffic_keys(const tj_sess_t *s, const hk_t *secret, uint8_t *key, uint8_t *iv) {
    expand_label(secret, "key", NULL, 0, key, s->alg->key_len);
    expand_label(secret, "iv", NULL, 0, iv, 12);
}

/* Transcript: both hashes until the ServerHello picks one. */
static void tr_add(tj_hs_t *h, const uint8_t *m, size_t n) {
    if (h->hl != 48) pc_sha256_update(&h->t256, m, n);
    if (h->hl != 32) pc_sha512_update(&h->t384, m, n);
}
static void tr_peek(const tj_hs_t *h, uint8_t *out) {
    th_t t;
    t.hl = h->hl;
    if (h->hl == 32) t.a = h->t256; else t.b = h->t384;
    th_final(&t, out);
}

static size_t rec_seal(tj_sess_t *s, uint8_t *r, const uint8_t *p, size_t n, uint8_t type) {
    uint8_t nonce[12];
    r[0] = 0x17; r[1] = 3; r[2] = 3; st16(r + 3, n + 1 + 16);
    if (p != r + 5) memmove(r + 5, p, n);
    r[5 + n] = type;
    rec_nonce(s->tx_iv, s->tx_seq++, nonce);
    s->alg->seal(s->tx_key, nonce, r, 5, r + 5, n + 1, r + 5, r + 6 + n);
    return n + REC_OVH;
}

static long rec_open(tj_sess_t *s, uint8_t *b, size_t n) {
    uint8_t nonce[12];
    if (n < 17) return -1;
    rec_nonce(s->rx_iv, s->rx_seq, nonce);
    if (s->alg->open(s->rx_key, nonce, s->rx_hdr, 5, b, n - 16, b + n - 16, b)) return -1;
    s->rx_seq++;
    size_t k = n - 16;
    while (k && !b[k - 1]) k--;                         /* Padding. */
    return k ? (long)k : -1;
}

/* Configuration ------------------------------------------------------------------------------------ */

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int is_ipv4(const char *s) {
    int dots = 0;
    for (; *s; s++) { if (*s == '.') dots++; else if (*s < '0' || *s > '9') return 0; }
    return dots == 3;
}

static int prep_on, hs_waiting;          /* (Key pairs prepared ahead: below.) */

static int tj_configure(pc_outbound_t *ob, const char *key, const char *val, const char **msg) {
    tj_cfg_t *c = ob->cfg;
    if (!c) {
        c = ob->cfg = pc_alloc(sizeof(*c));
        if (!c) { *msg = "out of memory"; return -1; }
        memset(c, 0, sizeof(*c));
    }
    if (!key) {
        if (!c->have_pw) { *msg = "trojan: password is required"; return -1; }
        prep_on = 1;
        if (!c->sni[0]) {
            if (strlen(ob->server) >= sizeof(c->sni)) { *msg = "trojan: server name too long"; return -1; }
            strcpy(c->sni, ob->server);
        }
        return 0;
    }
    if (!strcmp(key, "password")) {
        static const char hx[] = "0123456789abcdef";
        uint8_t d[32];
        pc_sha256_t t;
        pc_sha224_init(&t); pc_sha256_update(&t, (const uint8_t *)val, strlen(val)); pc_sha256_final(&t, d);
        for (int i = 0; i < 28; i++) { c->pw[2 * i] = hx[d[i] >> 4]; c->pw[2 * i + 1] = hx[d[i] & 15]; }
        c->have_pw = 1;
    } else if (!strcmp(key, "sni") || !strcmp(key, "servername")) {
        if (strlen(val) >= sizeof(c->sni)) { *msg = "trojan: sni too long"; return -1; }
        strcpy(c->sni, val);
    } else if (!strcmp(key, "skip-cert-verify")) {
        c->skip = !strcmp(val, "true");
    } else if (!strcmp(key, "fingerprint")) {
        int n = 0;
        for (const char *p = val; *p; p++) {
            if (*p == ':') continue;
            int v = hexval(*p);
            if (v < 0 || n == 64) { n = -1; break; }
            c->pin[n / 2] = (uint8_t)(n & 1 ? c->pin[n / 2] | v : v << 4);
            n++;
        }
        if (n != 64) { *msg = "trojan: fingerprint must be the SHA-256 of the certificate (64 hex digits)"; return -1; }
        c->have_pin = 1;
    } else if (!strcmp(key, "alpn")) {
        size_t l = strlen(val);
        if (!c->alpn_set) { c->alpn_len = 0; c->alpn_set = 1; }
        if (!l) return 0;
        if (l > 32 || c->alpn_len + 1 + l > sizeof(c->alpn)) { *msg = "trojan: alpn: too long"; return -1; }
        c->alpn[c->alpn_len++] = (uint8_t)l; memcpy(c->alpn + c->alpn_len, val, l); c->alpn_len = (uint8_t)(c->alpn_len + l);
    } else if (!strcmp(key, "network")) {
        if (strcmp(val, "tcp")) { *msg = "trojan: only network: tcp is supported (no ws / grpc)"; return -1; }
    }
    return 0;
}

/* Prepared key pairs X25519(eph, 9) (once a Trojan outbound is configured), made on the engine
 * from the main loop as VLESS's: a ClientHello then needs no scalar multiplication (~2.5 ms, which
 * held up the loop and the connection). The engine is free for whichever plug-in starts first: a
 * start fails while the other's runs, so each polls only what it started. ----------------------- */

#define PREP_N 4
static struct { uint8_t eph[32], pub[32]; } prep[PREP_N];
static uint8_t prep_eph[32];
static int prep_n, prep_step, prep_eph_set;

int pc_trojan_prepare(void) {
    static const uint8_t nine[32] = {9};
    if (!pc_x25519_start || !prep_on) return 0;
    if (prep_step) {
        uint8_t r[32];
        int st = pc_x25519_poll(r);
        if (!st) return 0;                                        /* (Running.) */
        if (st > 0 && prep_n < PREP_N) {
            memcpy(prep[prep_n].eph, prep_eph, 32); memcpy(prep[prep_n].pub, r, 32); prep_n++;
        }
        memset(prep_eph, 0, 32); memset(r, 0, 32); prep_step = prep_eph_set = 0;
        return 1;
    }
    /* Not while a handshake waits for the server's share: its X25519 would wait for this one. */
    if (prep_n == PREP_N || hs_waiting) return 0;
    if (!prep_eph_set) { pc_random(prep_eph, 32); prep_eph_set = 1; }   /* (Kept while busy.) */
    if (pc_x25519_start(prep_eph, nine) != 0) return 0;                /* (VLESS's running.) */
    prep_step = 1;
    return 1;
}

static void take_keypair(uint8_t eph[32], uint8_t pub[32]) {
    if (prep_n) {
        prep_n--;
        memcpy(eph, prep[prep_n].eph, 32); memcpy(pub, prep[prep_n].pub, 32);
        memset(&prep[prep_n], 0, sizeof(prep[0]));
        return;
    }
    pc_random(eph, 32);
    pc_x25519_base(pub, eph);
}

/* ClientHello: TLS 1.3 only, X25519, RSA signature algorithms (the only keys checked). ------------- */

static void build_ch(tj_sess_t *s, tj_hs_t *h) {
    static const uint16_t sigalgs[6] = { 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601 };
    const tj_cfg_t *c = s->cfg;
    uint8_t pub[32];
    take_keypair(h->eph, pub);
    h->waiting = 1; hs_waiting++;
    uint8_t *r = h->ch, *o = r + 9, *el;
    o = p16(o, 0x0303);
    pc_random(o, 32); o += 32;
    *o++ = 32; pc_random(o, 32); o += 32;                /* (Middlebox compatibility.) */
    o = p16(o, 6); o = p16(o, 0x1301); o = p16(o, 0x1302); o = p16(o, 0x1303);
    *o++ = 1; *o++ = 0;
    el = o; o += 2;
    if (!is_ipv4(s->host)) {
        size_t l = strlen(s->host);
        o = p16(o, 0x0000); o = p16(o, l + 5); o = p16(o, l + 3); *o++ = 0; o = p16(o, l);
        memcpy(o, s->host, l); o += l;
    }
    o = p16(o, 0x000a); o = p16(o, 4); o = p16(o, 2); o = p16(o, 0x001d);
    o = p16(o, 0x000d); o = p16(o, 2 + 12); o = p16(o, 12);
    for (int i = 0; i < 6; i++) o = p16(o, sigalgs[i]);
    if (c->alpn_len) {
        o = p16(o, 0x0010); o = p16(o, c->alpn_len + 2u); o = p16(o, c->alpn_len);
        memcpy(o, c->alpn, c->alpn_len); o += c->alpn_len;
    }
    o = p16(o, 0x0033); o = p16(o, 2 + 4 + 32); o = p16(o, 4 + 32);
    o = p16(o, 0x001d); o = p16(o, 32); memcpy(o, pub, 32); o += 32;
    o = p16(o, 0x002b); o = p16(o, 3); *o++ = 2; o = p16(o, 0x0304);
    o = p16(o, 0x002d); o = p16(o, 2); *o++ = 1; *o++ = 1;
    st16(el, (size_t)(o - el - 2));
    size_t mlen = (size_t)(o - (r + 5));
    r[0] = 0x16; r[1] = 3; r[2] = 1; st16(r + 3, mlen);
    r[5] = 1; st24(r + 6, mlen - 4);
    h->ch_len = (uint16_t)(o - r);
}

/* Server handshake --------------------------------------------------------------------------------- */

static int server_hello(tj_sess_t *s, const uint8_t *b, size_t n) {
    tj_hs_t *h = s->hs;
    if (n < 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 || b[0] != 2 || ld24(b + 1) + 4 != n) return fail("bad ServerHello");
    const uint8_t *p = b + 4, *e = b + n, *key = NULL;
    if (ld16(p) != 0x0303) return fail("bad ServerHello");
    p += 2 + 32;
    if (*p != 32 || memcmp(p + 1, h->ch + 9 + 2 + 32 + 1, 32)) return fail("bad ServerHello");
    p += 33;
    uint16_t suite = ld16(p);
    p += 2;
    if (*p++ != 0 || ld16(p) != (size_t)(e - p - 2)) return fail("bad ServerHello");
    p += 2;
    int v13 = 0;
    while (e - p >= 4) {
        uint16_t t = ld16(p), l = ld16(p + 2);
        p += 4;
        if (l > e - p) return fail("bad ServerHello");
        if (t == 0x002b && l == 2 && ld16(p) == 0x0304) v13 = 1;
        if (t == 0x0033 && l == 36 && ld16(p) == 0x001d && ld16(p + 2) == 32) key = p + 4;
        p += l;
    }
    if (!v13) return fail("server does not speak TLS 1.3");
    if (!key) return fail("server asked for another key share (HelloRetryRequest: unsupported)");
    const char *an;
    int hl = 32;
    if (suite == 0x1301) an = "aes-128-gcm";
    else if (suite == 0x1302) { an = "aes-256-gcm"; hl = 48; }
    else if (suite == 0x1303) an = "chacha20-ietf-poly1305";
    else return fail("bad cipher suite");
    s->alg = pc_aead_find(an, pc_prefer_hw);
    if (!s->alg) return fail("cipher suite not compiled in");
    h->hl = (uint8_t)hl;
    tr_add(h, h->ch + 5, (size_t)h->ch_len - 5);         /* (Only now: the one hash.) */
    tr_add(h, b, n);
    uint8_t shared[32], th[48], salt[48], sec[48];
    pc_x25519(shared, h->eph, key);
    memset(h->eph, 0, 32);
    if (h->waiting) { h->waiting = 0; hs_waiting--; }
    early_derived(hl, salt);
    hmac(hl, salt, (size_t)hl, shared, 32, sec);                      /* HKDF-Extract */
    memset(shared, 0, sizeof(shared));
    tr_peek(h, th);
    hk_init(&h->k_hs, hl, sec, (size_t)hl);
    expand_label(&h->k_hs, "c hs traffic", th, (size_t)hl, h->c_hs, (size_t)hl);
    expand_label(&h->k_hs, "s hs traffic", th, (size_t)hl, sec, (size_t)hl);
    hk_init(&h->k_shs, hl, sec, (size_t)hl);
    traffic_keys(s, &h->k_shs, s->rx_key, s->rx_iv);
    memset(sec, 0, sizeof(sec));
    s->rx_seq = 0;
    s->phase = PH_ENC;
    return 0;
}

/* Chains verified: SHA-256(server name | NUL | certificate_list) until the first expiry. */
#define VC_N 8
static struct { uint8_t h[32]; int64_t expires; } vcache[VC_N];
static int vc_next;

/* Certificate: the chain (or fingerprint); keeps the server's RSA key for the CertificateVerify. */
static int cert_check(tj_sess_t *s, const uint8_t *b, size_t n) {
    const tj_cfg_t *c = s->cfg;
    tj_hs_t *h = s->hs;
    const uint8_t *der[8];
    size_t len[8], ll;
    int k = 0;
    if (n < 4 || b[0] != 0 || (ll = ld24(b + 1)) + 4 != n) return fail("bad Certificate message");
    for (const uint8_t *p = b + 4, *e = p + ll; p < e; ) {
        if (e - p < 3) return fail("bad Certificate message");
        size_t cl = ld24(p);
        p += 3;
        if (cl > (size_t)(e - p) || (size_t)(e - p) - cl < 2) return fail("bad Certificate message");
        if (k < 8) { der[k] = p; len[k] = cl; k++; }
        p += cl;
        size_t xl = ld16(p);
        p += 2;
        if (xl > (size_t)(e - p)) return fail("bad Certificate message");
        p += xl;
    }
    if (!k) return fail("no server certificate");
    if (c->skip) return 0;
    if (c->have_pin) {
        uint8_t d[32];
        pc_sha256(der[0], len[0], d);
        if (pc_memneq(d, c->pin, 32)) return fail("server certificate fingerprint mismatch");
    } else {
        uint8_t d[32];
        pc_sha256_t t;
        int64_t now = pc_time(), exp;
        int hit = 0;
        pc_sha256_init(&t);
        pc_sha256_update(&t, (const uint8_t *)s->host, strlen(s->host) + 1);
        pc_sha256_update(&t, b + 4, ll);
        pc_sha256_final(&t, d);
        for (int i = 0; i < VC_N; i++) if (!memcmp(vcache[i].h, d, 32) && now <= vcache[i].expires) hit = 1;
        if (hit) pc_trojan_stats[2]++;
        else {
            const char *why;
            uint32_t t0 = pc_cycles();
            if (pc_x509_verify_chain(der, len, k, s->host, now, &exp, &why) < 0) return fail(why);
            pc_trojan_cycles[0] = pc_cycles() - t0;
            memcpy(vcache[vc_next].h, d, 32); vcache[vc_next].expires = exp;
            vc_next = (vc_next + 1) % VC_N;
            pc_trojan_stats[1]++;
        }
    }
    pc_x509_t leaf;
    if (pc_x509_parse(der[0], len[0], &leaf) < 0) return fail("server certificate: cannot parse");
    if (!leaf.rsa || leaf.n_len > KEY_MAX || leaf.e_len > sizeof(h->key_e))
        return fail("server certificate key is not RSA (ECDSA: not supported yet)");
    memcpy(h->key_n, leaf.n, leaf.n_len); h->key_n_len = (uint16_t)leaf.n_len;
    memcpy(h->key_e, leaf.e, leaf.e_len); h->key_e_len = (uint8_t)leaf.e_len;
    return 0;
}

static void digest(int hl, const uint8_t *m, size_t n, uint8_t *out) {
    if (hl == 32) { pc_sha256(m, n, out); return; }
    pc_sha512_t c;
    uint8_t f[64];
    if (hl == 48) pc_sha384_init(&c); else pc_sha512_init(&c);
    pc_sha512_update(&c, m, n); pc_sha512_final(&c, f);
    memcpy(out, f, (size_t)hl);
}

/* CertificateVerify: the server's signature over the transcript through its Certificate. */
static int cv_check(tj_sess_t *s, const uint8_t *b, size_t n) {
    tj_hs_t *h = s->hs;
    if (s->cfg->skip) return 0;
    if (n < 4 || (size_t)ld16(b + 2) + 4 != n) return fail("bad CertificateVerify");
    uint16_t alg = ld16(b);
    int hl = alg == 0x0804 ? 32 : alg == 0x0805 ? 48 : alg == 0x0806 ? 64 : 0;
    if (!hl) return fail("server signature algorithm not supported");
    uint8_t m[64 + 34 + 48], d[64];
    uint32_t t0 = pc_cycles();
    memset(m, 0x20, 64);
    memcpy(m + 64, "TLS 1.3, server CertificateVerify", 34);         /* (With its NUL.) */
    tr_peek(h, m + 98);
    digest(hl, m, 98 + h->hl, d);
    if (pc_rsa_verify_pss(h->key_n, h->key_n_len, h->key_e, h->key_e_len, hl, d, b + 4, n - 4) < 0)
        return fail("server signature (CertificateVerify) invalid");
    pc_trojan_cycles[1] = pc_cycles() - t0;
    return 0;
}

/* One server handshake message: 0, 1 after the Finished (client flight and keys ready), -1. */
static int hs_msg(tj_sess_t *s, const uint8_t *m, size_t ml) {
    tj_hs_t *h = s->hs;
    int hl = h->hl;
    uint8_t th[48], fk[48], v[48];
    switch (m[0]) {
    case 8:  if (h->got != 0) return fail("unexpected EncryptedExtensions"); h->got = 1; break;
    case 13: return fail("server asks for a client certificate");
    case 11: if (h->got != 1 || cert_check(s, m + 4, ml - 4) < 0) return -1; h->got = 2; break;
    case 15: if (h->got != 2 || cv_check(s, m + 4, ml - 4) < 0) return -1; h->got = 3; break;
    case 20: {                                                           /* Finished */
        if (h->got != 3 || ml != 4 + (size_t)hl) return fail("unexpected Finished");
        hk_t k, km;
        tr_peek(h, th);
        expand_label(&h->k_shs, "finished", NULL, 0, fk, (size_t)hl);
        hmac(hl, fk, (size_t)hl, th, (size_t)hl, v);
        if (pc_memneq(v, m + 4, (size_t)hl)) return fail("server Finished invalid");
        tr_add(h, m, ml);
        tr_peek(h, th);
        uint8_t d[48], z[48] = {0}, master[48], sec[48], fin[4 + 48];
        hash_empty(hl, d);
        expand_label(&h->k_hs, "derived", d, (size_t)hl, d, (size_t)hl);
        hmac(hl, d, (size_t)hl, z, (size_t)hl, master);                  /* HKDF-Extract */
        hk_init(&k, hl, h->c_hs, (size_t)hl);
        expand_label(&k, "finished", NULL, 0, fk, (size_t)hl);
        fin[0] = 20; st24(fin + 1, (size_t)hl);
        hmac(hl, fk, (size_t)hl, th, (size_t)hl, fin + 4);
        memcpy(s->fin, "\x14\x03\x03\x00\x01\x01", 6);
        traffic_keys(s, &k, s->tx_key, s->tx_iv);
        s->tx_seq = 0;
        s->fin_len = (uint8_t)(6 + rec_seal(s, s->fin + 6, fin, 4 + (size_t)hl, 0x16));
        hk_init(&km, hl, master, (size_t)hl);
        expand_label(&km, "c ap traffic", th, (size_t)hl, sec, (size_t)hl);
        hk_init(&k, hl, sec, (size_t)hl);
        traffic_keys(s, &k, s->tx_key, s->tx_iv);
        expand_label(&km, "s ap traffic", th, (size_t)hl, sec, (size_t)hl);
        hk_init(&k, hl, sec, (size_t)hl);
        traffic_keys(s, &k, s->rx_key, s->rx_iv);
        s->tx_seq = s->rx_seq = 0;
        memset(master, 0, sizeof(master)); memset(sec, 0, sizeof(sec));
        memset(&k, 0, sizeof(k)); memset(&km, 0, sizeof(km));
        pc_trojan_stats[0]++;
        return 1;
    }
    default: return fail("unexpected handshake message");
    }
    tr_add(h, m, ml);
    return 0;
}

/* Handshake bytes of a record (messages may span records; certificate chains: several KB). */
static int hs_bytes(tj_sess_t *s, const uint8_t *p, size_t n) {
    tj_hs_t *h = s->hs;
    if (h->msg_len + n > h->msg_cap) {
        size_t cap = h->msg_cap ? h->msg_cap : 4096;
        while (cap < h->msg_len + n) cap *= 2;
        if (cap > HS_MSG_MAX) return fail("server handshake too large");
        uint8_t *m = pc_alloc(cap);
        if (!m) return fail("out of memory");
        if (h->msg_len) memcpy(m, h->msg, h->msg_len);
        if (h->msg) pc_free(h->msg);
        h->msg = m; h->msg_cap = (uint32_t)cap;
    }
    memcpy(h->msg + h->msg_len, p, n);
    h->msg_len += (uint32_t)n;
    size_t off = 0;
    while (h->msg_len - off >= 4) {
        size_t ml = 4 + ld24(h->msg + off + 1);
        if (ml > HS_MSG_MAX) return fail("server handshake too large");
        if (h->msg_len - off < ml) break;
        int r = hs_msg(s, h->msg + off, ml);
        if (r < 0) return -1;
        off += ml;
        if (r == 1) return off == h->msg_len ? 1 : fail("data after the server Finished");
    }
    memmove(h->msg, h->msg + off, h->msg_len - off);
    h->msg_len -= (uint32_t)off;
    return 0;
}

static void hs_free(tj_sess_t *s) {
    if (!s->hs) return;
    if (s->hs->waiting) hs_waiting--;
    if (s->hs->msg) pc_free(s->hs->msg);
    memset(s->hs, 0, offsetof(tj_hs_t, key_n));          /* (Keys.) */
    pc_free(s->hs);
    s->hs = NULL;
}

/* Plug-in ------------------------------------------------------------------------------------------ */

static int tj_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    tj_sess_t *s = s_;
    memset(s, 0, sizeof(*s));
    if (!dst) return -1;
    s->cfg = ob->cfg;
    s->host = s->cfg->sni;
    if (!s->cfg->skip && !s->cfg->have_pin && pc_time() <= 0) return fail("clock not set yet (certificate validity)");
    uint8_t *o = s->req;
    memcpy(o, s->cfg->pw, 56); o += 56;
    *o++ = '\r'; *o++ = '\n'; *o++ = 1;
    o += pc_target_encode(dst, o);
    *o++ = '\r'; *o++ = '\n';
    s->req_len = (uint16_t)(o - s->req);
    s->hs = pc_alloc(sizeof(tj_hs_t));
    if (!s->hs) return -1;
    memset(s->hs, 0, sizeof(tj_hs_t));
    pc_sha256_init(&s->hs->t256);
    pc_sha384_init(&s->hs->t384);
    build_ch(s, s->hs);
    return 0;
}

static void tj_fini(void *s_) { hs_free(s_); }

/* Plaintext that fits `cap` bytes of records after what must go first. */
static size_t tj_tx_max(void *s_, size_t cap) {
    tj_sess_t *s = s_;
    if (s->phase != PH_DONE) return 0;
    size_t pre = s->fin_sent ? 0 : s->fin_len, hdr = s->req_sent ? 0 : s->req_len;
    if (cap <= pre + REC_OVH + hdr) return 0;
    size_t o = cap - pre, full = o / (REC_MAX + REC_OVH), rem = o % (REC_MAX + REC_OVH);
    size_t p = full * REC_MAX + (rem > REC_OVH ? rem - REC_OVH : 0);
    return p > hdr ? p - hdr : 0;
}

static size_t tj_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    tj_sess_t *s = s_;
    if (s->phase != PH_DONE) {                           /* ClientHello */
        if (len || s->ch_sent || !s->hs || cap < s->hs->ch_len) return 0;
        memcpy(out, s->hs->ch, s->hs->ch_len);
        s->ch_sent = 1;
        return s->hs->ch_len;
    }
    size_t pre = s->fin_sent ? 0 : s->fin_len, hdr = s->req_sent ? 0 : s->req_len, total = hdr + len;
    if (!pre && !total) return 0;
    if (pre + total + REC_OVH * ((total + REC_MAX - 1) / REC_MAX) > cap) return 0;
    size_t o = 0;
    if (pre) { memcpy(out, s->fin, pre); o = pre; s->fin_sent = 1; }
    if (len && pc_aead_sg_is(in, len)) {                 /* Scattered input (tx_sg()). */
        static const uint8_t appdata = 0x17;
        if (!hdr && len <= REC_MAX && !pc_aead_sg_append(&appdata, 1)) {
            uint8_t *r = out + o, nonce[12];          /* One record, read by the AEAD where it is. */
            r[0] = 0x17; r[1] = 3; r[2] = 3; st16(r + 3, len + 1 + 16);
            rec_nonce(s->tx_iv, s->tx_seq++, nonce);
            s->alg->seal(s->tx_key, nonce, r, 5, in, len + 1, r + 5, r + 6 + len);
            return o + len + REC_OVH;
        }
        pc_aead_sg_gather();
    }
    while (total) {
        size_t n = total < REC_MAX ? total : REC_MAX;
        uint8_t *p = out + o + 5;
        if (hdr) memcpy(p, s->req, hdr);
        memcpy(p + hdr, in, n - hdr);
        o += rec_seal(s, out + o, p, n, 0x17);
        in += n - hdr; total -= n;
        hdr = 0; s->req_sent = 1;
    }
    return o;
}

static int tj_tx_sg(void *s_) {
    tj_sess_t *s = s_;
    return s->phase == PH_DONE && s->fin_sent && s->req_sent;
}

static int tj_tx_want(void *s_) {
    tj_sess_t *s = s_;
    return s->phase == PH_DONE && (!s->fin_sent || !s->req_sent);
}

static int tj_rx_sg(void *s_) {
    tj_sess_t *s = s_;
    return s->rx_body && s->phase == PH_DONE;
}

static size_t tj_rx_need(void *s_) {
    tj_sess_t *s = s_;
    return s->rx_body ? s->rx_len : 5;
}

static long tj_rx(void *s_, uint8_t *b, size_t n, uint8_t **out, size_t *out_len) {
    tj_sess_t *s = s_;
    *out_len = 0;
    if (!s->rx_body) {                                   /* Record header. */
        uint16_t l = ld16(b + 3);
        if (s->phase == PH_SH && b[0] == 0x15) return fail("server refused the handshake (alert)");
        if (b[1] != 3 || !l || l > REC_MAX + 256) return fail("bad record");
        memcpy(s->rx_hdr, b, 5);
        s->rx_len = l; s->rx_body = 1;
        return 5;
    }
    s->rx_body = 0;
    uint8_t type = s->rx_hdr[0];
    if (s->phase != PH_DONE) {
        if (type == 0x14) return n == 1 && b[0] == 1 ? (long)n : -1;   /* (Middlebox compatibility.) */
        if (s->phase == PH_SH) return type == 0x16 && server_hello(s, b, n) == 0 ? (long)n : -1;
        if (type != 0x17) return fail("unexpected record during the handshake");
        long k = rec_open(s, b, n);
        if (k < 0) return fail("bad handshake record");
        if (b[k - 1] == 0x15) return fail("server alert during the handshake");
        if (b[k - 1] != 0x16) return fail("unexpected record during the handshake");
        int r = hs_bytes(s, b, (size_t)k - 1);
        if (r < 0) return -1;
        if (r == 1) { hs_free(s); s->phase = PH_DONE; }
        return (long)n;
    }
    if (type != 0x17) return -1;
    long k = rec_open(s, b, n);
    if (k < 0) return -1;
    uint8_t it = b[--k];
    if (it == 0x16) return b[0] == 24 ? -1 : (long)n;   /* NewSessionTicket (KeyUpdate: unsupported). */
    if (it == 0x15) return k == 2 && b[1] == 0 ? (long)n : -1;          /* close_notify */
    if (it != 0x17) return -1;
    *out = b; *out_len = (size_t)k;
    return (long)n;
}

const pc_proto_t pc_proto_trojan = {
    .type = "trojan", .sess_size = sizeof(tj_sess_t), .snap_size = offsetof(tj_sess_t, hs),
    .configure = tj_configure, .init = tj_init, .tx_max = tj_tx_max, .tx = tj_tx,
    .rx_need = tj_rx_need, .rx = tj_rx, .rx_sg = tj_rx_sg, .tx_sg = tj_tx_sg, .fini = tj_fini, .tx_want = tj_tx_want,
    .rx_step_max = 5 + REC_MAX + 256,
};
