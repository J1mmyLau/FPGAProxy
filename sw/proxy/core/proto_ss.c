/*
 * proxy-core plug-in: Shadowsocks, TCP.
 *
 * AEAD (SIP004/SIP007): chacha20-ietf-poly1305, aes-128-gcm, aes-256-gcm
 *   stream = salt | chunk*,  chunk = seal(len16be) tag | seal(payload) tag,  payload <= 0x3FFF
 *   subkey = HKDF-SHA1(key = EVP_BytesToKey(password), salt, info = "ss-subkey"),
 *   nonce = LE counter from 0. The first payload starts with the SOCKS5 address of the target.
 *
 * 2022 (SIP022): 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305
 *   password = base64 PSK; subkey = BLAKE3-derive_key("shadowsocks 2022 session subkey", PSK|salt)
 *   request  = salt | seal(type 0, timestamp64, varlen16) | seal(address, padlen16, padding,
 *              initial payload) | chunks (payload <= 0xFFFF)
 *   response = salt | seal(type 1, timestamp64, request salt, len16) | seal(payload) | chunks
 *   The client checks the response type, timestamp (+-30 s) and that it echoes our salt.
 *
 * UDP (one packet per datagram):
 *   AEAD: salt | seal(subkey(salt), nonce 0, address | payload)
 *   2022 AES: AES-ECB(PSK, session id64 | packet id64) | seal(subkey(PSK | session id),
 *             nonce = header[4:16], type | timestamp | [client session id] | padlen16 | padding |
 *             address | payload)
 *   2022 ChaCha: nonce24 | XChaCha20-Poly1305(PSK, session id | packet id | the same body)
 */
#include <stddef.h>
#include <string.h>
#include "pc_proto.h"
#include "pc_aead.h"
#include "pc_crypto.h"

#define TAG            16
#define MAX_PAYLOAD    0x3fff
#define MAX_PAYLOAD22  0xffff
#define MAX_PADDING22  900
#define TIME_SKEW22    30

typedef struct {
    const pc_aead_alg_t *alg;
    char    cipher[40];
    char    password[128];
    uint8_t key[32];
    uint8_t key_len;
    uint8_t v2022, xchacha;
    pc_aes_t hdr_aes;                    /* 2022 AES UDP: separate header cipher (key = PSK). */
} ss_cfg_t;

enum { RX_SALT, RX_HDR22, RX_LEN, RX_PAYLOAD };

typedef struct {
    /* What an rx() / tx() step changes (snap_size: saved before a step, restored when its output
     * could not be queued). */
    uint8_t  tx_started, rx_state;
    uint16_t hdr_len;
    uint32_t rx_plen;
    uint8_t  tx_nonce[12], rx_nonce[12];
    /* Set once, or re-derived identically when a step is replayed (subkeys from the salts). */
    const ss_cfg_t *cfg;
    uint8_t  server;
    uint8_t  tx_key[32], rx_key[32];
    uint8_t  salt[32];                   /* Our request salt (2022: echoed by the server). */
    uint8_t  hdr[260];                   /* Target address, sent with the first payload (last). */
} ss_sess_t;

size_t pc_target_encode(const pc_target_t *t, uint8_t *out) {
    size_t n = 0;
    out[n++] = t->atyp;
    if (t->atyp == PC_ATYP_DOMAIN) out[n++] = t->alen;
    memcpy(out + n, t->addr, t->alen); n += t->alen;
    out[n++] = (uint8_t)(t->port >> 8);
    out[n++] = (uint8_t)t->port;
    return n;
}

static void derive(const ss_cfg_t *c, const uint8_t *salt, uint8_t *subkey) {
    if (c->v2022) {
        uint8_t m[64];
        memcpy(m, c->key, c->key_len); memcpy(m + c->key_len, salt, c->key_len);
        pc_blake3_derive_key("shadowsocks 2022 session subkey", m, 2u * c->key_len, subkey, c->key_len);
    } else {
        pc_hkdf_sha1(salt, c->key_len, c->key, c->key_len, (const uint8_t *)"ss-subkey", 9,
                     subkey, c->key_len);
    }
}

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* Config ---------------------------------------------------------------------------------------- */

static int ss_configure(pc_outbound_t *ob, const char *key, const char *val, const char **msg) {
    ss_cfg_t *c = ob->cfg;
    if (!c) {
        c = ob->cfg = pc_alloc(sizeof(*c));
        if (!c) { *msg = "out of memory"; return -1; }
        memset(c, 0, sizeof(*c));
    }
    if (key == NULL) {
        const char *alg = c->cipher;
        if (!strncmp(alg, "2022-blake3-", 12)) { c->v2022 = 1; alg += 12; }
        c->alg = pc_aead_find(alg, pc_prefer_hw);
        if (!c->alg) { *msg = "unsupported cipher (chacha20-ietf-poly1305, aes-128-gcm, aes-256-gcm, 2022-blake3-*)"; return -1; }
        if (!c->password[0]) { *msg = "missing password"; return -1; }
        c->key_len = c->alg->key_len;
        if (c->v2022) {
            if (strchr(c->password, ':')) { *msg = "ss 2022 multi-user (iPSK:uPSK) is not supported"; return -1; }
            if (pc_base64_decode(c->password, c->key, sizeof(c->key)) != c->key_len) {
                *msg = "ss 2022 password must be the base64 key of the cipher's size"; return -1;
            }
            c->xchacha = strstr(alg, "chacha") != NULL;
            if (!c->xchacha) pc_aes_init(&c->hdr_aes, c->key, c->key_len);
        } else {
            pc_evp_bytes_to_key(c->password, c->key, c->key_len);
        }
        return 0;
    }
    if (!strcmp(key, "cipher"))   { strncpy(c->cipher, val, sizeof(c->cipher) - 1); return 0; }
    if (!strcmp(key, "password")) { strncpy(c->password, val, sizeof(c->password) - 1); return 0; }
    if (!strcmp(key, "plugin") && val[0]) { *msg = "ss plugins (obfs, v2ray-plugin...) are not supported"; return -1; }
    return 0;  /* Ignore keys that do not change the TCP stream (udp, udp-over-tcp...). */
}

/* Session --------------------------------------------------------------------------------------- */

static int ss_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    ss_sess_t *s = s_;
    memset(s, 0, sizeof(*s) - sizeof(s->hdr));
    s->cfg = ob->cfg;
    s->server = dst == NULL;
    if (s->cfg->v2022 && (s->server || !pc_time())) return -1;   /* Needs the clock (NTP). */
    s->hdr_len = dst ? (uint16_t)pc_target_encode(dst, s->hdr) : 0;
    s->rx_state = RX_SALT;
    return 0;
}

static size_t ss_tx_max(void *s_, size_t cap) {
    ss_sess_t *s = s_;
    const ss_cfg_t *c = s->cfg;
    size_t maxp = c->v2022 ? MAX_PAYLOAD22 : MAX_PAYLOAD, per = 2 + 2 * TAG;
    if (!s->tx_started) {           /* Salt + header chunk(s): only the first payload piece. */
        size_t fixed = c->key_len + s->hdr_len + (c->v2022 ? 11 + TAG + 2 + TAG : per);
        size_t lim = maxp - s->hdr_len - (c->v2022 ? 2 : 0);
        if (cap <= fixed) return 0;
        return cap - fixed < lim ? cap - fixed : lim;
    }
    if (cap <= per) return 0;
    size_t nfull = cap / (maxp + per), rest = cap - nfull * (maxp + per);
    return nfull * maxp + (rest > per ? rest - per : 0);
}

static size_t seal_chunk(ss_sess_t *s, const uint8_t *in, size_t len, uint8_t *out) {
    const pc_aead_alg_t *a = s->cfg->alg;
    uint8_t l[2];
    put16(l, (uint32_t)len);
    a->seal(s->tx_key, s->tx_nonce, NULL, 0, l, 2, out, out + 2);
    pc_nonce_inc(s->tx_nonce, 12);
    a->seal(s->tx_key, s->tx_nonce, NULL, 0, in, len, out + 2 + TAG, out + 2 + TAG + len);
    pc_nonce_inc(s->tx_nonce, 12);
    return 2 + TAG + len + TAG;
}

/* First output: salt + request header (+ the first payload piece). */
static size_t tx_first(ss_sess_t *s, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    const ss_cfg_t *c = s->cfg;
    const pc_aead_alg_t *a = c->alg;
    size_t kl = c->key_len, o = kl;
    if (c->v2022) {
        size_t pad = 0;
        if (!len) { uint8_t r[2]; pc_random(r, 2); pad = 1 + ((size_t)r[0] << 8 | r[1]) % MAX_PADDING22; }
        size_t vl = s->hdr_len + 2 + pad + len;
        if (kl + 11 + TAG + vl + TAG > cap) return 0;
        pc_random(out, kl);
        memcpy(s->salt, out, kl);
        derive(c, out, s->tx_key);
        uint8_t *f = out + o;
        uint64_t ts = (uint64_t)pc_time();
        f[0] = 0;                                              /* Client stream. */
        for (int i = 0; i < 8; i++) f[1 + i] = (uint8_t)(ts >> (56 - 8 * i));
        put16(f + 9, (uint32_t)vl);
        a->seal(s->tx_key, s->tx_nonce, NULL, 0, f, 11, f, f + 11);
        pc_nonce_inc(s->tx_nonce, 12);
        uint8_t *v = f + 11 + TAG;
        memcpy(v, s->hdr, s->hdr_len);
        put16(v + s->hdr_len, (uint32_t)pad);
        memset(v + s->hdr_len + 2, 0, pad);
        if (len) memmove(v + s->hdr_len + 2 + pad, in, len);
        a->seal(s->tx_key, s->tx_nonce, NULL, 0, v, vl, v, v + vl);
        pc_nonce_inc(s->tx_nonce, 12);
        o += 11 + TAG + vl + TAG;
    } else {
        if (kl + 2 + TAG + s->hdr_len + len + TAG > cap) return 0;
        pc_random(out, kl);
        memcpy(s->salt, out, kl);
        derive(c, out, s->tx_key);
        /* Address header + payload, assembled at its final place and sealed in place. */
        uint8_t *p = out + o + 2 + TAG;
        memcpy(p, s->hdr, s->hdr_len);
        if (len) memmove(p + s->hdr_len, in, len);
        o += seal_chunk(s, p, s->hdr_len + len, out + o);
    }
    s->tx_started = 1;
    s->hdr_len = 0;
    return o;
}

static size_t ss_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    ss_sess_t *s = s_;
    size_t o = 0, maxp = s->cfg->v2022 ? MAX_PAYLOAD22 : MAX_PAYLOAD;
    if (!s->tx_started) {
        if (s->server) {                         /* Server role (tests): salt only. */
            if (cap < s->cfg->key_len) return 0;
            pc_random(out, s->cfg->key_len);
            derive(s->cfg, out, s->tx_key);
            o = s->cfg->key_len;
            s->tx_started = 1;
        } else {
            size_t first = len;
            size_t lim = maxp - s->hdr_len - (s->cfg->v2022 ? 2 : 0);
            if (first > lim) first = lim;
            o = tx_first(s, in, first, out, cap);
            if (!o) return 0;
            in += first; len -= first;
        }
    }
    while (len) {
        size_t n = len < maxp ? len : maxp;
        o += seal_chunk(s, in, n, out + o);
        in += n; len -= n;
    }
    return o;
}

/* Data steps: the input is only read by the AEAD (the salt is not). */
static int ss_rx_sg(void *s_) { return ((ss_sess_t *)s_)->rx_state != RX_SALT; }
static int ss_tx_sg(void *s_) { return ((ss_sess_t *)s_)->tx_started; }

static size_t ss_rx_need(void *s_) {
    ss_sess_t *s = s_;
    switch (s->rx_state) {
    case RX_SALT:  return s->cfg->key_len;
    case RX_HDR22: return 1 + 8 + s->cfg->key_len + 2 + TAG;
    case RX_LEN:   return 2 + TAG;
    default:       return s->rx_plen + TAG;
    }
}

static long ss_rx(void *s_, uint8_t *buf, size_t len, uint8_t **out, size_t *out_len) {
    ss_sess_t *s = s_;
    const ss_cfg_t *c = s->cfg;
    const pc_aead_alg_t *a = c->alg;
    size_t kl = c->key_len;
    (void)len;
    *out_len = 0;
    switch (s->rx_state) {
    case RX_SALT:
        derive(c, buf, s->rx_key);
        s->rx_state = (c->v2022 && !s->server) ? RX_HDR22 : RX_LEN;
        return (long)kl;
    case RX_HDR22: {
        size_t hl = 1 + 8 + kl + 2;
        if (a->open(s->rx_key, s->rx_nonce, NULL, 0, buf, hl, buf + hl, buf)) return -1;
        pc_nonce_inc(s->rx_nonce, 12);
        uint64_t ts = 0;
        for (int i = 0; i < 8; i++) ts = ts << 8 | buf[1 + i];
        int64_t skew = (int64_t)ts - pc_time();
        if (buf[0] != 1 || skew > TIME_SKEW22 || skew < -TIME_SKEW22 || pc_memneq(buf + 9, s->salt, kl))
            return -1;
        s->rx_plen = (uint32_t)buf[9 + kl] << 8 | buf[10 + kl];
        s->rx_state = RX_PAYLOAD;
        return (long)(hl + TAG);
    }
    case RX_LEN:
        if (a->open(s->rx_key, s->rx_nonce, NULL, 0, buf, 2, buf + 2, buf)) return -1;
        pc_nonce_inc(s->rx_nonce, 12);
        s->rx_plen = ((uint32_t)buf[0] << 8 | buf[1]) & (c->v2022 ? MAX_PAYLOAD22 : MAX_PAYLOAD);
        s->rx_state = RX_PAYLOAD;
        return 2 + TAG;
    case RX_PAYLOAD:
        if (a->open(s->rx_key, s->rx_nonce, NULL, 0, buf, s->rx_plen, buf + s->rx_plen, buf)) return -1;
        pc_nonce_inc(s->rx_nonce, 12);
        s->rx_state = RX_LEN;
        *out = buf; *out_len = s->rx_plen;
        return (long)(s->rx_plen + TAG);
    }
    return -1;
}

/* UDP ------------------------------------------------------------------------------------------ */

long pc_target_decode(const uint8_t *p, size_t len, pc_target_t *t) {
    size_t al;
    if (len < 1) return -1;
    memset(t, 0, sizeof(*t));
    t->atyp = p[0];
    if (p[0] == PC_ATYP_IPV4) al = 4;
    else if (p[0] == PC_ATYP_IPV6) al = 16;
    else if (p[0] == PC_ATYP_DOMAIN && len >= 2) { al = p[1]; p++; len--; }
    else return -1;
    if (len < 1 + al + 2) return -1;
    t->alen = (uint8_t)al;
    memcpy(t->addr, p + 1, al);
    t->port = (uint16_t)(p[1 + al] << 8 | p[2 + al]);
    long n = (long)(1 + al + 2 + (t->atyp == PC_ATYP_DOMAIN));
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (t->atyp == PC_ATYP_IPV6 && !memcmp(t->addr, mapped, 12)) {   /* ::ffff:a.b.c.d */
        t->atyp = PC_ATYP_IPV4; t->alen = 4;
        memmove(t->addr, t->addr + 12, 4);
    }
    return n;
}

typedef struct {
    const ss_cfg_t *cfg;
    uint8_t  session[8];                 /* 2022: our session id ... */
    uint64_t packet_id;
    uint8_t  subkey[32];                 /* ... and its subkey (AES variant). */
    uint8_t  srv_session[8], srv_subkey[32], srv_valid;
} ss_udp_t;

static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i)); }

static void session_subkey(const ss_cfg_t *c, const uint8_t id[8], uint8_t *out) {
    uint8_t m[40];
    memcpy(m, c->key, c->key_len); memcpy(m + c->key_len, id, 8);
    pc_blake3_derive_key("shadowsocks 2022 session subkey", m, c->key_len + 8u, out, c->key_len);
}

static int ss_udp_init(void *us_, const pc_outbound_t *ob) {
    ss_udp_t *u = us_;
    memset(u, 0, sizeof(*u));
    u->cfg = ob->cfg;
    if (u->cfg->v2022) {
        if (!pc_time()) return -1;
        pc_random(u->session, 8);
        if (!u->cfg->xchacha) session_subkey(u->cfg, u->session, u->subkey);
    }
    return 0;
}

/* XChaCha20-Poly1305 with the PSK (2022 ChaCha UDP). */
static void xchacha_keys(const ss_cfg_t *c, const uint8_t n24[24], uint8_t key[32], uint8_t nonce[12]) {
    pc_hchacha20(c->key, n24, key);
    memset(nonce, 0, 4); memcpy(nonce + 4, n24 + 16, 8);
}

static size_t ss_udp_encode(void *us_, const pc_target_t *dst, const uint8_t *in, size_t len,
                            uint8_t *out, size_t cap) {
    ss_udp_t *u = us_;
    const ss_cfg_t *c = u->cfg;
    const pc_aead_alg_t *a = c->alg;
    uint8_t key[32], nonce[12];
    size_t kl = c->key_len, o, al;
    if (!c->v2022) {
        if (kl + 1 + 1 + 255 + 2 + len + TAG > cap) return 0;
        pc_random(out, kl);
        derive(c, out, key);
        al = pc_target_encode(dst, out + kl);
        memmove(out + kl + al, in, len);
        memset(nonce, 0, 12);
        a->seal(key, nonce, NULL, 0, out + kl, al + len, out + kl, out + kl + al + len);
        return kl + al + len + TAG;
    }
    size_t hdr = c->xchacha ? 24 : 16;          /* Before the sealed part. */
    if (hdr + 16 + 11 + 1 + 1 + 255 + 2 + len + TAG > cap) return 0;
    uint8_t *b = out + hdr;
    o = 0;
    if (c->xchacha) { memcpy(b, u->session, 8); put64(b + 8, ++u->packet_id); o = 16; }
    b[o++] = 0;                                  /* Client packet. */
    put64(b + o, (uint64_t)pc_time()); o += 8;
    b[o++] = 0; b[o++] = 0;                      /* No padding. */
    o += pc_target_encode(dst, b + o);
    memmove(b + o, in, len); o += len;
    if (c->xchacha) {
        pc_random(out, 24);
        xchacha_keys(c, out, key, nonce);
        a->seal(key, nonce, NULL, 0, b, o, b, b + o);
    } else {
        uint8_t sh[16];
        memcpy(sh, u->session, 8); put64(sh + 8, ++u->packet_id);
        a->seal(u->subkey, sh + 4, NULL, 0, b, o, b, b + o);
        pc_aes_encrypt(&c->hdr_aes, sh, out);
    }
    return hdr + o + TAG;
}

static long ss_udp_decode(void *us_, uint8_t *buf, size_t len, pc_target_t *src, uint8_t **out) {
    ss_udp_t *u = us_;
    const ss_cfg_t *c = u->cfg;
    const pc_aead_alg_t *a = c->alg;
    uint8_t key[32], nonce[12];
    size_t kl = c->key_len, o;
    if (!c->v2022) {
        if (len < kl + TAG + 7) return -1;
        size_t n = len - kl - TAG;
        derive(c, buf, key);
        memset(nonce, 0, 12);
        if (a->open(key, nonce, NULL, 0, buf + kl, n, buf + kl + n, buf + kl)) return -1;
        long al = pc_target_decode(buf + kl, n, src);
        if (al < 0) return -1;
        *out = buf + kl + al;
        return (long)(n - (size_t)al);
    }
    size_t hdr = c->xchacha ? 24 : 16;
    if (len < hdr + TAG + 1 + 8 + 8 + 2 + 7) return -1;
    uint8_t *b = buf + hdr;
    size_t n = len - hdr - TAG;
    if (c->xchacha) {
        xchacha_keys(c, buf, key, nonce);
        if (a->open(key, nonce, NULL, 0, b, n, b + n, b)) return -1;
        o = 16;                                  /* Server session id + packet id. */
    } else {
        uint8_t sh[16];
        pc_aes_decrypt(&c->hdr_aes, buf, sh);
        if (!u->srv_valid || memcmp(u->srv_session, sh, 8)) {
            memcpy(u->srv_session, sh, 8);
            session_subkey(c, sh, u->srv_subkey);
            u->srv_valid = 1;
        }
        if (a->open(u->srv_subkey, sh + 4, NULL, 0, b, n, b + n, b)) return -1;
        o = 0;
    }
    if (n < o + 1 + 8 + 8 + 2) return -1;
    uint64_t ts = 0;
    for (int i = 0; i < 8; i++) ts = ts << 8 | b[o + 1 + i];
    int64_t skew = (int64_t)ts - pc_time();
    if (b[o] != 1 || skew > TIME_SKEW22 || skew < -TIME_SKEW22 || memcmp(b + o + 9, u->session, 8)) return -1;
    o += 1 + 8 + 8;
    size_t pad = (size_t)b[o] << 8 | b[o + 1];
    o += 2 + pad;
    if (o >= n) return -1;
    long al = pc_target_decode(b + o, n - o, src);
    if (al < 0) return -1;
    o += (size_t)al;
    *out = b + o;
    return (long)(n - o);
}

const pc_proto_t pc_proto_ss = {
    .type = "ss", .sess_size = sizeof(ss_sess_t), .snap_size = offsetof(ss_sess_t, cfg),
    .configure = ss_configure, .init = ss_init, .rx_sg = ss_rx_sg, .tx_sg = ss_tx_sg,
    .tx_max = ss_tx_max, .tx = ss_tx, .rx_need = ss_rx_need, .rx = ss_rx,
    .udp_sess_size = sizeof(ss_udp_t), .udp_init = ss_udp_init, .udp_encode = ss_udp_encode,
    .udp_decode = ss_udp_decode,
};
