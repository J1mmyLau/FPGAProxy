/*
 * proxy-core plug-in: VMess (AEAD header, alterId 0), TCP.
 *
 *   cmdKey   = MD5(uuid | "c48619fe-8f02-49e0-b9e9-edf763e17e21")
 *   KDF(k, p1..pn) = nested HMAC-SHA256: H0 = HMAC(key "VMess AEAD KDF"), Hi = HMAC over H(i-1)
 *                    keyed with pi; result Hn(k)
 *   request  = authID | GCM(len16) | nonce8 | GCM(header) | chunks
 *     authID = AES-128(KDF16(cmdKey, "AES Auth ID Encryption"), time64 | rand32 | crc32)
 *     header = ver 1 | bodyIV16 | bodyKey16 | V | options | pad<<4 | security | 0 | cmd 1 |
 *              port16 | atyp(1 ip4, 2 domain, 3 ip6) addr | padding | FNV1a32
 *     header GCM keys/nonces = KDF(cmdKey, "VMess Header AEAD Key[_Length]" / "...Nonce[_Length]",
 *                                  authID, nonce8), AAD = authID
 *   response = GCM(len16) | GCM(V | options | cmd | cmdlen) | chunks, keys from KDF(respKey/IV, ...)
 *              respKey = SHA256(bodyKey)[:16], respIV = SHA256(bodyIV)[:16]
 *   chunk    = (size16 ^ SHAKE128(IV) mask) | AEAD(payload) (key: aes-128-gcm = bodyKey,
 *              chacha20-poly1305 = MD5(k) | MD5(MD5(k)); nonce = count16be | IV[2:12])
 *   cipher: auto (= chacha20-poly1305, the one the FPGA accelerates), aes-128-gcm,
 *           chacha20-poly1305, none (chunked, no encryption), zero (raw stream after the header).
 */
#include <stddef.h>
#include <string.h>
#include "pc_proto.h"
#include "pc_aead.h"
#include "pc_crypto.h"

#define SEC_AES128_GCM 3
#define SEC_CHACHA20   4
#define SEC_NONE       5
#define SEC_ZERO       6
#define OPT_CHUNK_STREAM  0x01
#define OPT_CHUNK_MASKING 0x04
#define MAX_PAYLOAD    8192           /* Per chunk (v2ray writes <= 8 KB chunks, reads <= 32 KB). */
#define TAG            16

typedef struct {
    uint8_t  cmd_key[16];
    pc_aes_t authid_aes;
    uint8_t  sec;
    char     uuid[48], cipher[24];
    const pc_aead_alg_t *alg;     /* Data AEAD (NULL: none / zero). */
} vm_cfg_t;

enum { R_HLEN, R_HDR, R_SIZE, R_DATA, R_RAW };

typedef struct {
    /* What an rx() / tx() step changes (snap_size: saved before a step, restored when its output
     * could not be queued). */
    uint8_t  tx_started, rx_state;
    uint16_t tx_count, rx_count, rx_hlen;
    uint32_t rx_size;
    pc_shake128_t tx_mask, rx_mask;
    /* Set once. */
    const vm_cfg_t *cfg;
    uint8_t  resp_v, overhead, cmd;
    uint16_t tlen;
    uint8_t  req_key[16], req_iv[16], resp_key[16], resp_iv[16];
    uint8_t  tx_dkey[32], rx_dkey[32];
    uint8_t  target[2 + 1 + 1 + 255];  /* port | atyp | addr */
} vm_sess_t;

/* KDF ------------------------------------------------------------------------------------------ */

/* Nested HMACs: level 0 is HMAC-SHA256 keyed "VMess AEAD KDF", level i an HMAC over level i - 1
 * keyed with path[i - 1]. Every hash of level 0 starts with constant blocks: its key's ipad, then
 * the ipad or opad of the level-1 key (the path's string); its outer hashes with its key's opad.
 * Those SHA-256 states are kept (per string): a KDF with three path elements then takes 22 SHA-256
 * blocks instead of 46, the ~240 of a VMess connection ~110 (in software: ~1.6 Mcycles each). */
typedef struct { const char *s; pc_sha256_t ii, io; } kdf_key_t;   /* After K0^ipad | s^ipad / s^opad. */
static pc_sha256_t kdf_o0;                                           /* After K0^opad. */

static const kdf_key_t *kdf_key(const char *s, kdf_key_t *tmp) {
    static kdf_key_t cache[12];
    static int n, o0_ready;
    uint8_t k[64] = {0}, pad[64];
    memcpy(k, "VMess AEAD KDF", 14);
    if (!o0_ready) {
        for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
        pc_sha256_init(&kdf_o0); pc_sha256_update(&kdf_o0, pad, 64);
        o0_ready = 1;
    }
    for (int i = 0; i < n; i++) if (!strcmp(cache[i].s, s)) return &cache[i];
    kdf_key_t *e = n < (int)(sizeof(cache) / sizeof(cache[0])) ? &cache[n++] : tmp;
    e->s = s;
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    pc_sha256_init(&e->ii); pc_sha256_update(&e->ii, pad, 64);
    e->io = e->ii;
    memset(k, 0, sizeof(k)); memcpy(k, s, strlen(s));               /* Strings are <= 64 bytes. */
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    pc_sha256_update(&e->ii, pad, 64);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    pc_sha256_update(&e->io, pad, 64);
    return e;
}

/* Level 0 from a kept state: HMAC_K0(prefix | m). */
static void kdf_h0(const pc_sha256_t *st, const uint8_t *m, size_t mlen, uint8_t out[32]) {
    uint8_t t[32];
    pc_sha256_t c = *st;
    pc_sha256_update(&c, m, mlen); pc_sha256_final(&c, t);
    c = kdf_o0;
    pc_sha256_update(&c, t, 32); pc_sha256_final(&c, out);
}

static void kdf_h(int level, const kdf_key_t *ks, const uint8_t *const *path, const size_t *plen,
                  const uint8_t *m, size_t mlen, uint8_t out[32]) {
    if (level == 1) {                                  /* HMAC_K0(s^opad | HMAC_K0(s^ipad | m)) */
        uint8_t t[32];
        kdf_h0(&ks->ii, m, mlen, t);
        kdf_h0(&ks->io, t, 32, out);
        return;
    }
    uint8_t k[64] = {0}, buf[64 + 320], inner[32];
    memcpy(k, path[level - 1], plen[level - 1]);          /* Keys are <= 64 bytes. */
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x36;
    memcpy(buf + 64, m, mlen);
    kdf_h(level - 1, ks, path, plen, buf, 64 + mlen, inner);
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x5c;
    memcpy(buf + 64, inner, 32);
    kdf_h(level - 1, ks, path, plen, buf, 64 + 32, out);
}

/* KDF(key, s, [a, al], [b, bl]) with one string and up to two binary path elements. */
static void vm_kdf(const uint8_t key[16], const char *s, const uint8_t *a, size_t al,
                   const uint8_t *b, size_t bl, uint8_t out[32]) {
    const uint8_t *path[3] = {(const uint8_t *)s, a, b};
    size_t plen[3] = {strlen(s), al, bl};
    kdf_key_t tmp;
    kdf_h(b ? 3 : 1, kdf_key(s, &tmp), path, plen, key, 16, out);
}

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v); }

/* Config ---------------------------------------------------------------------------------------- */

static int vm_configure(pc_outbound_t *ob, const char *key, const char *val, const char **msg) {
    vm_cfg_t *c = ob->cfg;
    if (!c) {
        c = ob->cfg = pc_alloc(sizeof(*c));
        if (!c) { *msg = "out of memory"; return -1; }
        memset(c, 0, sizeof(*c));
        strcpy(c->cipher, "auto");
    }
    if (key == NULL) {
        uint8_t id[16 + 36], k[16];
        if (pc_uuid_parse(c->uuid, id) < 0) { *msg = "vmess needs a valid uuid"; return -1; }
        memcpy(id + 16, "c48619fe-8f02-49e0-b9e9-edf763e17e21", 36);
        pc_md5(id, sizeof(id), c->cmd_key);
        uint8_t full[32];
        vm_kdf(c->cmd_key, "AES Auth ID Encryption", NULL, 0, NULL, 0, full);
        memcpy(k, full, 16);
        pc_aes_init(&c->authid_aes, k, 16);
        if (!strcmp(c->cipher, "auto") || !strcmp(c->cipher, "chacha20-poly1305")) {
            c->sec = SEC_CHACHA20; c->alg = pc_aead_find("chacha20-poly1305", pc_prefer_hw);
        } else if (!strcmp(c->cipher, "aes-128-gcm")) {
            c->sec = SEC_AES128_GCM; c->alg = pc_aead_find("aes-128-gcm", pc_prefer_hw);
        } else if (!strcmp(c->cipher, "none")) c->sec = SEC_NONE;
        else if (!strcmp(c->cipher, "zero")) c->sec = SEC_ZERO;
        else { *msg = "vmess cipher: auto, aes-128-gcm, chacha20-poly1305, none or zero"; return -1; }
        return 0;
    }
    if (!strcmp(key, "uuid")) strncpy(c->uuid, val, sizeof(c->uuid) - 1);
    else if (!strcmp(key, "cipher")) strncpy(c->cipher, val, sizeof(c->cipher) - 1);
    else if (!strcmp(key, "alterId") && strcmp(val, "0")) { *msg = "only VMess AEAD (alterId: 0) is supported"; return -1; }
    else if (!strcmp(key, "network") && strcmp(val, "tcp")) { *msg = "vmess network: only tcp is supported"; return -1; }
    else if (!strcmp(key, "tls") && !strcmp(val, "true")) { *msg = "vmess over tls is not supported"; return -1; }
    return 0;
}

/* Session --------------------------------------------------------------------------------------- */

static void chacha_key(const uint8_t k[16], uint8_t out[32]) {
    pc_md5(k, 16, out);
    pc_md5(out, 16, out + 16);
}

static int vm_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    vm_sess_t *s = s_;
    const vm_cfg_t *c = ob->cfg;
    uint8_t r[33], h[32];
    if (!dst || !pc_time()) return -1;                      /* Client only; needs the clock. */
    memset(s, 0, sizeof(*s) - sizeof(s->target));
    s->cfg = c;
    pc_random(r, sizeof(r));
    memcpy(s->req_key, r, 16); memcpy(s->req_iv, r + 16, 16); s->resp_v = r[32];
    pc_sha256(s->req_key, 16, h); memcpy(s->resp_key, h, 16);
    pc_sha256(s->req_iv, 16, h);  memcpy(s->resp_iv, h, 16);
    if (c->sec == SEC_CHACHA20) { chacha_key(s->req_key, s->tx_dkey); chacha_key(s->resp_key, s->rx_dkey); }
    else { memcpy(s->tx_dkey, s->req_key, 16); memcpy(s->rx_dkey, s->resp_key, 16); }
    s->overhead = c->alg ? TAG : 0;
    if (c->sec != SEC_ZERO) {
        pc_shake128_init(&s->tx_mask, s->req_iv, 16);
        pc_shake128_init(&s->rx_mask, s->resp_iv, 16);
    }
    size_t n = 0;
    put16(s->target, dst->port); n = 2;
    if (dst->atyp == PC_ATYP_IPV4) { s->target[n++] = 1; memcpy(s->target + n, dst->addr, 4); n += 4; }
    else if (dst->atyp == PC_ATYP_IPV6) { s->target[n++] = 3; memcpy(s->target + n, dst->addr, 16); n += 16; }
    else { s->target[n++] = 2; s->target[n++] = dst->alen; memcpy(s->target + n, dst->addr, dst->alen); n += dst->alen; }
    s->tlen = (uint16_t)n;
    s->rx_state = R_HLEN;
    s->cmd = 1;                                                 /* TCP */
    return 0;
}

/* UDP to `dst` carried in this stream: each datagram is one chunk (both ways). */
static int vm_init_udp(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    vm_sess_t *s = s_;
    if (((const vm_cfg_t *)ob->cfg)->sec == SEC_ZERO) return -1;   /* No chunks: no boundaries. */
    if (vm_init(s_, ob, dst) < 0) return -1;
    s->cmd = 2;
    return 0;
}

static size_t hdr_max(const vm_sess_t *s) {
    return 16 + 18 + 8 + (38 + s->tlen + 15 + 4) + TAG;
}

static size_t write_header(vm_sess_t *s, uint8_t *out) {
    const vm_cfg_t *c = s->cfg;
    uint8_t h[38 + sizeof(s->target) + 15 + 4], aid[16], cn[8], pad, k[32], nonce[32], l[2];
    size_t n = 0;
    h[n++] = 1;
    memcpy(h + n, s->req_iv, 16); n += 16;
    memcpy(h + n, s->req_key, 16); n += 16;
    h[n++] = s->resp_v;
    h[n++] = c->sec == SEC_ZERO ? 0 : OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
    pc_random(&pad, 1); pad &= 15;
    h[n++] = (uint8_t)(pad << 4 | (c->sec == SEC_ZERO ? SEC_NONE : c->sec));
    h[n++] = 0;
    h[n++] = s->cmd;                                             /* 1 TCP, 2 UDP */
    memcpy(h + n, s->target, s->tlen); n += s->tlen;
    pc_random(h + n, pad); n += pad;
    put32(h + n, pc_fnv1a32(h, n)); n += 4;

    uint64_t ts = (uint64_t)pc_time();
    put32(aid, (uint32_t)(ts >> 32)); put32(aid + 4, (uint32_t)ts);
    pc_random(aid + 8, 4);
    put32(aid + 12, pc_crc32(aid, 12));
    pc_aes_encrypt(&c->authid_aes, aid, aid);
    pc_random(cn, 8);

    size_t o = 0;
    memcpy(out, aid, 16); o = 16;
    put16(l, (uint32_t)n);
    vm_kdf(c->cmd_key, "VMess Header AEAD Key_Length", aid, 16, cn, 8, k);
    vm_kdf(c->cmd_key, "VMess Header AEAD Nonce_Length", aid, 16, cn, 8, nonce);
    pc_aes_gcm_seal(k, 16, nonce, aid, 16, l, 2, out + o, out + o + 2); o += 2 + TAG;
    memcpy(out + o, cn, 8); o += 8;
    vm_kdf(c->cmd_key, "VMess Header AEAD Key", aid, 16, cn, 8, k);
    vm_kdf(c->cmd_key, "VMess Header AEAD Nonce", aid, 16, cn, 8, nonce);
    pc_aes_gcm_seal(k, 16, nonce, aid, 16, h, n, out + o, out + o + n); o += n + TAG;
    return o;
}

static void chunk_nonce(uint8_t nonce[12], const uint8_t iv[16], uint16_t count) {
    memcpy(nonce, iv, 12);
    put16(nonce, count);
}

static size_t seal_chunk(vm_sess_t *s, const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t m[2], nonce[12];
    uint32_t size = (uint32_t)(len + s->overhead);
    pc_shake128_read(&s->tx_mask, m, 2);
    put16(out, size ^ ((uint32_t)m[0] << 8 | m[1]));
    if (s->cfg->alg) {
        chunk_nonce(nonce, s->req_iv, s->tx_count++);
        s->cfg->alg->seal(s->tx_dkey, nonce, NULL, 0, in, len, out + 2, out + 2 + len);
    } else if (len) memcpy(out + 2, in, len);
    return 2 + size;
}

static size_t vm_tx_max(void *s_, size_t cap) {
    vm_sess_t *s = s_;
    if (s->cfg->sec == SEC_ZERO && s->tx_started) return PC_PASS;
    size_t fixed = s->tx_started ? 0 : hdr_max(s), per = 2 + s->overhead;
    if (cap <= fixed + per) return 0;
    size_t room = cap - fixed;
    if (s->cfg->sec == SEC_ZERO) return room;
    size_t nfull = room / (MAX_PAYLOAD + per), rest = room - nfull * (MAX_PAYLOAD + per);
    return nfull * MAX_PAYLOAD + (rest > per ? rest - per : 0);
}

static size_t vm_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    vm_sess_t *s = s_;
    size_t o = 0;
    if (!s->tx_started) {
        if (hdr_max(s) + len > cap) return 0;
        o = write_header(s, out);
        s->tx_started = 1;
    }
    if (s->cfg->sec == SEC_ZERO) { if (len) memcpy(out + o, in, len); return o + len; }
    while (len) {
        size_t n = len < MAX_PAYLOAD ? len : MAX_PAYLOAD;
        o += seal_chunk(s, in, n, out + o);
        in += n; len -= n;
    }
    return o;
}

/* End of the request stream: an empty chunk. */
static size_t vm_tx_close(void *s_, uint8_t *out, size_t cap) {
    vm_sess_t *s = s_;
    if (!s->tx_started || s->cfg->sec == SEC_ZERO || cap < 2u + s->overhead) return 0;
    return seal_chunk(s, NULL, 0, out);
}

/* Data chunks with an AEAD: the input is only read by it (sizes, headers and "none" data are). */
static int vm_rx_sg(void *s_) { vm_sess_t *s = s_; return s->rx_state == R_DATA && s->cfg->alg; }
static int vm_tx_sg(void *s_) { vm_sess_t *s = s_; return s->tx_started && s->cfg->alg && s->cfg->sec != SEC_ZERO; }

static size_t vm_rx_need(void *s_) {
    vm_sess_t *s = s_;
    switch (s->rx_state) {
    case R_HLEN: return 2 + TAG;
    case R_HDR:  return s->rx_hlen + TAG;
    case R_SIZE: return 2;
    case R_DATA: return s->rx_size;
    default:     return PC_PASS;
    }
}

static long vm_rx(void *s_, uint8_t *buf, size_t len, uint8_t **out, size_t *out_len) {
    vm_sess_t *s = s_;
    uint8_t k[32], nonce[32], m[2];
    (void)len;
    *out_len = 0;
    switch (s->rx_state) {
    case R_HLEN:
        vm_kdf(s->resp_key, "AEAD Resp Header Len Key", NULL, 0, NULL, 0, k);
        vm_kdf(s->resp_iv, "AEAD Resp Header Len IV", NULL, 0, NULL, 0, nonce);
        if (pc_aes_gcm_open(k, 16, nonce, NULL, 0, buf, 2, buf + 2, buf)) return -1;
        s->rx_hlen = (uint16_t)(buf[0] << 8 | buf[1]);
        if (s->rx_hlen < 4) return -1;
        s->rx_state = R_HDR;
        return 2 + TAG;
    case R_HDR:
        vm_kdf(s->resp_key, "AEAD Resp Header Key", NULL, 0, NULL, 0, k);
        vm_kdf(s->resp_iv, "AEAD Resp Header IV", NULL, 0, NULL, 0, nonce);
        if (pc_aes_gcm_open(k, 16, nonce, NULL, 0, buf, s->rx_hlen, buf + s->rx_hlen, buf)) return -1;
        if (buf[0] != s->resp_v) return -1;
        s->rx_state = s->cfg->sec == SEC_ZERO ? R_RAW : R_SIZE;
        return s->rx_hlen + TAG;
    case R_SIZE:
        pc_shake128_read(&s->rx_mask, m, 2);
        s->rx_size = ((uint32_t)buf[0] << 8 | buf[1]) ^ ((uint32_t)m[0] << 8 | m[1]);
        if (s->rx_size < s->overhead) return -1;
        s->rx_state = R_DATA;
        if (s->rx_size == 0) s->rx_state = R_SIZE;               /* "none": end of stream. */
        return 2;
    case R_DATA: {
        size_t plen = s->rx_size - s->overhead;
        if (s->cfg->alg) {
            chunk_nonce(nonce, s->resp_iv, s->rx_count++);
            if (s->cfg->alg->open(s->rx_dkey, nonce, NULL, 0, buf, plen, buf + plen, buf)) return -1;
        }
        s->rx_state = R_SIZE;
        *out = buf; *out_len = plen;
        return (long)s->rx_size;
    }
    }
    return -1;
}

const pc_proto_t pc_proto_vmess = {
    .type = "vmess", .sess_size = sizeof(vm_sess_t), .snap_size = offsetof(vm_sess_t, cfg),
    .configure = vm_configure, .init = vm_init, .rx_sg = vm_rx_sg, .tx_sg = vm_tx_sg,
    .tx_max = vm_tx_max, .tx = vm_tx, .tx_close = vm_tx_close, .rx_need = vm_rx_need, .rx = vm_rx,
    .init_udp = vm_init_udp,
};
