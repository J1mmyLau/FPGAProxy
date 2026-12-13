/*
 * proxy-core plug-in: VLESS over REALITY (Xray-core / sing-box servers), TCP.
 *
 * REALITY is a TLS 1.3 handshake under the server name of a real site: the client authenticates
 * itself inside its ClientHello, the server answers with a certificate only it can make, and
 * anyone else (an active probe) is relayed to the real site.
 *   ClientHello  Chrome-like (GREASE, shuffled extensions, ECH GREASE, X25519 key share). Legacy
 *                session id = AES-256-GCM(AuthKey, nonce = random[20..32], AAD = the ClientHello
 *                with a zero session id) of (version x.y.z | 0 | unix time32 | short id 8), where
 *                AuthKey = HKDF-SHA256(salt = random[0..20], X25519(eph, server key), "REALITY").
 *   Certificate  ed25519, its signature replaced by HMAC-SHA512(AuthKey, ed25519 public key):
 *                checked instead of a chain (a relayed real site fails it). CertificateVerify is
 *                not checked: the certificate arrives encrypted under keys of this handshake's
 *                X25519 share and the HMAC needs the REALITY private key, so it already binds the
 *                handshake to the server.
 *   Records      TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256
 *                (the server mirrors the real site's choice), on the AEAD engines.
 * VLESS: request = ver 0 | uuid16 | addons len | addons | cmd 1 | port16 | atyp (1 IPv4,
 *   2 domain, 3 IPv6) addr, sent with the first payload; response = ver | addons len | addons.
 * XTLS Vision (flow xtls-rprx-vision; addons = protobuf field 1 "xtls-rprx-vision"): the first
 *   packets of each direction go in frames [uuid16, first frame only] cmd | content len16 |
 *   padding len16 | content | padding (cmd 0: more frames, 1: end, plain VLESS after it, 2: direct),
 *   which hide the sizes of the inner TLS handshake. When the inner connection is TLS 1.3 (seen in
 *   the ServerHello that comes back) its first application data record (found by following the inner
 *   records, wherever it starts in a chunk) goes in a frame with cmd 2,
 *   and from then on the bytes of that direction go raw on the TCP connection, outside REALITY's
 *   records (they are TLS records already): pass-through, no AEAD at all. Otherwise (plain or TLS
 *   1.2 inside) padding ends with cmd 1 after a few packets. Byte rules as sing-box / Xray-core.
 * The three X25519 of a connection (key pair, AuthKey, handshake secret) run on the FPGA engine;
 * the key pair and AuthKey are made ahead of time (pc_vless_prepare(), from the idle loop).
 *
 * Config (mihomo): type: vless, uuid, tls: true, servername, reality-opts: {public-key, short-id},
 *   flow: "" or xtls-rprx-vision, network: tcp; client-fingerprint is ignored.
 */
#include <stddef.h>
#include <string.h>
#include "pc_proto.h"
#include "pc_aead.h"
#include "pc_crypto.h"

#define REC_MAX     16384                /* Plaintext per record. */
#define REC_OVH     (5 + 1 + 16)         /* Header, content type, tag. */
#define CH_MAX      1024
#define HS_MSG_MAX  2048                 /* Server handshake messages (REALITY's are small). */
#define VER_X 25
#define VER_Y 10
#define VER_Z 15

typedef struct {
    uint8_t uuid[16], pub[32], sid[8];
    uint8_t have_uuid, have_pub, vision;
    char    sni[128];
} vl_cfg_t;

typedef struct { int hl; union { pc_sha256_t a; pc_sha512_t b; }; } th_t;   /* SHA-256 or SHA-384 */
typedef struct { th_t i, o; } hk_t;                                          /* HMAC key */

/* Handshake state (heap, freed once the handshake is done). */
typedef struct {
    uint8_t  eph[32], auth[32];
    uint8_t  hl, got;                    /* Hash length (0: suite not known yet); messages seen. */
    uint16_t ch_len, msg_len;
    pc_sha256_t t256;
    pc_sha512_t t384;
    hk_t     k_hs, k_shs;                /* Handshake secret, server handshake traffic secret. */
    uint8_t  c_hs[48];                   /* Client handshake traffic secret. */
    uint8_t  ch[CH_MAX];
    uint8_t  msg[HS_MSG_MAX];
} vl_hs_t;

enum { PH_SH, PH_ENC, PH_DONE };

/* XTLS Vision state. tx: padding, plain (cmd 1 sent; also: no Vision), direct (cmd 2 sent).
 * rx: uuid / frame header / content + padding expected, plain, direct. */
enum { VT_PAD, VT_PLAIN, VT_DIRECT };
enum { VR_UUID, VR_HDR, VR_BODY, VR_PLAIN, VR_DIRECT };
#define VIS_CHUNK   (8192 - 21)          /* Content per frame (sing-box: 8 KB buffers). */
#define VIS_PAD_MAX 1400                 /* Content + padding of a short frame: 900..1399. */
typedef struct {
    uint8_t  tx, rx, hn, cmd, uuid_sent;
    int8_t   filter;                     /* Packets still looked at for the inner handshake. */
    uint8_t  tls, tls12, xtls;           /* Inner TLS seen; a ServerHello seen; it was TLS 1.3. */
    uint8_t  hdr[5];
    uint16_t cont, pad, cipher;
    int32_t  sh_rem;                     /* ServerHello bytes not looked at yet (-1: none seen). */
    /* The inner TLS records of the client's bytes (vis_track()): header bytes so far, the rest of
     * the current record, lost track (not TLS records). */
    uint8_t  uh[5], uhn, ulost;
    uint16_t uskip;
} vis_t;

typedef struct {
    /* What rx() / tx() steps change (snap_size). */
    uint8_t  rx_body, phase, ch_sent, fin_sent, req_sent, rx_vl, rx_vl_skip;
    uint8_t  rx_hdr[5];
    uint16_t rx_len;
    uint64_t tx_seq, rx_seq;
    vis_t    v;
    /* Set once, or in handshake rx() steps (they produce no output: never undone). */
    vl_hs_t *hs;
    const vl_cfg_t *cfg;
    const pc_aead_alg_t *alg;
    uint8_t  fin_len;
    uint16_t req_len;
    uint8_t  tx_key[32], tx_iv[12], rx_key[32], rx_iv[12];
    uint8_t  fin[6 + REC_OVH + 4 + 48];  /* ChangeCipherSpec | client Finished record. */
    uint8_t  req[1 + 16 + 1 + 18 + 1 + 2 + 1 + 1 + 255];
} vl_sess_t;

static inline void st16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void st24(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 16); st16(p + 1, v); }
static inline uint16_t ld16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline size_t ld24(const uint8_t *p) { return (size_t)p[0] << 16 | (size_t)ld16(p + 1); }
static inline uint8_t *p16(uint8_t *o, unsigned v) { st16(o, v); return o + 2; }

/* TLS 1.3 key schedule (SHA-256 or SHA-384) ----------------------------------------------------- */


static void th_init(th_t *t, int hl) {
    t->hl = hl;
    if (hl == 32) pc_sha256_init(&t->a); else pc_sha384_init(&t->b);
}
static void th_update(th_t *t, const uint8_t *m, size_t n) {
    if (t->hl == 32) pc_sha256_update(&t->a, m, n); else pc_sha512_update(&t->b, m, n);
}
static void th_final(th_t *t, uint8_t *out) {
    uint8_t f[64];
    if (t->hl == 32) { pc_sha256_final(&t->a, out); return; }
    pc_sha512_final(&t->b, f); memcpy(out, f, 48);
}

/* An HMAC key (at most hl bytes) as the hash states after its inner / outer pad (hk_t): a secret
 * that keys several HMACs (a traffic secret: key, iv, finished) costs its two pad blocks once. */
static void hk_init(hk_t *k, int hl, const uint8_t *key, size_t klen) {
    uint8_t pad[128];
    size_t bs = hl == 32 ? 64 : 128;
    memset(pad, 0x36, bs); for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    th_init(&k->i, hl); th_update(&k->i, pad, bs);
    memset(pad, 0x5c, bs); for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    th_init(&k->o, hl); th_update(&k->o, pad, bs);
    memset(pad, 0, sizeof(pad));
}
static void hk_mac(const hk_t *k, const uint8_t *m, size_t n, uint8_t *out) {
    uint8_t inner[48];
    th_t t = k->i;
    th_update(&t, m, n); th_final(&t, inner);
    t = k->o;
    th_update(&t, inner, (size_t)t.hl); th_final(&t, out);
}
static void hmac(int hl, const uint8_t *key, size_t klen, const uint8_t *m, size_t n, uint8_t *out) {
    hk_t k;
    hk_init(&k, hl, key, klen); hk_mac(&k, m, n, out);
    memset(&k, 0, sizeof(k));
}

/* HKDF-Expand-Label (outputs <= hl: one HMAC block) under a prepared secret. `out` may alias `ctx`. */
static void expand_label(const hk_t *k, const char *label, const uint8_t *ctx,
                         size_t clen, uint8_t *out, size_t olen) {
    uint8_t info[2 + 1 + 6 + 16 + 1 + 48 + 1], t[48];
    size_t ll = strlen(label), n = 0;
    st16(info, olen); n = 2;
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

static void hash_empty(int hl, uint8_t *out) {
    static uint8_t cache[2][48], ready[2];
    int i = hl == 48;
    if (!ready[i]) { th_t t; th_init(&t, hl); th_final(&t, cache[i]); ready[i] = 1; }
    memcpy(out, cache[i], (size_t)hl);
}

/* Derive-Secret(Early-Secret (no PSK), "derived", "") per hash. */
static void early_derived(int hl, uint8_t *out) {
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

static void traffic_keys(const vl_sess_t *s, const hk_t *secret, uint8_t *key, uint8_t *iv) {
    expand_label(secret, "key", NULL, 0, key, s->alg->key_len);
    expand_label(secret, "iv", NULL, 0, iv, 12);
}

/* Transcript: both hashes until the ServerHello picks one. */
static void tr_add(vl_hs_t *h, const uint8_t *m, size_t n) {
    if (h->hl != 48) pc_sha256_update(&h->t256, m, n);
    if (h->hl != 32) pc_sha512_update(&h->t384, m, n);
}
static void tr_peek(const vl_hs_t *h, uint8_t *out) {
    th_t t;
    t.hl = h->hl;
    if (h->hl == 32) t.a = h->t256; else t.b = h->t384;
    th_final(&t, out);
}

/* Records ---------------------------------------------------------------------------------------- */

static void rec_nonce(const uint8_t iv[12], uint64_t seq, uint8_t n[12]) {
    memcpy(n, iv, 12);
    for (int i = 0; i < 8; i++) n[4 + i] ^= (uint8_t)(seq >> (56 - 8 * i));
}

/* Seals n bytes at r + 5 (or copied from p) with content type `type` into a record at r. */
static size_t rec_seal(vl_sess_t *s, uint8_t *r, const uint8_t *p, size_t n, uint8_t type) {
    uint8_t nonce[12];
    r[0] = 0x17; r[1] = 3; r[2] = 3; st16(r + 3, n + 1 + 16);
    if (p != r + 5) memcpy(r + 5, p, n);
    r[5 + n] = type;
    rec_nonce(s->tx_iv, s->tx_seq++, nonce);
    s->alg->seal(s->tx_key, nonce, r, 5, r + 5, n + 1, r + 5, r + 6 + n);
    return n + REC_OVH;
}

/* Opens the record body b[0..n) in place: length of content + type byte, or -1. */
static long rec_open(vl_sess_t *s, uint8_t *b, size_t n) {
    uint8_t nonce[12];
    if (n < 17) return -1;
    rec_nonce(s->rx_iv, s->rx_seq, nonce);
    if (s->alg->open(s->rx_key, nonce, s->rx_hdr, 5, b, n - 16, b + n - 16, b)) return -1;
    s->rx_seq++;
    size_t k = n - 16;
    while (k && !b[k - 1]) k--;                         /* Padding. */
    return k ? (long)k : -1;
}

/* XTLS Vision ------------------------------------------------------------------------------------- */

uint32_t pc_vless_direct[2];

/* Looks at the inner connection's first packets (either direction, as sing-box's filterTLS): a
 * ClientHello / ServerHello, the ServerHello's cipher suite and supported_versions 1.3. */
static void vis_filter(vis_t *v, const uint8_t *b, size_t n) {
    if (v->filter <= 0) return;
    v->filter--;
    if (n > 6) {
        if (b[0] == 22 && b[1] == 3 && b[2] == 3) {
            v->tls = 1;
            if (b[5] == 2) {                             /* ServerHello */
                v->tls12 = 1;
                v->sh_rem = (int32_t)ld16(b + 3) + 5;
                if (n >= 79 && v->sh_rem >= 79) v->cipher = ld16(b + 44 + b[43]);   /* (After the session id.) */
            }
        } else if (b[0] == 22 && b[1] == 3 && b[5] == 1) v->tls = 1;           /* ClientHello */
    }
    if (v->sh_rem > 0) {
        static const uint8_t sv13[6] = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
        size_t end = (size_t)v->sh_rem < n ? (size_t)v->sh_rem : n, i;
        v->sh_rem -= (int32_t)end;
        for (i = 0; i + 6 <= end && memcmp(b + i, sv13, 6); i++) {}
        if (i + 6 <= end) {                              /* TLS 1.3 (not TLS_AES_128_CCM_8_SHA256) */
            if (v->cipher >= 0x1301 && v->cipher <= 0x1304) v->xtls = 1;
            v->filter = 0;
        } else if (v->sh_rem == 0) v->filter = 0;
    }
}

/* Follows the inner TLS records through the client's bytes (from the first one, the ClientHello):
 * where in b[0..n) an application data record starts, -1: none. Chunks do not end at records (they
 * are what the client's TCP segments brought), so the frame with cmd 2 starts at such a record
 * inside the chunk rather than only when a chunk happens to begin with one. */
static long vis_track(vis_t *v, const uint8_t *b, size_t n) {
    long app = -1;
    size_t i = 0, t;
    while (!v->ulost && i < n) {
        if (v->uskip) {                                  /* Inside a record. */
            t = v->uskip < n - i ? v->uskip : n - i;
            i += t; v->uskip = (uint16_t)(v->uskip - t);
            continue;
        }
        if (!v->uhn && b[i] == 0x17 && app < 0) app = (long)i;
        v->uh[v->uhn++] = b[i++];
        if (v->uhn < 5) continue;
        v->uhn = 0;
        if (v->uh[0] < 0x14 || v->uh[0] > 0x17 || v->uh[1] != 3) v->ulost = 1;
        v->uskip = ld16(v->uh + 3);
    }
    return v->ulost ? -1 : app;
}

/* Removes the Vision framing from b[0..n) (frames may span records): the content, moved to b. */
static long vis_unpad(vl_sess_t *s, uint8_t *b, size_t n) {
    vis_t *v = &s->v;
    size_t i = 0, w = 0, t;
    while (i < n) {
        switch (v->rx) {
        case VR_UUID:
            t = 16u - v->hn < n - i ? 16u - v->hn : n - i;
            if (memcmp(b + i, s->cfg->uuid + v->hn, t)) return -1;
            i += t; v->hn = (uint8_t)(v->hn + t);
            if (v->hn == 16) { v->hn = 0; v->rx = VR_HDR; }
            continue;
        case VR_HDR:
            v->hdr[v->hn++] = b[i++];
            if (v->hn < 5) continue;
            v->hn = 0; v->cmd = v->hdr[0];
            if (v->cmd > 2) return -1;
            v->cont = ld16(v->hdr + 1); v->pad = ld16(v->hdr + 3);
            v->rx = VR_BODY;
            break;
        case VR_BODY:
            t = v->cont < n - i ? v->cont : n - i;
            if (t && w != i) memmove(b + w, b + i, t);
            w += t; i += t; v->cont = (uint16_t)(v->cont - t);
            if (!v->cont) { t = v->pad < n - i ? v->pad : n - i; i += t; v->pad = (uint16_t)(v->pad - t); }
            break;
        default:                                         /* After the last frame (not expected). */
            memmove(b + w, b + i, n - i); w += n - i; i = n;
            continue;
        }
        if (v->rx == VR_BODY && !v->cont && !v->pad) {
            v->rx = v->cmd == 0 ? VR_HDR : v->cmd == 1 ? VR_PLAIN : VR_DIRECT;
            if (v->rx == VR_DIRECT) pc_vless_direct[1]++;
        }
    }
    return (long)w;
}

/* Configuration ---------------------------------------------------------------------------------- */

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int vl_configure(pc_outbound_t *ob, const char *key, const char *val, const char **msg) {
    vl_cfg_t *c = ob->cfg;
    if (!c) {
        c = ob->cfg = pc_alloc(sizeof(*c));
        if (!c) { *msg = "out of memory"; return -1; }
        memset(c, 0, sizeof(*c));
    }
    if (!key) {
        if (!c->have_uuid) { *msg = "vless: uuid is required"; return -1; }
        if (!c->have_pub) { *msg = "vless: only REALITY is supported (reality-opts: public-key)"; return -1; }
        if (!c->sni[0]) { *msg = "vless: servername (a server name of the REALITY server) is required"; return -1; }
        return 0;
    }
    if (!strcmp(key, "uuid")) {
        if (pc_uuid_parse(val, c->uuid) < 0) { *msg = "vless: invalid uuid"; return -1; }
        c->have_uuid = 1;
    } else if (!strcmp(key, "public-key")) {
        uint8_t b[40];
        if (pc_base64_decode(val, b, sizeof(b)) != 32) { *msg = "vless: reality public-key must be 32 bytes (base64url)"; return -1; }
        memcpy(c->pub, b, 32); c->have_pub = 1;
    } else if (!strcmp(key, "short-id")) {
        size_t n = strlen(val);
        if (n > 16 || (n & 1)) { *msg = "vless: reality short-id: up to 16 hex digits, even count"; return -1; }
        memset(c->sid, 0, 8);
        for (size_t i = 0; i < n; i += 2) {
            int a = hexval(val[i]), b = hexval(val[i + 1]);
            if (a < 0 || b < 0) { *msg = "vless: reality short-id must be hex"; return -1; }
            c->sid[i / 2] = (uint8_t)(a << 4 | b);
        }
    } else if (!strcmp(key, "servername") || !strcmp(key, "sni")) {
        if (strlen(val) >= sizeof(c->sni)) { *msg = "vless: servername too long"; return -1; }
        strcpy(c->sni, val);
    } else if (!strcmp(key, "flow")) {
        if (!strcmp(val, "xtls-rprx-vision")) c->vision = 1;
        else if (!val[0]) c->vision = 0;
        else { *msg = "vless: flow must be \"\" or xtls-rprx-vision"; return -1; }
    } else if (!strcmp(key, "network")) {
        if (strcmp(val, "tcp")) { *msg = "vless: only network: tcp is supported"; return -1; }
    } else if (!strcmp(key, "tls")) {
        if (strcmp(val, "true")) { *msg = "vless: tls: true (REALITY) is required"; return -1; }
    } else if (!strcmp(key, "encryption")) {
        if (val[0] && strcmp(val, "none")) { *msg = "vless: encryption must be none"; return -1; }
    }
    return 0;
}

/* Prepared key pairs: X25519(eph, 9) and X25519(eph, server key) ahead of the connection. -------- */

#define PREP_N 4
typedef struct { uint8_t server[32], eph[32], pub[32], shared[32]; } prep_t;
static prep_t prep[PREP_N], cur;                 /* cur: the one being made (cur_step 1: pub, 2: shared). */
static int prep_n, cur_step;
static uint8_t last_server[32], last_valid;

static void keypair(const uint8_t server[32], uint8_t eph[32], uint8_t pub[32], uint8_t shared[32]) {
    pc_random(eph, 32);
    pc_x25519_base(pub, eph);
    pc_x25519(shared, eph, server);
}

/* From the main loop: the engine computes while the loop goes on (only with an asynchronous
 * accelerator: the ~60 ms software ladder would hold up the loop). 1 when it did something. */
int pc_vless_prepare(void) {
    static const uint8_t nine[32] = {9};
    if (!pc_x25519_start || !last_valid) return 0;
    if (cur_step) {
        uint8_t r[32];
        int st = pc_x25519_poll(r);
        if (!st) return 0;                                        /* (Running.) */
        if (st < 0) { cur_step = 0; return 1; }
        if (cur_step == 1) {
            memcpy(cur.pub, r, 32);
            if (pc_x25519_start(cur.eph, cur.server) == 0) cur_step = 2; else cur_step = 0;
        } else {
            memcpy(cur.shared, r, 32);
            if (prep_n < PREP_N && !memcmp(cur.server, last_server, 32)) prep[prep_n++] = cur;
            memset(&cur, 0, sizeof(cur)); cur_step = 0;
        }
        return 1;
    }
    if (prep_n == PREP_N) return 0;
    memcpy(cur.server, last_server, 32);
    pc_random(cur.eph, 32);
    if (pc_x25519_start(cur.eph, nine) == 0) cur_step = 1;
    return 1;
}

static void take_keypair(const uint8_t server[32], uint8_t eph[32], uint8_t pub[32], uint8_t shared[32]) {
    if (!last_valid || memcmp(last_server, server, 32)) {   /* (Keys for the server used last.) */
        memcpy(last_server, server, 32); last_valid = 1;
    }
    for (int i = prep_n - 1; i >= 0; i--)
        if (!memcmp(prep[i].server, server, 32)) {
            memcpy(eph, prep[i].eph, 32); memcpy(pub, prep[i].pub, 32); memcpy(shared, prep[i].shared, 32);
            prep[i] = prep[--prep_n];
            memset(&prep[prep_n], 0, sizeof(prep[0]));
            return;
        }
    keypair(server, eph, pub, shared);
}

/* ClientHello ------------------------------------------------------------------------------------ */

enum { E_SNI, E_EMS, E_RENEG, E_GROUPS, E_POINTS, E_TICKET, E_ALPN, E_STATUS, E_SIGALGS, E_SCT,
       E_KEYSHARE, E_PSKMODES, E_VERSIONS, E_COMPRESS, E_ALPS, E_ECH, E_N };

static uint16_t grease(uint8_t r) { uint16_t v = (uint16_t)((r & 0xf0) | 0x0a); return (uint16_t)(v << 8 | v); }

static uint8_t *ext(uint8_t *o, int id, const vl_cfg_t *c, const uint8_t *pub, uint16_t g_grp,
                    uint16_t g_ver, uint8_t r) {
    static const uint16_t sigalgs[8] = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 };
    size_t l;
    switch (id) {
    case E_SNI:
        l = strlen(c->sni);
        o = p16(o, 0x0000); o = p16(o, l + 5); o = p16(o, l + 3); *o++ = 0; o = p16(o, l);
        memcpy(o, c->sni, l); return o + l;
    case E_EMS:      o = p16(o, 0x0017); return p16(o, 0);
    case E_RENEG:    o = p16(o, 0xff01); o = p16(o, 1); *o++ = 0; return o;
    case E_GROUPS:
        o = p16(o, 0x000a); o = p16(o, 10); o = p16(o, 8);
        o = p16(o, g_grp); o = p16(o, 0x001d); o = p16(o, 0x0017); return p16(o, 0x0018);
    case E_POINTS:   o = p16(o, 0x000b); o = p16(o, 2); *o++ = 1; *o++ = 0; return o;
    case E_TICKET:   o = p16(o, 0x0023); return p16(o, 0);
    case E_ALPN:
        o = p16(o, 0x0010); o = p16(o, 14); o = p16(o, 12);
        *o++ = 2; memcpy(o, "h2", 2); o += 2; *o++ = 8; memcpy(o, "http/1.1", 8); return o + 8;
    case E_STATUS:   o = p16(o, 0x0005); o = p16(o, 5); *o++ = 1; o = p16(o, 0); return p16(o, 0);
    case E_SIGALGS:
        o = p16(o, 0x000d); o = p16(o, 18); o = p16(o, 16);
        for (int i = 0; i < 8; i++) o = p16(o, sigalgs[i]);
        return o;
    case E_SCT:      o = p16(o, 0x0012); return p16(o, 0);
    case E_KEYSHARE:
        o = p16(o, 0x0033); o = p16(o, 2 + 5 + 36); o = p16(o, 5 + 36);
        o = p16(o, g_grp); o = p16(o, 1); *o++ = 0;
        o = p16(o, 0x001d); o = p16(o, 32); memcpy(o, pub, 32); return o + 32;
    case E_PSKMODES: o = p16(o, 0x002d); o = p16(o, 2); *o++ = 1; *o++ = 1; return o;
    case E_VERSIONS:
        o = p16(o, 0x002b); o = p16(o, 7); *o++ = 6;
        o = p16(o, g_ver); o = p16(o, 0x0304); return p16(o, 0x0303);
    case E_COMPRESS: o = p16(o, 0x001b); o = p16(o, 3); *o++ = 2; return p16(o, 0x0002);
    case E_ALPS:
        o = p16(o, 0x4469); o = p16(o, 5); o = p16(o, 3); *o++ = 2; memcpy(o, "h2", 2); return o + 2;
    case E_ECH:                          /* GREASE: outer, HKDF-SHA256 / AES-128-GCM, random. */
        l = 144 + 32 * (size_t)(r & 3);
        o = p16(o, 0xfe0d); o = p16(o, 1 + 4 + 1 + 2 + 32 + 2 + l);
        *o++ = 0; o = p16(o, 1); o = p16(o, 1); *o++ = (uint8_t)(r >> 2);
        o = p16(o, 32); pc_random(o, 32); o += 32;
        o = p16(o, l); pc_random(o, l); return o + l;
    }
    return o;
}

static void build_ch(vl_sess_t *s, vl_hs_t *h) {
    static const uint16_t suites[15] = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
                                         0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 };
    const vl_cfg_t *c = s->cfg;
    uint8_t rnd[32], random[32], pub[32], shared[32], ct[32];
    int ord[E_N];
    pc_random(rnd, sizeof(rnd));
    pc_random(random, 32);
    take_keypair(c->pub, h->eph, pub, shared);
    uint16_t g_cs = grease(rnd[0]), g_grp = grease(rnd[1]), g_e1 = grease(rnd[2]), g_e2 = grease(rnd[3]),
             g_ver = grease(rnd[4]);
    if (g_e2 == g_e1) g_e2 ^= 0x1010;
    for (int i = 0; i < E_N; i++) ord[i] = i;
    for (int i = E_N - 1; i > 0; i--) {                  /* (Chrome permutes its extensions.) */
        int j = rnd[8 + i] % (i + 1), t = ord[i];
        ord[i] = ord[j]; ord[j] = t;
    }
    uint8_t *r = h->ch, *o = r + 9, *sid, *el;
    o = p16(o, 0x0303);
    memcpy(o, random, 32); o += 32;
    *o++ = 32; sid = o; memset(o, 0, 32); o += 32;
    o = p16(o, 2 * 16); o = p16(o, g_cs);
    for (int i = 0; i < 15; i++) o = p16(o, suites[i]);
    *o++ = 1; *o++ = 0;
    el = o; o += 2;
    o = p16(o, g_e1); o = p16(o, 0);
    for (int i = 0; i < E_N; i++) o = ext(o, ord[i], c, pub, g_grp, g_ver, rnd[5]);
    o = p16(o, g_e2); o = p16(o, 1); *o++ = 0;
    st16(el, (size_t)(o - el - 2));
    size_t mlen = (size_t)(o - (r + 5));
    r[0] = 0x16; r[1] = 3; r[2] = 1; st16(r + 3, mlen);
    r[5] = 1; st24(r + 6, mlen - 4);
    /* REALITY: the session id. */
    uint8_t pt[16] = { VER_X, VER_Y, VER_Z, 0 };
    uint32_t now = (uint32_t)pc_time();
    pt[4] = (uint8_t)(now >> 24); pt[5] = (uint8_t)(now >> 16); pt[6] = (uint8_t)(now >> 8); pt[7] = (uint8_t)now;
    memcpy(pt + 8, c->sid, 8);
    pc_hkdf_sha256(random, 20, shared, 32, (const uint8_t *)"REALITY", 7, h->auth, 32);
    const pc_aead_alg_t *gcm = pc_aead_find("aes-256-gcm", pc_prefer_hw);   /* (AAD: the whole hello.) */
    if (gcm) gcm->seal(h->auth, random + 20, r + 5, mlen, pt, 16, ct, ct + 16);
    else pc_aes_gcm_seal(h->auth, 32, random + 20, r + 5, mlen, pt, 16, ct, ct + 16);
    memcpy(sid, ct, 32);
    memset(shared, 0, sizeof(shared));
    h->ch_len = (uint16_t)(o - r);
}

/* Server handshake ------------------------------------------------------------------------------- */

static int server_hello(vl_sess_t *s, const uint8_t *b, size_t n) {
    vl_hs_t *h = s->hs;
    if (n < 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 || b[0] != 2 || ld24(b + 1) + 4 != n) return -1;
    const uint8_t *p = b + 4, *e = b + n, *key = NULL;
    if (ld16(p) != 0x0303) return -1;
    p += 2 + 32;
    if (*p != 32 || memcmp(p + 1, h->ch + 9 + 2 + 32 + 1, 32)) return -1;   /* Our session id. */
    p += 33;
    uint16_t suite = ld16(p);
    p += 2;
    if (*p++ != 0 || ld16(p) != (size_t)(e - p - 2)) return -1;
    p += 2;
    int v13 = 0;
    while (e - p >= 4) {
        uint16_t t = ld16(p), l = ld16(p + 2);
        p += 4;
        if (l > e - p) return -1;
        if (t == 0x002b && l == 2 && ld16(p) == 0x0304) v13 = 1;
        if (t == 0x0033 && l == 36 && ld16(p) == 0x001d && ld16(p + 2) == 32) key = p + 4;
        p += l;
    }
    if (!v13 || !key) return -1;                         /* (A HelloRetryRequest has no key.) */
    const char *an;
    int hl = 32;
    if (suite == 0x1301) an = "aes-128-gcm";
    else if (suite == 0x1302) { an = "aes-256-gcm"; hl = 48; }
    else if (suite == 0x1303) an = "chacha20-ietf-poly1305";
    else return -1;
    s->alg = pc_aead_find(an, pc_prefer_hw);
    if (!s->alg) return -1;
    h->hl = (uint8_t)hl;
    tr_add(h, h->ch + 5, (size_t)h->ch_len - 5);         /* (Only now: the one hash.) */
    tr_add(h, b, n);
    uint8_t shared[32], th[48], salt[48], sec[48];
    pc_x25519(shared, h->eph, key);
    memset(h->eph, 0, 32);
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

/* The REALITY certificate: ed25519 key, signature = HMAC-SHA512(AuthKey, key). */
static int cert_check(const vl_hs_t *h, const uint8_t *b, size_t n) {
    static const uint8_t spki[12] = { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
    if (n < 7 || b[0] != 0 || ld24(b + 1) + 4 > n) return -1;
    size_t cl = ld24(b + 4);
    if (cl < 12 + 32 + 67 || cl + 7 > n) return -1;
    const uint8_t *d = b + 7, *pub = NULL;
    for (size_t i = 0; i + 12 + 32 <= cl - 67; i++)
        if (!memcmp(d + i, spki, 12)) { pub = d + i + 12; break; }
    if (!pub || memcmp(d + cl - 67, "\x03\x41\x00", 3)) return -1;
    uint8_t mac[64];
    pc_hmac_sha512(h->auth, 32, pub, 32, mac);
    return pc_memneq(mac, d + cl - 64, 64) ? -1 : 0;
}

/* One server handshake message: 0, 1 after the Finished (client flight and keys ready), -1. */
static int hs_msg(vl_sess_t *s, const uint8_t *m, size_t ml) {
    vl_hs_t *h = s->hs;
    int hl = h->hl;
    uint8_t th[48], fk[48], v[48];
    switch (m[0]) {
    case 8:  if (h->got != 0) return -1; h->got = 1; break;              /* EncryptedExtensions */
    case 11: if (h->got != 1 || cert_check(h, m + 4, ml - 4) < 0) return -1; h->got = 2; break;
    case 15: if (h->got != 2) return -1; h->got = 3; break;              /* CertificateVerify */
    case 20: {                                                           /* Finished */
        if (h->got != 3 || ml != 4 + (size_t)hl) return -1;
        hk_t k, km;
        tr_peek(h, th);
        expand_label(&h->k_shs, "finished", NULL, 0, fk, (size_t)hl);
        hmac(hl, fk, (size_t)hl, th, (size_t)hl, v);
        if (pc_memneq(v, m + 4, (size_t)hl)) return -1;
        tr_add(h, m, ml);
        tr_peek(h, th);
        uint8_t d[48], z[48] = {0}, master[48], sec[48], fin[4 + 48];
        hash_empty(hl, d);
        expand_label(&h->k_hs, "derived", d, (size_t)hl, d, (size_t)hl);
        hmac(hl, d, (size_t)hl, z, (size_t)hl, master);                  /* HKDF-Extract */
        /* Client Finished (transcript through the server's), under the client handshake keys. */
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
        return 1;
    }
    default: return -1;
    }
    tr_add(h, m, ml);
    return 0;
}

/* Handshake bytes of a record (messages may span records). */
static int hs_bytes(vl_sess_t *s, const uint8_t *p, size_t n) {
    vl_hs_t *h = s->hs;
    if (h->msg_len + n > HS_MSG_MAX) return -1;
    memcpy(h->msg + h->msg_len, p, n);
    h->msg_len = (uint16_t)(h->msg_len + n);
    size_t off = 0;
    while (h->msg_len - off >= 4) {
        size_t ml = 4 + ld24(h->msg + off + 1);
        if (ml > HS_MSG_MAX) return -1;
        if (h->msg_len - off < ml) break;
        int r = hs_msg(s, h->msg + off, ml);
        if (r < 0) return -1;
        off += ml;
        if (r == 1) return off == h->msg_len ? 1 : -1;  /* (The key changes after the Finished.) */
    }
    memmove(h->msg, h->msg + off, h->msg_len - off);
    h->msg_len = (uint16_t)(h->msg_len - off);
    return 0;
}

static void hs_free(vl_sess_t *s) {
    if (!s->hs) return;
    memset(s->hs, 0, offsetof(vl_hs_t, ch));            /* (Keys.) */
    pc_free(s->hs);
    s->hs = NULL;
}

/* Plug-in ---------------------------------------------------------------------------------------- */

static int vl_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    vl_sess_t *s = s_;
    memset(s, 0, sizeof(*s));
    if (!dst) return -1;
    s->cfg = ob->cfg;
    uint8_t *o = s->req;
    *o++ = 0; memcpy(o, s->cfg->uuid, 16); o += 16;
    if (s->cfg->vision) {                                /* Addons: flow (protobuf field 1). */
        *o++ = 18; *o++ = 0x0a; *o++ = 16; memcpy(o, "xtls-rprx-vision", 16); o += 16;
        s->v.filter = 8; s->v.sh_rem = -1;
    } else {
        *o++ = 0;
        s->v.tx = VT_PLAIN; s->v.rx = VR_PLAIN;
    }
    *o++ = 1; o = p16(o, dst->port);
    if (dst->atyp == PC_ATYP_IPV4) { *o++ = 1; memcpy(o, dst->addr, 4); o += 4; }
    else if (dst->atyp == PC_ATYP_DOMAIN) { *o++ = 2; *o++ = dst->alen; memcpy(o, dst->addr, dst->alen); o += dst->alen; }
    else if (dst->atyp == PC_ATYP_IPV6) { *o++ = 3; memcpy(o, dst->addr, 16); o += 16; }
    else return -1;
    s->req_len = (uint16_t)(o - s->req);
    s->hs = pc_alloc(sizeof(vl_hs_t));
    if (!s->hs) return -1;
    memset(s->hs, 0, offsetof(vl_hs_t, ch));
    pc_sha256_init(&s->hs->t256);
    pc_sha384_init(&s->hs->t384);
    build_ch(s, s->hs);
    return 0;
}

static void vl_fini(void *s_) { hs_free(s_); }

/* Plaintext that fits `cap` bytes of records after what must go first. */
static size_t vl_tx_max(void *s_, size_t cap) {
    vl_sess_t *s = s_;
    if (s->phase != PH_DONE) return 0;
    if (s->v.tx == VT_DIRECT) return PC_PASS;
    size_t pre = s->fin_sent ? 0 : s->fin_len, hdr = s->req_sent ? 0 : s->req_len;
    if (s->v.tx == VT_PAD) {                             /* One frame, one record. */
        size_t ovh = pre + REC_OVH + hdr + (s->v.uuid_sent ? 0 : 16) + 5 + VIS_PAD_MAX;
        if (cap <= ovh) return 0;
        return cap - ovh < VIS_CHUNK ? cap - ovh : VIS_CHUNK;
    }
    if (cap <= pre + REC_OVH + hdr) return 0;
    size_t o = cap - pre, full = o / (REC_MAX + REC_OVH), rem = o % (REC_MAX + REC_OVH);
    size_t p = full * REC_MAX + (rem > REC_OVH ? rem - REC_OVH : 0);
    return p > hdr ? p - hdr : 0;
}

static size_t vl_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    vl_sess_t *s = s_;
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
    if (len && s->v.tx == VT_PAD) {                      /* A Vision frame. */
        size_t uid = s->v.uuid_sent ? 0 : 16;
        if (len > VIS_CHUNK || pre + REC_OVH + hdr + uid + 5 + len + VIS_PAD_MAX > cap) return 0;
        vis_filter(&s->v, in, len);
        long a = vis_track(&s->v, in, len);
        /* Application data (inner TLS) from offset a on: cmd 2 (TLS 1.3) or 1 from there, in a frame
         * of its own after the bytes before it (cmd 0). */
        uint8_t cmd[2] = { 0, 0 }, r[4];
        size_t l[2] = { len, 0 }, pad[2] = { 0, 0 }, k = 1, n = hdr + uid;
        if (s->v.tls && a >= 0) {
            if (a > 0) { l[0] = (size_t)a; l[1] = len - (size_t)a; k = 2; }
            cmd[k - 1] = s->v.xtls ? 2 : 1;
        } else if (!s->v.tls12 && s->v.filter <= 1) cmd[0] = 1;
        pc_random(r, 4);
        for (size_t j = 0; j < k; j++) {
            pad[j] = l[j] < 900 && s->v.tls ? ld16(r + 2 * j) % 500 + 900 - l[j] : r[2 * j];
            if (j) {                                     /* (Both: within the padding room of one.) */
                size_t room = VIS_PAD_MAX - 5 - (pad[0] < VIS_PAD_MAX - 5 ? pad[0] : VIS_PAD_MAX - 5);
                if (pad[1] > room) pad[1] = room;
            }
            n += 5 + l[j] + pad[j];
        }
        if (pre) { memcpy(out, s->fin, pre); o = pre; s->fin_sent = 1; }
        uint8_t *p = out + o + 5;
        memcpy(p, s->req, hdr); p += hdr;
        memcpy(p, s->cfg->uuid, uid); p += uid;
        for (size_t j = 0; j < k; j++) {
            *p++ = cmd[j]; p = p16(p, l[j]); p = p16(p, pad[j]);
            memcpy(p, in, l[j]); memset(p + l[j], 0, pad[j]);
            p += l[j] + pad[j]; in += l[j];
        }
        o += rec_seal(s, out + o, out + o + 5, n, 0x17);
        s->req_sent = 1; s->v.uuid_sent = 1;
        if (cmd[k - 1]) s->v.tx = cmd[k - 1] == 2 ? VT_DIRECT : VT_PLAIN;   /* (2: what follows goes raw.) */
        if (cmd[k - 1] == 2) pc_vless_direct[0]++;
        return o;
    }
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

static int vl_tx_sg(void *s_) {
    vl_sess_t *s = s_;
    return s->phase == PH_DONE && s->fin_sent && s->req_sent && s->v.tx == VT_PLAIN;
}

static int vl_tx_want(void *s_) {
    vl_sess_t *s = s_;
    return s->phase == PH_DONE && (!s->fin_sent || !s->req_sent);
}

/* A record body after the handshake is read only by the AEAD (content type and padding are read
 * from its output): the caller may leave it scattered. */
static int vl_rx_sg(void *s_) {
    vl_sess_t *s = s_;
    return s->rx_body && s->phase == PH_DONE;
}

static size_t vl_rx_need(void *s_) {
    vl_sess_t *s = s_;
    if (s->v.rx == VR_DIRECT && !s->rx_body) return PC_PASS;
    return s->rx_body ? s->rx_len : 5;
}

static long vl_rx(void *s_, uint8_t *b, size_t n, uint8_t **out, size_t *out_len) {
    vl_sess_t *s = s_;
    *out_len = 0;
    if (!s->rx_body) {                                   /* Record header. */
        uint16_t l = ld16(b + 3);
        if (b[1] != 3 || !l || l > REC_MAX + 256) return -1;
        memcpy(s->rx_hdr, b, 5);
        s->rx_len = l; s->rx_body = 1;
        return 5;
    }
    s->rx_body = 0;
    uint8_t type = s->rx_hdr[0];
    if (s->phase != PH_DONE) {
        if (type == 0x14) return n == 1 && b[0] == 1 ? (long)n : -1;   /* (Middlebox compatibility.) */
        if (s->phase == PH_SH) return type == 0x16 && server_hello(s, b, n) == 0 ? (long)n : -1;
        if (type != 0x17) return -1;
        long k = rec_open(s, b, n);
        if (k < 0 || b[k - 1] != 0x16) return -1;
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
    size_t off = 0;
    while (s->rx_vl < 3 && off < (size_t)k) {            /* VLESS response header. */
        if (s->rx_vl == 0) { if (b[off++] != 0) return -1; s->rx_vl = 1; }
        else if (s->rx_vl == 1) { s->rx_vl_skip = b[off++]; s->rx_vl = s->rx_vl_skip ? 2 : 3; }
        else {
            size_t t = (size_t)k - off < s->rx_vl_skip ? (size_t)k - off : s->rx_vl_skip;
            off += t; s->rx_vl_skip = (uint8_t)(s->rx_vl_skip - t);
            if (!s->rx_vl_skip) s->rx_vl = 3;
        }
    }
    size_t c = (size_t)k - off;
    if (s->v.rx < VR_PLAIN) {                            /* Vision frames. */
        long u = vis_unpad(s, b + off, c);
        if (u < 0) return -1;
        c = (size_t)u;
    }
    if (s->v.filter > 0 && c) vis_filter(&s->v, b + off, c);
    *out = b + off; *out_len = c;
    return (long)n;
}

const pc_proto_t pc_proto_vless = {
    .type = "vless", .sess_size = sizeof(vl_sess_t), .snap_size = offsetof(vl_sess_t, hs),
    .configure = vl_configure, .init = vl_init, .tx_max = vl_tx_max, .tx = vl_tx,
    .rx_need = vl_rx_need, .rx = vl_rx, .rx_sg = vl_rx_sg, .tx_sg = vl_tx_sg, .fini = vl_fini, .tx_want = vl_tx_want,
    .rx_step_max = 5 + REC_MAX + 256,
};
