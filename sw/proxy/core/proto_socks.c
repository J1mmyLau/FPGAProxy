/*
 * proxy-core plug-ins: plain upstream proxies.
 *
 * socks5 (RFC 1928, user/password RFC 1929): greeting, authentication and CONNECT request are sent
 *   at once (only one method is offered, so the server's choice is known); the payload waits for
 *   the CONNECT reply (servers may drop bytes that arrive with the request), then passes through.
 * http (CONNECT, optional Basic proxy authentication): the payload waits for the 2xx reply.
 *
 * Neither encrypts anything: meant for proxies on a trusted network (or chained proxies).
 */
#include <string.h>
#include "pc_proto.h"
#include "pc_crypto.h"

typedef struct {
    char user[64], pass[64];
} up_cfg_t;

static int up_configure(pc_outbound_t *ob, const char *key, const char *val, const char **msg) {
    up_cfg_t *c = ob->cfg;
    if (!c) {
        c = ob->cfg = pc_alloc(sizeof(*c));
        if (!c) { *msg = "out of memory"; return -1; }
        memset(c, 0, sizeof(*c));
    }
    if (!key) return 0;
    if (!strcmp(key, "username")) strncpy(c->user, val, sizeof(c->user) - 1);
    else if (!strcmp(key, "password")) strncpy(c->pass, val, sizeof(c->pass) - 1);
    else if (!strcmp(key, "tls") && !strcmp(val, "true")) { *msg = "tls to the proxy is not supported"; return -1; }
    return 0;
}

/* SOCKS5 --------------------------------------------------------------------------------------- */

enum { S_METHOD, S_AUTH, S_REPLY, S_REPLY_ADDR, S_DONE };

typedef struct {
    const up_cfg_t *cfg;
    uint8_t  sent, rx_state, auth;
    uint16_t addr_rest;
    uint16_t req_len;
    uint8_t  req[3 + 3 + 63 + 63 + 3 + 262];
} socks_sess_t;

static int socks_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    socks_sess_t *s = s_;
    const up_cfg_t *c = ob->cfg;
    if (!dst) return -1;
    memset(s, 0, sizeof(*s) - sizeof(s->req));
    s->cfg = c;
    s->auth = c->user[0] != 0;
    size_t n = 0;
    s->req[n++] = 5; s->req[n++] = 1; s->req[n++] = s->auth ? 2 : 0;
    if (s->auth) {
        size_t ul = strlen(c->user), pl = strlen(c->pass);
        s->req[n++] = 1;
        s->req[n++] = (uint8_t)ul; memcpy(s->req + n, c->user, ul); n += ul;
        s->req[n++] = (uint8_t)pl; memcpy(s->req + n, c->pass, pl); n += pl;
    }
    s->req[n++] = 5; s->req[n++] = 1; s->req[n++] = 0;          /* CONNECT */
    n += pc_target_encode(dst, s->req + n);
    s->req_len = (uint16_t)n;
    s->rx_state = S_METHOD;
    return 0;
}

static size_t socks_tx_max(void *s_, size_t cap) {
    socks_sess_t *s = s_;
    (void)cap;
    return s->rx_state == S_DONE ? PC_PASS : 0;
}

static size_t socks_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    socks_sess_t *s = s_;
    if (len) { memcpy(out, in, len); return len; }
    if (s->sent || cap < s->req_len) return 0;
    memcpy(out, s->req, s->req_len);
    s->sent = 1;
    return s->req_len;
}

static size_t socks_rx_need(void *s_) {
    socks_sess_t *s = s_;
    switch (s->rx_state) {
    case S_METHOD: case S_AUTH: return 2;
    case S_REPLY: return 5;
    case S_REPLY_ADDR: return s->addr_rest;
    default: return PC_PASS;
    }
}

static long socks_rx(void *s_, uint8_t *buf, size_t len, uint8_t **out, size_t *out_len) {
    socks_sess_t *s = s_;
    *out_len = 0; (void)out;
    switch (s->rx_state) {
    case S_METHOD:
        if (buf[0] != 5 || buf[1] != (s->auth ? 2 : 0)) return -1;
        s->rx_state = s->auth ? S_AUTH : S_REPLY;
        return 2;
    case S_AUTH:
        if (buf[1] != 0) return -1;                             /* Authentication failed. */
        s->rx_state = S_REPLY;
        return 2;
    case S_REPLY:
        if (buf[0] != 5 || buf[1] != 0) return -1;              /* Connection refused etc. */
        if (buf[3] == PC_ATYP_IPV4) s->addr_rest = 4 - 1 + 2;
        else if (buf[3] == PC_ATYP_IPV6) s->addr_rest = 16 - 1 + 2;
        else if (buf[3] == PC_ATYP_DOMAIN) s->addr_rest = (uint16_t)(buf[4] + 2);
        else return -1;
        s->rx_state = S_REPLY_ADDR;
        return 5;
    case S_REPLY_ADDR:
        s->rx_state = S_DONE;
        return (long)len;
    }
    return -1;
}

const pc_proto_t pc_proto_socks5 = {
    .type = "socks5", .sess_size = sizeof(socks_sess_t), .configure = up_configure,
    .init = socks_init, .tx_max = socks_tx_max, .tx = socks_tx, .rx_need = socks_rx_need,
    .rx = socks_rx,
};

/* HTTP CONNECT --------------------------------------------------------------------------------- */

#define HTTP_HDR_MAX 8192

typedef struct {
    const up_cfg_t *cfg;
    uint8_t  sent, done, crlf;
    uint8_t  status[12];
    uint16_t seen;
    uint16_t req_len;
    char     req[600];
} http_sess_t;

/* Tiny string builder (no snprintf on the bare-metal libc). */
static size_t cat_s(char *d, size_t n, size_t cap, const char *s) {
    if (n >= cap) return cap;
    while (*s && n + 1 < cap) d[n++] = *s++;
    d[n] = 0;
    return *s ? cap : n;                   /* cap: overflow. */
}
static size_t cat_u(char *d, size_t n, size_t cap, unsigned v) {
    char b[12]; int i = 11; b[i] = 0;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    return cat_s(d, n, cap, b + i);
}

static int http_init(void *s_, const pc_outbound_t *ob, const pc_target_t *dst) {
    http_sess_t *s = s_;
    const up_cfg_t *c = ob->cfg;
    char host[300];
    size_t hl = 0, cap = sizeof(s->req), n = 0;
    if (!dst) return -1;
    memset(s, 0, sizeof(*s) - sizeof(s->req));
    s->cfg = c;
    if (dst->atyp == PC_ATYP_DOMAIN) { memcpy(host, dst->addr, dst->alen); host[dst->alen] = 0; }
    else if (dst->atyp == PC_ATYP_IPV4) {
        for (int i = 0; i < 4; i++) { hl = cat_u(host, hl, sizeof(host), dst->addr[i]); if (i < 3) hl = cat_s(host, hl, sizeof(host), "."); }
    } else return -1;
    for (int i = 0; i < 2; i++) {          /* "CONNECT h:p HTTP/1.1" and "Host: h:p" */
        n = cat_s(s->req, n, cap, i ? "Host: " : "CONNECT ");
        n = cat_s(s->req, n, cap, host);
        n = cat_s(s->req, n, cap, ":");
        n = cat_u(s->req, n, cap, dst->port);
        n = cat_s(s->req, n, cap, i ? "\r\n" : " HTTP/1.1\r\n");
    }
    if (c->user[0]) {
        char up[130], b64[180];
        size_t ul = cat_s(up, 0, sizeof(up), c->user);
        ul = cat_s(up, ul, sizeof(up), ":");
        ul = cat_s(up, ul, sizeof(up), c->pass);
        pc_base64_encode((const uint8_t *)up, ul, b64);
        n = cat_s(s->req, n, cap, "Proxy-Authorization: Basic ");
        n = cat_s(s->req, n, cap, b64);
        n = cat_s(s->req, n, cap, "\r\n");
    }
    n = cat_s(s->req, n, cap, "\r\n");
    if (n >= cap) return -1;
    s->req_len = (uint16_t)n;
    return 0;
}

static size_t http_tx_max(void *s_, size_t cap) {
    http_sess_t *s = s_;
    (void)cap;
    return s->done ? PC_PASS : 0;          /* Payload after the 2xx reply only. */
}

static size_t http_tx(void *s_, const uint8_t *in, size_t len, uint8_t *out, size_t cap) {
    http_sess_t *s = s_;
    if (len) { memcpy(out, in, len); return len; }
    if (s->sent || cap < s->req_len) return 0;
    memcpy(out, s->req, s->req_len);
    s->sent = 1;
    return s->req_len;
}

static size_t http_rx_need(void *s_) {
    http_sess_t *s = s_;
    return s->done ? PC_PASS : 0;
}

static long http_rx(void *s_, uint8_t *buf, size_t len, uint8_t **out, size_t *out_len) {
    http_sess_t *s = s_;
    static const char end[4] = {'\r', '\n', '\r', '\n'};
    *out_len = 0; (void)out;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = buf[i];
        if (s->seen < sizeof(s->status)) s->status[s->seen] = b;
        if (++s->seen > HTTP_HDR_MAX) return -1;
        s->crlf = b == (uint8_t)end[s->crlf] ? (uint8_t)(s->crlf + 1) : (b == '\r' ? 1 : 0);
        if (s->crlf == 4) {
            /* "HTTP/1.x 2xx" */
            if (s->seen < 12 || memcmp(s->status, "HTTP/1.", 7) || s->status[9] != '2') return -1;
            s->done = 1;
            return (long)(i + 1);
        }
    }
    return (long)len;
}

const pc_proto_t pc_proto_http = {
    .type = "http", .sess_size = sizeof(http_sess_t), .configure = up_configure,
    .init = http_init, .tx_max = http_tx_max, .tx = http_tx, .rx_need = http_rx_need,
    .rx = http_rx,
};
