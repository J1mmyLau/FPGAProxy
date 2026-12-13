/* Host test of the protocol plug-ins (codec interface of pc_proto.h):
 *   ss (chacha20 / aes-128-gcm / aes-256-gcm): client <-> server role round trips with random
 *     splits and capacities, tamper detection, wire dump for the Python decoder (ss_check.py);
 *   socks5 / http: request bytes and handshake replies (scripted server), then pass-through;
 *   vmess / ss 2022: request generation (servers: e2e tests), refusal without a clock;
 *   session snapshots: restoring a copy undoes an encode. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../core/pc_proto.h"
#include "../core/pc_aead.h"

int pc_prefer_hw = 0;
static int64_t now = 1765000000;
void pc_random(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return now; }

static int fails;
#define CHECK(c, ...) do { int _ok = (c); printf("%s ", _ok ? "PASS" : "FAIL"); printf(__VA_ARGS__); \
    printf("\n"); if (!_ok) fails++; } while (0)

/* Scatter-gather mode (pc_aead_sg_begin): the steps / payloads the protocol allows are passed as
 * scattered pieces, their buffer filled with junk (only the AEADs may read it). */
static int use_sg, sg_steps;
static uint8_t sg_area[2 * PC_RX_STEP_MAX + 65536];
static pc_piece_t sg_pc[64];
static int scatter(const uint8_t *src, size_t n) {
    size_t at = (size_t)(rand() % 8);
    int k = 0;
    while (n) {
        size_t c = (size_t)(1 + rand() % (rand() % 4 ? 1500 : 40));
        if (c > n || k == 63) c = n;
        memcpy(sg_area + at, src, c);
        sg_pc[k].p = sg_area + at; sg_pc[k].n = (uint32_t)c; k++;
        src += c; n -= c; at += c + (size_t)(rand() % 9);
    }
    return k;
}
static long rx_step(const pc_proto_t *p, void *s, uint8_t *buf, size_t n, uint8_t **o, size_t *ol) {
    if (!use_sg || !p->rx_sg || !p->rx_sg(s)) return p->rx(s, buf, n, o, ol);
    pc_aead_sg_begin(buf, n, sg_pc, scatter(buf, n));
    memset(buf, 0xee, n);
    long used = p->rx(s, buf, n, o, ol);
    pc_aead_sg_end();
    sg_steps++;
    return used;
}
static size_t tx_step(const pc_proto_t *p, void *s, const uint8_t *in, size_t k, uint8_t *out, size_t cap) {
    static uint8_t junk[65536];
    if (!use_sg || !k || !p->tx_sg || !p->tx_sg(s)) return p->tx(s, in, k, out, cap);
    pc_aead_sg_begin(junk, k, sg_pc, scatter(in, k));
    memset(junk, 0xee, k);
    size_t o = p->tx(s, junk, k, out, cap);
    pc_aead_sg_end();
    sg_steps++;
    return o;
}

/* Receiver side as a front end does it: bytes arrive in random pieces, steps are decoded in place. */
static int feed(const pc_proto_t *p, void *s, const uint8_t *w, size_t len, uint8_t *out, size_t *olen) {
    static uint8_t buf[PC_RX_STEP_MAX + 4096];
    size_t have = 0, off = 0;
    while (off < len || have) {
        size_t n = (size_t)(1 + rand() % 3000);
        if (n > len - off) n = len - off;
        memcpy(buf + have, w + off, n); have += n; off += n;
        for (;;) {
            size_t need = p->rx_need(s);
            if (need == PC_PASS) { memcpy(out + *olen, buf, have); *olen += have; have = 0; break; }
            if (!have || (need && have < need)) break;
            uint8_t *o = NULL; size_t ol = 0;
            long used = rx_step(p, s, buf, need ? need : have, &o, &ol);
            if (used < 0) return -1;
            if (ol) { memcpy(out + *olen, o, ol); *olen += ol; }
            memmove(buf, buf + used, have - (size_t)used); have -= (size_t)used;
        }
        if (off == len && have) return -2;      /* Incomplete step at the end. */
    }
    return 0;
}

/* Encode `len` plaintext bytes with random write sizes/capacities (as a front end would). */
static size_t encode(const pc_proto_t *p, void *s, const uint8_t *in, size_t len, uint8_t *wire) {
    size_t w = 0;
    while (len) {
        size_t cap = (size_t)(200 + rand() % 40000);
        size_t m = p->tx_max(s, cap);
        if (m == PC_PASS) { memcpy(wire + w, in, len); return w + len; }
        if (!m) { w += p->tx(s, NULL, 0, wire + w, cap); continue; }
        if (m > len) m = len;
        size_t k = (size_t)(1 + rand() % m);
        size_t o = tx_step(p, s, in, k, wire + w, cap);
        if (o > cap) { printf("FAIL tx overflow %zu > %zu\n", o, cap); fails++; }
        w += o; in += k; len -= k;
    }
    return w;
}

static void configure(const pc_proto_t *p, pc_outbound_t *ob, const char *const *kv) {
    const char *msg = NULL;
    memset(ob, 0, sizeof(*ob));
    ob->proto = p;
    for (; kv[0]; kv += 2) p->configure(ob, kv[0], kv[1], &msg);
    int r = p->configure(ob, NULL, NULL, &msg);
    CHECK(r == 0, "configure %s %s%s", p->type, kv[-1], msg && r ? msg : "");
}

int main(int argc, char **argv) {
    srand(7);
    pc_target_t dst = {PC_ATYP_DOMAIN, 11, "example.com", 443};
    size_t N = 200000;
    uint8_t *data = malloc(N), *wire = malloc(2 * N), *out = malloc(2 * N);
    for (size_t i = 0; i < N; i++) data[i] = (uint8_t)(i * 7 + (i >> 9));

    /* Shadowsocks AEAD ----------------------------------------------------------------------- */
    const char *ciphers[] = {"chacha20-ietf-poly1305", "aes-128-gcm", "aes-256-gcm"};
    const pc_proto_t *p = pc_proto_find("ss");
    for (int ci = 0; ci < 3; ci++) {
        pc_outbound_t ob;
        const char *kv[] = {"cipher", ciphers[ci], "password", "test-password", NULL};
        configure(p, &ob, kv);
        void *c = malloc(p->sess_size), *s = malloc(p->sess_size), *snap = malloc(p->sess_size + 8192);
        for (int round = 0; round < 3; round++) {
            size_t len = round == 0 ? 1 : (round == 1 ? 5000 : N), olen = 0, wl;
            p->init(c, &ob, &dst); p->init(s, &ob, NULL);
            wl = encode(p, c, data, len, wire);
            int r = feed(p, s, wire, wl, out, &olen);
            CHECK(r == 0 && olen == len + 15 && !memcmp(out, "\x03\x0b" "example.com\x01\xbb", 15)
                  && !memcmp(out + 15, data, len), "%s upstream %zu bytes (wire %zu)", ciphers[ci], len, wl);
            olen = 0;
            wl = encode(p, s, data, len, wire);
            r = feed(p, c, wire, wl, out, &olen);
            CHECK(r == 0 && olen == len && !memcmp(out, data, len), "%s downstream %zu bytes", ciphers[ci], len);
            p->init(c, &ob, &dst); p->init(s, &ob, NULL);
            wl = encode(p, c, data, len, wire);
            wire[wl / 2] ^= 0x40; olen = 0;
            CHECK(feed(p, s, wire, wl, out, &olen) == -1, "%s tamper detected (%zu bytes)", ciphers[ci], len);
        }
        /* Header-only flush (server-first application protocols), then data. */
        p->init(c, &ob, &dst); p->init(s, &ob, NULL);
        size_t wl = p->tx(c, NULL, 0, wire, 4096), olen = 0;
        size_t wl2 = p->tx(c, NULL, 0, wire + wl, 4096);
        wl += wl2 + encode(p, c, data, 100, wire + wl);
        int r = feed(p, s, wire, wl, out, &olen);
        CHECK(r == 0 && wl2 == 0 && olen == 115 && !memcmp(out + 15, data, 100), "%s header flush", ciphers[ci]);
        /* Snapshot / restore (of the snap_size prefix) undoes an encode or a decode step (front ends
         * do this when a send queue is full). */
        size_t ss = p->snap_size ? p->snap_size : p->sess_size;
        memcpy(snap, c, ss);
        size_t a = p->tx(c, data, 1000, wire, 4096);
        memcpy(c, snap, ss);
        uint8_t *again = malloc(8192);
        size_t b = p->tx(c, data, 1000, again, 4096);
        CHECK(a == b && !memcmp(wire, again, a), "%s snapshot restore replays the same bytes (%zu of %zu)",
              ciphers[ci], ss, p->sess_size);
        {
            p->init(c, &ob, &dst); p->init(s, &ob, NULL);
            size_t w2 = encode(p, c, data, 3000, wire), used = 0, ok = 1;
            while (used < w2 && ok) {          /* Each step twice: decode, restore, decode. */
                size_t need = p->rx_need(s);
                uint8_t *o1, *o2; size_t l1 = 0, l2 = 0;
                memcpy(snap, s, ss);
                memcpy(again, wire + used, need);
                long u1 = p->rx(s, again, need, &o1, &l1);
                memcpy(snap + ss, o1 ? o1 : again, l1);
                memcpy(s, snap, ss);
                memcpy(again, wire + used, need);
                long u2 = p->rx(s, again, need, &o2, &l2);
                ok = u1 > 0 && u1 == u2 && l1 == l2 && (!l1 || !memcmp(snap + ss, o2, l1));
                used += (size_t)(u1 > 0 ? u1 : 0);
            }
            CHECK(ok && used == w2, "%s snapshot restore replays a decode step", ciphers[ci]);
        }
        free(again);
        if (ci == 0 && argc > 1) {   /* Wire dump for the Python decoder. */
            p->init(c, &ob, &dst);
            wl = encode(p, c, data, 40000, wire);
            FILE *f = fopen(argv[1], "wb"); fwrite(wire, 1, wl, f); fclose(f);
            f = fopen("ss_plain.bin", "wb"); fwrite(data, 1, 40000, f); fclose(f);
        }
        free(c); free(s); free(snap);
    }

    /* Scatter-gather input: SS data steps decoded / encoded from pieces (software AEADs here; the
     * DMA engines take the same pieces as descriptors). */
    use_sg = 1;
    for (int ci = 0; ci < 3; ci++) {
        pc_outbound_t ob;
        const char *kv[] = {"cipher", ciphers[ci], "password", "test-password", NULL};
        configure(p, &ob, kv);
        void *c = malloc(p->sess_size), *s = malloc(p->sess_size);
        for (int round = 0; round < 2; round++) {
            size_t len = round == 0 ? 3000 : N, olen = 0, wl;
            sg_steps = 0;
            p->init(c, &ob, &dst); p->init(s, &ob, NULL);
            wl = encode(p, c, data, len, wire);
            int r = feed(p, s, wire, wl, out, &olen);
            int ok = r == 0 && olen == len + 15 && !memcmp(out + 15, data, len);
            olen = 0;
            wl = encode(p, s, data, len, wire);
            r = feed(p, c, wire, wl, out, &olen);
            CHECK(ok && r == 0 && olen == len && !memcmp(out, data, len) && sg_steps > 4,
                  "%s scatter-gather up + down %zu bytes (%d steps from pieces)", ciphers[ci], len, sg_steps);
        }
        free(c); free(s);
    }
    use_sg = 0;

    /* simple-obfs http: request header before the first output, reply header skipped. ---------- */
    {
        const char *kv[] = {"cipher", "aes-128-gcm", "password", "test-password", "plugin", "obfs",
                            "mode", "http", "host", "cdn.example.com", NULL};
        pc_outbound_t ob;
        const char *msg = NULL;
        memset(&ob, 0, sizeof(ob)); ob.proto = p; ob.port = 8391;
        for (const char *const *k = kv; k[0]; k += 2) p->configure(&ob, k[0], k[1], &msg);
        CHECK(p->configure(&ob, NULL, NULL, &msg) == 0, "obfs http configure");
        void *c = malloc(p->sess_size), *s = malloc(p->sess_size), *snap = malloc(p->sess_size);
        for (int round = 0; round < 3; round++) {
            size_t len = round == 0 ? 1 : (round == 1 ? 5000 : N), olen = 0;
            p->init(c, &ob, &dst); p->init(s, &ob, NULL);
            CHECK(p->tx_max(c, 300) == 0 && p->tx(c, data, 1, wire, 300) == 0, "obfs: no first output without room for its header");
            size_t first = len < 1000 ? len : 1000;
            size_t o1 = p->tx(c, data, first, wire, 8192);
            char *end = o1 ? strstr((char *)wire, "\r\n\r\n") : NULL;
            size_t hl = end ? (size_t)(end + 4 - (char *)wire) : 0;
            const char *cl = end ? strstr((char *)wire, "Content-Length: ") : NULL;
            int hdr_ok = end && !strncmp((char *)wire, "GET / HTTP/1.1\r\nHost: cdn.example.com:8391\r\nUser-Agent: curl/7.", 63)
                         && strstr((char *)wire, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ")
                         && cl && (size_t)atol(cl + 16) == o1 - hl;
            CHECK(hdr_ok, "obfs request header (%zu bytes, Content-Length = the %zu Shadowsocks bytes after it)", hl, o1 - hl);
            size_t wl = o1 + encode(p, c, data + first, len - first, wire + o1);
            int r = feed(p, s, wire + hl, wl - hl, out, &olen);
            CHECK(r == 0 && olen == len + 15 && !memcmp(out + 15, data, len), "obfs upstream %zu bytes", len);
            static const char reply[] = "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.13.4\r\n"
                "Date: Sat, 12 Dec 2026 04:00:00 GMT\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            memcpy(wire, reply, sizeof(reply) - 1);
            wl = sizeof(reply) - 1 + encode(p, s, data, len, wire + sizeof(reply) - 1);
            olen = 0;
            r = feed(p, c, wire, wl, out, &olen);
            CHECK(r == 0 && olen == len && !memcmp(out, data, len), "obfs downstream %zu bytes (reply header skipped)", len);
        }
        /* The header pending state is in the snapshot: a restored first encode replays. */
        p->init(c, &ob, &dst);
        size_t ss = p->snap_size ? p->snap_size : p->sess_size;
        memcpy(snap, c, ss);
        size_t a = p->tx(c, data, 500, wire, 4096);
        memcpy(c, snap, ss);
        uint8_t *again = malloc(4096);
        size_t b = p->tx(c, data, 500, again, 4096);
        char *e1 = strstr((char *)wire, "\r\n\r\n"), *e2 = strstr((char *)again, "\r\n\r\n");
        CHECK(a && a == b && e1 && e2 && (e1 - (char *)wire) == (e2 - (char *)again),
              "obfs snapshot restore: the request header goes out again (%zu bytes)", b);
        free(again);
        static const char *const bad[][8] = {
            {"plugin", "obfs", NULL},                                     /* (No mode.) */
            {"plugin", "obfs", "mode", "tls", NULL},
            {"plugin", "v2ray-plugin", NULL},
        };
        for (int i = 0; i < 3; i++) {
            pc_outbound_t o2;
            memset(&o2, 0, sizeof(o2)); o2.proto = p; o2.port = 443; msg = NULL;
            int rr = p->configure(&o2, "cipher", "aes-128-gcm", &msg) | p->configure(&o2, "password", "x", &msg);
            for (const char *const *k = bad[i]; k[0]; k += 2) rr |= p->configure(&o2, k[0], k[1], &msg);
            if (rr == 0) rr = p->configure(&o2, NULL, NULL, &msg);
            CHECK(rr < 0, "obfs config refused: %s (%s)", bad[i][2] ? bad[i][3] : bad[i][1], msg ? msg : "");
        }
        free(c); free(s); free(snap);
    }

    /* Shadowsocks 2022 / VMess: request generation, and no session without a clock. ------------ */
    {
        pc_outbound_t ob;
        const char *kv[] = {"cipher", "2022-blake3-aes-128-gcm", "password", "AAECAwQFBgcICQoLDA0ODw==", NULL};
        configure(p, &ob, kv);
        void *c = malloc(p->sess_size);
        CHECK(p->init(c, &ob, &dst) == 0 && p->tx(c, NULL, 0, wire, 40) == 0, "ss2022 flush needs room for the header");
        size_t o = p->tx(c, data, 100, wire, 4096);
        CHECK(o == 16 + 11 + 16 + 15 + 2 + 100 + 16, "ss2022 request: salt + fixed + variable header (%zu)", o);
        now = 0;
        CHECK(p->init(c, &ob, &dst) < 0, "ss2022 refuses to start without a clock");
        now = 1765000000;
        const char *bad[] = {"cipher", "2022-blake3-aes-256-gcm", "password", "AAECAwQFBgcICQoLDA0ODw==", NULL};
        const char *msg = NULL; pc_outbound_t ob2; memset(&ob2, 0, sizeof(ob2)); ob2.proto = p;
        for (const char *const *k = bad; k[0]; k += 2) p->configure(&ob2, k[0], k[1], &msg);
        CHECK(p->configure(&ob2, NULL, NULL, &msg) < 0, "ss2022 rejects a key of the wrong size (%s)", msg);
        free(c);
    }
    {
        const pc_proto_t *v = pc_proto_find("vmess");
        const char *ciph[] = {"auto", "aes-128-gcm", "none", "zero"};
        for (int i = 0; i < 4; i++) {
            pc_outbound_t ob;
            const char *kv[] = {"uuid", "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId", "0", "cipher", ciph[i], NULL};
            configure(v, &ob, kv);
            void *c = malloc(v->sess_size);
            int r = v->init(c, &ob, &dst);
            size_t o = v->tx(c, data, 3000, wire, 8192);
            size_t m = v->tx_max(c, 8192);
            size_t t = v->tx_close(c, wire, 64);
            CHECK(r == 0 && o > 16 + 18 + 8 + 42 + 16 + 3000 && (i == 3 ? m == PC_PASS && t == 0 : m > 0 && t > 0),
                  "vmess %s request (%zu bytes, %zu sess)", ciph[i], o, v->sess_size);
            {   /* Data from pieces: the same bytes; snapshot (prefix) restore replays them. */
                size_t ss = v->snap_size ? v->snap_size : v->sess_size;
                void *sn = malloc(v->sess_size);
                uint8_t *w1 = malloc(8192), *w2 = malloc(8192);
                memcpy(sn, c, ss);
                size_t a = v->tx(c, data + 5, 2500, w1, 8192);
                memcpy(c, sn, ss);
                use_sg = 1; sg_steps = 0;
                size_t b = tx_step(v, c, data + 5, 2500, w2, 8192);
                use_sg = 0;
                CHECK(a && a == b && !memcmp(w1, w2, a) && sg_steps == (i < 2),
                      "vmess %s data from pieces / snapshot replay (%zu of %zu)", ciph[i], ss, v->sess_size);
                free(sn); free(w1); free(w2);
            }
            free(c);
        }
        pc_outbound_t ob; const char *msg = NULL; memset(&ob, 0, sizeof(ob)); ob.proto = v;
        v->configure(&ob, "uuid", "b831381d-6324-4d53-ad4f-8cda48b30811", &msg);
        CHECK(v->configure(&ob, "alterId", "64", &msg) < 0, "vmess rejects legacy alterId (%s)", msg);
    }

    /* SOCKS5 ----------------------------------------------------------------------------------- */
    {
        const pc_proto_t *sp = pc_proto_find("socks5");
        pc_outbound_t ob;
        const char *kv[] = {"username", "u1", "password", "pw2", NULL};
        configure(sp, &ob, kv);
        void *c = malloc(sp->sess_size);
        sp->init(c, &ob, &dst);
        size_t m = sp->tx_max(c, 4096), o = sp->tx(c, NULL, 0, wire, 4096);
        static const uint8_t req[] = {5, 1, 2, 1, 2, 'u', '1', 3, 'p', 'w', '2', 5, 1, 0, 3, 11,
            'e','x','a','m','p','l','e','.','c','o','m', 1, 187};
        CHECK(m == 0 && o == sizeof(req) && !memcmp(wire, req, o) && sp->tx(c, NULL, 0, wire, 4096) == 0,
              "socks5 greeting + auth + connect at once, payload held");
        static const uint8_t rep[] = {5, 2, 1, 0, 5, 0, 0, 3, 4, 'h', 'o', 's', 't', 0, 80, 'H', 'T', 'T', 'P'};
        size_t olen = 0;
        int r = feed(sp, c, rep, sizeof(rep), out, &olen);
        CHECK(r == 0 && olen == 4 && !memcmp(out, "HTTP", 4) && sp->tx_max(c, 100) == PC_PASS, "socks5 replies parsed, then pass-through");
        sp->init(c, &ob, &dst); sp->tx(c, NULL, 0, wire, 4096); olen = 0;
        static const uint8_t deny[] = {5, 2, 1, 1};
        CHECK(feed(sp, c, deny, sizeof(deny), out, &olen) == -1, "socks5 authentication failure detected");
        free(c);
    }

    /* HTTP CONNECT ----------------------------------------------------------------------------- */
    {
        const pc_proto_t *hp = pc_proto_find("http");
        pc_outbound_t ob;
        const char *kv[] = {"username", "user", "password", "pa", NULL};
        configure(hp, &ob, kv);
        void *c = malloc(hp->sess_size);
        hp->init(c, &ob, &dst);
        size_t m = hp->tx_max(c, 4096), o = hp->tx(c, NULL, 0, wire, 4096);
        wire[o] = 0;
        CHECK(m == 0 && !strcmp((char *)wire, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
              "Proxy-Authorization: Basic dXNlcjpwYQ==\r\n\r\n") && hp->tx(c, NULL, 0, wire, 4096) == 0,
              "http CONNECT request, payload held");
        const char *resp = "HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\n\r\nhello";
        size_t olen = 0;
        int r = feed(hp, c, (const uint8_t *)resp, strlen(resp), out, &olen);
        CHECK(r == 0 && olen == 5 && !memcmp(out, "hello", 5) && hp->tx_max(c, 10) == PC_PASS, "http 200 parsed, then pass-through");
        hp->init(c, &ob, &dst); olen = 0;
        const char *no = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        CHECK(feed(hp, c, (const uint8_t *)no, strlen(no), out, &olen) == -1, "http 407 rejected");
        free(c);
    }

    /* Scattered AEAD input with an appended trailer (pc_aead_sg_append(), VLESS records' content
     * type): the same as sealing / opening the gathered bytes. */
    for (int ci = 0; ci < 3; ci++) {
        const pc_aead_alg_t *a = pc_aead_find(ciphers[ci], 0);
        uint8_t key[32], nonce[12], ad[5] = {0x17, 3, 3, 0, 0}, t1[16], t2[16], tr = 0x17;
        static uint8_t plain[20000], junk[20000 + 64], c1[20000], c2[20000];
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 13);
        memset(nonce, 9, 12);
        int ok = 1;
        for (int round = 0; round < 20 && ok; round++) {
            size_t n = (size_t)(rand() % 16384);
            for (size_t i = 0; i < n; i++) plain[i] = (uint8_t)rand();
            plain[n] = tr;
            a->seal(key, nonce, ad, 5, plain, n + 1, c1, t1);
            pc_aead_sg_begin(junk, n, sg_pc, n ? scatter(plain, n) : 0);
            memset(junk, 0xee, n + 1);
            ok &= pc_aead_sg_is(junk, n) && pc_aead_sg_append(&tr, 1) == 0;
            a->seal(key, nonce, ad, 5, junk, n + 1, c2, t2);
            pc_aead_sg_end();
            ok &= !memcmp(c1, c2, n + 1) && !memcmp(t1, t2, 16);
            pc_aead_sg_begin(junk, n, sg_pc, n ? scatter(plain, n) : 0);   /* Gathered instead. */
            pc_aead_sg_gather();
            ok &= !memcmp(junk, plain, n) && !pc_aead_sg_is(junk, n);
        }
        CHECK(ok, "%s: scattered input + appended trailer = gathered", ciphers[ci]);
    }

    printf("RESULT: %s\n", fails ? "FAIL" : "ALL PASS");
    return fails != 0;
}
