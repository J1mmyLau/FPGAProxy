/*
 * White-box test of XTLS Vision in the VLESS plug-in (proto_vless.c is included): the session is
 * put past its handshake with known record keys, and this file plays the server (opens the
 * client's records, seals its own), checking the frames byte by byte against the rules of
 * sing-box / Xray-core: request addons, uuid on the first frame only, padding lengths, the inner
 * TLS 1.3 detection, cmd 2 (direct) and the pass-through after it, cmd 1 (end) for a plain inner
 * connection, frames across records, a wrong uuid refused.
 */
#include <stdio.h>
#include <stdlib.h>
#include "../core/proto_vless.c"

int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return 1700000000; }

static int fails;
#define CHECK(c, ...) do { int _ok = (c); printf("%s ", _ok ? "PASS" : "FAIL"); printf(__VA_ARGS__); \
    printf("\n"); if (!_ok) fails++; } while (0)

static vl_cfg_t cfg;
static pc_outbound_t ob;
static uint64_t srv_rx_seq, srv_tx_seq;

static void start(vl_sess_t *s, int vision) {
    memset(&cfg, 0, sizeof(cfg));
    pc_uuid_parse("b831381d-6324-4d53-ad4f-8cda48b30811", cfg.uuid);
    cfg.have_uuid = cfg.have_pub = 1; cfg.vision = (uint8_t)vision;
    memset(cfg.pub, 9, 32); strcpy(cfg.sni, "www.example.com");
    ob.cfg = &cfg;
    pc_target_t t = {.atyp = PC_ATYP_IPV4, .addr = {192, 0, 2, 1}, .port = 443};
    if (vl_init(s, &ob, &t)) { printf("FAIL init\n"); exit(1); }
    hs_free(s);
    s->phase = PH_DONE; s->ch_sent = 1; s->fin_len = 0; s->fin_sent = 1;     /* (No Finished to send.) */
    s->alg = pc_aead_find("aes-128-gcm", 0);
    pc_random(s->tx_key, 32); pc_random(s->tx_iv, 12); pc_random(s->rx_key, 32); pc_random(s->rx_iv, 12);
    srv_rx_seq = srv_tx_seq = 0;
}

/* Server side: opens the client's records in w[0..n) into pt; plaintext length or -1. */
static long srv_open(vl_sess_t *s, uint8_t *w, size_t n, uint8_t *pt) {
    size_t o = 0, p = 0;
    while (o < n) {
        size_t l = ld16(w + o + 3), k;
        uint8_t nonce[12];
        if (o + 5 + l > n) return -1;
        rec_nonce(s->tx_iv, srv_rx_seq++, nonce);
        if (s->alg->open(s->tx_key, nonce, w + o, 5, w + o + 5, l - 16, w + o + 5 + l - 16, pt + p)) return -1;
        k = l - 16;
        if (pt[p + k - 1] != 0x17) return -1;
        p += k - 1; o += 5 + l;
    }
    return (long)p;
}

/* Server side: seals pt as one record and feeds it to the client; the plaintext it gave. */
static long srv_send(vl_sess_t *s, const uint8_t *pt, size_t n, uint8_t *out, size_t *olen) {
    static uint8_t r[REC_MAX + 64];
    uint8_t nonce[12], *o;
    r[0] = 0x17; r[1] = 3; r[2] = 3; st16(r + 3, n + 17);
    memcpy(r + 5, pt, n); r[5 + n] = 0x17;
    rec_nonce(s->rx_iv, srv_tx_seq++, nonce);
    s->alg->seal(s->rx_key, nonce, r, 5, r + 5, n + 1, r + 5, r + 6 + n);
    if (vl_rx_need(s) != 5 || vl_rx(s, r, 5, &o, olen) != 5 || vl_rx_need(s) != n + 17) return -2;
    long u = vl_rx(s, r + 5, n + 17, &o, olen);
    if (u >= 0 && *olen) memmove(out, o, *olen);
    return u;
}

static size_t frame(uint8_t *p, const uint8_t *uuid, uint8_t cmd, const uint8_t *c, size_t cn, size_t pad) {
    size_t o = 0;
    if (uuid) { memcpy(p, uuid, 16); o = 16; }
    p[o++] = cmd; st16(p + o, cn); st16(p + o + 2, pad); o += 4;
    memcpy(p + o, c, cn); memset(p + o + cn, 0xee, pad);
    return o + cn + pad;
}

int main(void) {
    static vl_sess_t s;
    static uint8_t wire[20000], pt[20000], in[9000], out[20000], buf[20000];
    size_t olen;
    srand(1);
    for (size_t i = 0; i < sizeof(in); i++) in[i] = (uint8_t)(i * 7 + 3);

    /* 1. Inner TLS 1.3: ClientHello padded (long), ServerHello back, then direct both ways. */
    start(&s, 1);
    CHECK(!vl_tx_sg(&s) && vl_tx_max(&s, 8192) > 0 && vl_tx_max(&s, 8192) <= (size_t)(8192 - 22 - s.req_len - 21 - 1400),
          "vision: frames are made from a gathered chunk, room for the request, uuid, header, padding");
    in[0] = 0x16; in[1] = 3; in[2] = 1; in[3] = 2; in[4] = 0; in[5] = 1;      /* ClientHello, 517 bytes */
    size_t n = vl_tx(&s, in, 517, wire, sizeof(wire));
    long p = n ? srv_open(&s, wire, n, pt) : -1;
    size_t rl = s.req_len;
    CHECK(p > 0 && pt[17] == 18 && pt[18] == 0x0a && pt[19] == 16 && !memcmp(pt + 20, "xtls-rprx-vision", 16) && pt[36] == 1,
          "vision: request addons = flow xtls-rprx-vision (protobuf), command TCP");
    const uint8_t *f = pt + rl;
    size_t cl = p > 0 ? ld16(f + 17) : 0, pl = p > 0 ? ld16(f + 19) : 0;
    CHECK(p > 0 && !memcmp(f, cfg.uuid, 16) && f[16] == 0 && cl == 517 && cl + pl >= 900 && cl + pl < 1400 &&
          !memcmp(f + 21, in, 517) && (size_t)p == rl + 21 + cl + pl && s.v.tls,
          "vision: ClientHello in the first frame (uuid, continue), long padding to %zu bytes", cl + pl);

    uint8_t sh[128] = {0x16, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3};                /* ServerHello, TLS 1.3 */
    sh[43] = 32; sh[76] = 0x13; sh[77] = 0x01;
    memcpy(sh + 120, "\x00\x2b\x00\x02\x03\x04", 6);
    size_t m = 0;
    buf[m++] = 0; buf[m++] = 0;                                               /* VLESS response */
    m += frame(buf + m, cfg.uuid, 0, sh, 127, 600);
    uint8_t ccs[6] = {0x14, 3, 3, 0, 1, 1}, ee[40] = {0x17, 3, 3, 0, 35};     /* (The rest of the flight.) */
    size_t m1 = 2 + 21 + 100;                  /* Split inside the ServerHello (after its cipher suite). */
    long r1 = srv_send(&s, buf, m1, out, &olen);
    size_t got = olen;
    long r2 = srv_send(&s, buf + m1, m - m1, out + got, &olen);
    got += olen;
    CHECK(r1 > 0 && r2 > 0 && got == 127 && !memcmp(out, sh, 127) && s.v.xtls && s.v.tls12 && s.v.filter == 0,
          "vision: ServerHello unpadded across records (%zu bytes), TLS 1.3 + TLS_AES_128_GCM_SHA256 seen", got);
    m = frame(buf, NULL, 0, ccs, 6, 10);
    m += frame(buf + m, NULL, 0, ee, 40, 0);
    CHECK(srv_send(&s, buf, m, out, &olen) > 0 && olen == 46 && !memcmp(out, ccs, 6) && !memcmp(out + 6, ee, 40),
          "vision: two frames in one record (continue)");

    n = vl_tx(&s, ccs, 6, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    CHECK(p > 0 && pt[0] == 0 && ld16(pt + 1) == 6 && ld16(pt + 1) + ld16(pt + 3) >= 900 && !memcmp(pt + 5, ccs, 6) &&
          (size_t)p == (size_t)(5 + 6 + ld16(pt + 3)) && vl_tx_max(&s, 8192) != PC_PASS,
          "vision: next frame without uuid; ChangeCipherSpec stays padded");
    uint8_t app[300] = {0x17, 3, 3, 1, 39};
    n = vl_tx(&s, app, 300, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    CHECK(p > 0 && pt[0] == 2 && ld16(pt + 1) == 300 && !memcmp(pt + 5, app, 300) && vl_tx_max(&s, 8192) == PC_PASS,
          "vision: first application data record: cmd 2 (direct), then the client's bytes go raw");

    uint8_t a1[200] = {0x17, 3, 3, 0, 195}, a2[1000] = {0x17, 3, 3, 3, 227};
    m = frame(buf, NULL, 0, a1, 200, 55);
    m += frame(buf + m, NULL, 2, a2, 1000, 77);
    CHECK(srv_send(&s, buf, m, out, &olen) > 0 && olen == 1200 && !memcmp(out, a1, 200) && !memcmp(out + 200, a2, 1000) &&
          vl_rx_need(&s) == PC_PASS, "vision: server's cmd 2: the reply goes raw (pass-through) after its record");

    /* 1b. Records across chunks; the first application data record (the client's Finished, after
     * ChangeCipherSpec) inside a chunk: two frames, cmd 0 for the bytes before it, cmd 2 from it. */
    start(&s, 1);
    in[0] = 0x16; in[1] = 3; in[2] = 1; in[3] = 2; in[4] = 0; in[5] = 1;
    n = vl_tx(&s, in, 300, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    size_t n2 = vl_tx(&s, in + 300, 217, wire, sizeof(wire)); long p2 = n2 ? srv_open(&s, wire, n2, pt) : -1;
    m = 0; buf[m++] = 0; buf[m++] = 0;
    m += frame(buf + m, cfg.uuid, 0, sh, 127, 0);
    long r3 = srv_send(&s, buf, m, out, &olen);
    CHECK(p > 0 && p2 > 0 && r3 > 0 && s.v.xtls && !s.v.ulost && s.v.uskip == 0 && pt[0] == 0 && ld16(pt + 1) == 217,
          "vision: the ClientHello record followed across two chunks");
    uint8_t ch2[3 + 3 + 58 + 40];
    memcpy(ch2, ccs, 6); ch2[6] = 0x17; ch2[7] = 3; ch2[8] = 3; ch2[9] = 0; ch2[10] = 53;
    for (size_t q = 11; q < sizeof(ch2); q++) ch2[q] = (uint8_t)q;
    ch2[64] = 0x17; ch2[65] = 3; ch2[66] = 3; ch2[67] = 1; ch2[68] = 0;      /* (The next record starts.) */
    n = vl_tx(&s, ch2, 3, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    CHECK(p > 0 && pt[0] == 0 && ld16(pt + 1) == 3 && vl_tx_max(&s, 8192) != PC_PASS, "vision: half a ChangeCipherSpec: cmd 0");
    n = vl_tx(&s, ch2 + 3, sizeof(ch2) - 3, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    const uint8_t *f2 = pt + 5 + ld16(pt + 1) + ld16(pt + 3);
    CHECK(p > 0 && pt[0] == 0 && ld16(pt + 1) == 3 && !memcmp(pt + 5, ch2 + 3, 3) && ld16(pt + 3) <= 1395 &&
          f2[0] == 2 && ld16(f2 + 1) == sizeof(ch2) - 6 && !memcmp(f2 + 5, ch2 + 6, sizeof(ch2) - 6) &&
          (size_t)p == (size_t)(f2 + 5 + ld16(f2 + 1) + ld16(f2 + 3) - pt) && ld16(pt + 3) + 5 + ld16(f2 + 3) <= 1400 &&
          vl_tx_max(&s, 8192) == PC_PASS,
          "vision: application data record at offset 3 of a chunk: frames of 3 (cmd 0) + %zu bytes (cmd 2), then raw",
          sizeof(ch2) - 6);
    start(&s, 1);
    memcpy(in, "GET / HTTP/1.1\r\n", 16);
    n = vl_tx(&s, in, 100, wire, sizeof(wire));
    CHECK(n && s.v.ulost && !s.v.tls, "vision: not TLS inside: no record tracking");

    /* 2. Plain inner connection (HTTP): short padding, cmd 1 after a few packets, then plain VLESS. */
    start(&s, 1);
    memcpy(in, "POST /upload HTTP/1.1\r\n", 23);
    int k, end_at = -1, padok = 1;
    for (k = 0; k < 10 && end_at < 0; k++) {
        n = vl_tx(&s, in, 3000, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
        const uint8_t *g = pt + (k == 0 ? rl + 16 : 0);
        if (p < 0 || ld16(g + 1) != 3000 || ld16(g + 3) > 255 || memcmp(g + 5, in, 3000)) padok = 0;
        if (p > 0 && g[0] == 1) end_at = k;
    }
    CHECK(padok && end_at >= 3 && end_at <= 7 && s.v.tx == VT_PLAIN && vl_tx_sg(&s),
          "vision: plain inner data: short padding (<= 255), cmd 1 at packet %d", end_at + 1);
    n = vl_tx(&s, in, 5000, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    CHECK(p == 5000 && !memcmp(pt, in, 5000), "vision: after cmd 1: plain VLESS records");
    m = 0; buf[m++] = 0; buf[m++] = 0;
    m += frame(buf + m, cfg.uuid, 1, (const uint8_t *)"HTTP/1.1 200 OK\r\n", 17, 3);
    memcpy(buf + m, "tail", 4); m += 4;                                        /* (Not expected: kept.) */
    CHECK(srv_send(&s, buf, m, out, &olen) > 0 && olen == 21 && !memcmp(out, "HTTP/1.1 200 OK\r\ntail", 21) &&
          s.v.rx == VR_PLAIN, "vision: server's cmd 1: plain after it");
    CHECK(srv_send(&s, in, 4000, out, &olen) > 0 && olen == 4000 && !memcmp(out, in, 4000) && vl_rx_need(&s) == 5,
          "vision: plain records pass unchanged");

    /* 3. A frame header split across records; a wrong uuid. */
    start(&s, 1);
    m = 0; buf[m++] = 0; buf[m++] = 0;
    m += frame(buf + m, cfg.uuid, 0, in, 2000, 300);
    long q1 = srv_send(&s, buf, 2 + 18, out, &olen); size_t g1 = olen;
    long q2 = q1 >= 0 ? srv_send(&s, buf + 20, m - 20, out + g1, &olen) : -1;
    CHECK(q1 >= 0 && q2 >= 0 && g1 == 0 && olen == 2000 && !memcmp(out, in, 2000), "vision: frame header across records");
    start(&s, 1);
    uint8_t bad[16]; memcpy(bad, cfg.uuid, 16); bad[15] ^= 1;
    m = 0; buf[m++] = 0; buf[m++] = 0;
    m += frame(buf + m, bad, 0, in, 100, 0);
    CHECK(srv_send(&s, buf, m, out, &olen) < 0, "vision: a frame with another uuid refused");

    /* 4. Without Vision: no addons, no frames. */
    start(&s, 0);
    n = vl_tx(&s, in, 517, wire, sizeof(wire)); p = n ? srv_open(&s, wire, n, pt) : -1;
    CHECK(p == (long)(s.req_len + 517) && pt[17] == 0 && pt[18] == 1 && !memcmp(pt + s.req_len, in, 517) && vl_tx_sg(&s),
          "flow \"\": no addons, payload as is");

    printf(fails ? "SOME TESTS FAILED (%d)\n" : "ALL PASS\n", fails);
    return fails != 0;
}
