/* Check an outbound of a configuration against its real server, with the same protocol code as
 * the router firmware:
 *   pc_check <config.yaml> <proxy> tcp <host> <port> <path>   HTTP GET through the proxy
 *   pc_check <config.yaml> <proxy> dns <server-ip> <name>     DNS query over the proxy's UDP
 * Prints the HTTP status line / the A records and the time taken. */
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "pc_config.h"
#include "pc_proto.h"

int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { while (n) { ssize_t k = getrandom(b, n, 0); if (k > 0) { b += k; n -= (size_t)k; } } }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return (int64_t)time(NULL); }

static double now(void) { struct timeval tv; gettimeofday(&tv, NULL); return tv.tv_sec + tv.tv_usec / 1e6; }

static int resolve(const char *host, uint16_t port, int type, struct sockaddr_in *out) {
    struct addrinfo h = {.ai_family = AF_INET, .ai_socktype = type}, *r;
    if (getaddrinfo(host, NULL, &h, &r)) return -1;
    *out = *(struct sockaddr_in *)r->ai_addr; out->sin_port = htons(port);
    freeaddrinfo(r);
    return 0;
}

static int send_all(int fd, const uint8_t *p, size_t n) {
    while (n) { ssize_t k = send(fd, p, n, 0); if (k <= 0) return -1; p += k; n -= (size_t)k; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 7 && !(argc == 6 && !strcmp(argv[3], "dns"))) { fprintf(stderr, "usage: see source\n"); return 2; }
    static char text[65536];
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 2; }
    text[fread(text, 1, sizeof(text) - 1, f)] = 0; fclose(f);
    const char *err; int line;
    pc_config_t *cfg = pc_config_load(text, &err, &line);
    if (!cfg) { printf("config line %d: %s\n", line, err); return 1; }
    pc_outbound_t *ob = NULL;
    for (int i = 0; i < cfg->n_outbounds; i++) if (!strcmp(cfg->outbounds[i].name, argv[2])) ob = &cfg->outbounds[i];
    if (!ob) { printf("no proxy named %s\n", argv[2]); return 1; }
    const pc_proto_t *p = ob->proto;
    double t0 = now();
    struct timeval tv = {15, 0};

    if (!strcmp(argv[3], "dns")) {
        struct sockaddr_in srv;
        if (!p->udp_encode && !p->init_udp) { printf("FAIL %s: %s carries no UDP here\n", ob->name, p->type); return 1; }
        if (resolve(ob->server, ob->port, SOCK_DGRAM, &srv) < 0) { printf("cannot resolve %s\n", ob->server); return 1; }
        uint8_t q[300], out[2048], buf[4096];
        size_t ql = 12;
        memcpy(q, "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12);
        char name[256]; strncpy(name, argv[5], sizeof(name) - 1); name[sizeof(name) - 1] = 0;
        for (char *lbl = strtok(name, "."); lbl; lbl = strtok(NULL, ".")) { q[ql++] = (uint8_t)strlen(lbl); memcpy(q + ql, lbl, strlen(lbl)); ql += strlen(lbl); }
        memcpy(q + ql, "\x00\x00\x01\x00\x01", 5); ql += 5;
        pc_target_t dst = {.atyp = PC_ATYP_IPV4, .alen = 4, .port = 53};
        inet_pton(AF_INET, argv[4], dst.addr);
        uint8_t *ans = NULL; long an = -1;
        if (p->udp_encode) {
            void *s = malloc(p->udp_sess_size);
            if (p->udp_init(s, ob) < 0) { printf("FAIL udp session\n"); return 1; }
            int fd = socket(AF_INET, SOCK_DGRAM, 0);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            size_t o = p->udp_encode(s, &dst, q, ql, out, sizeof(out));
            sendto(fd, out, o, 0, (struct sockaddr *)&srv, sizeof(srv));
            ssize_t r = recv(fd, buf, sizeof(buf), 0);
            pc_target_t src;
            if (r > 0) an = p->udp_decode(s, buf, (size_t)r, &src, &ans);
        } else {                                   /* UDP inside the TCP stream (vmess). */
            void *s = malloc(p->sess_size);
            if (p->init_udp(s, ob, &dst) < 0) { printf("FAIL udp session\n"); return 1; }
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            if (connect(fd, (struct sockaddr *)&srv, sizeof(srv)) < 0) { perror("connect"); return 1; }
            size_t o = p->tx(s, q, ql, out, sizeof(out));
            send_all(fd, out, o);
            size_t have = 0;
            while (an < 0) {
                size_t need = p->rx_need(s);
                if (have && have >= need) {
                    size_t ol = 0; uint8_t *op = NULL;
                    long used = p->rx(s, buf, need ? need : have, &op, &ol);
                    if (used < 0) break;
                    if (ol) { memcpy(out, op, ol); ans = out; an = (long)ol; }
                    memmove(buf, buf + used, have - (size_t)used); have -= (size_t)used;
                    continue;
                }
                ssize_t r = recv(fd, buf + have, sizeof(buf) - have, 0);
                if (r <= 0) break;
                have += (size_t)r;
            }
        }
        if (an < 12) { printf("FAIL %s (%s) DNS over UDP: no answer (%.0f ms)\n", ob->name, p->type, (now() - t0) * 1e3); return 1; }
        printf("OK   %s (%s) DNS over UDP via %s: %s ->", ob->name, p->type, argv[4], argv[5]);
        for (long i = 12; i + 16 <= an; i++)              /* A records (crude scan of the answers). */
            if (ans[i] == 0xc0 && ans[i + 2] == 0 && ans[i + 3] == 1 && ans[i + 10] == 0 && ans[i + 11] == 4) {
                printf(" %u.%u.%u.%u", ans[i + 12], ans[i + 13], ans[i + 14], ans[i + 15]); i += 15;
            }
        printf(" (%.0f ms)\n", (now() - t0) * 1e3);
        return 0;
    }

    /* TCP: GET path through the proxy. */
    struct sockaddr_in srv;
    if (resolve(ob->server, ob->port, SOCK_STREAM, &srv) < 0) { printf("cannot resolve %s\n", ob->server); return 1; }
    pc_target_t dst = {.atyp = PC_ATYP_DOMAIN, .alen = (uint8_t)strlen(argv[4]), .port = (uint16_t)atoi(argv[5])};
    memcpy(dst.addr, argv[4], dst.alen);
    void *s = malloc(p->sess_size);
    if (p->init(s, ob, &dst) < 0) { printf("FAIL session (clock?)\n"); return 1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&srv, sizeof(srv)) < 0) { perror("connect"); return 1; }
    static uint8_t req[1024], out[70000], buf[140000], resp[200000];
    int rl = snprintf((char *)req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: pc_check\r\nConnection: close\r\n\r\n", argv[6], argv[4]);
    size_t sent = 0, have = 0, got = 0;
    int eof = 0;
    while (!eof || have) {
        /* Upstream: protocol bytes (handshakes), then the request once accepted. */
        size_t m = p->tx_max(s, sizeof(out));
        size_t o = 0;
        if (m == PC_PASS) { if (sent < (size_t)rl) { memcpy(out, req + sent, (size_t)rl - sent); o = (size_t)rl - sent; sent = (size_t)rl; } }
        else if (m && sent < (size_t)rl) { size_t n = (size_t)rl - sent < m ? (size_t)rl - sent : m; o = p->tx(s, req + sent, n, out, sizeof(out)); sent += n; }
        else o = p->tx(s, NULL, 0, out, sizeof(out));
        if (o && send_all(fd, out, o) < 0) break;
        /* Downstream. */
        size_t need = p->rx_need(s);
        if (have && need == PC_PASS) { memcpy(resp + got, buf, have); got += have; have = 0; continue; }
        if (have && have >= need) {
            size_t ol = 0; uint8_t *op = NULL;
            long used = p->rx(s, buf, need ? need : have, &op, &ol);
            if (used < 0) { printf("FAIL %s (%s): protocol/authentication error from the server\n", ob->name, p->type); return 1; }
            if (ol && got + ol < sizeof(resp)) { memcpy(resp + got, op, ol); got += ol; }
            memmove(buf, buf + used, have - (size_t)used); have -= (size_t)used;
            continue;
        }
        if (eof) break;
        ssize_t r = recv(fd, buf + have, sizeof(buf) - have, 0);
        if (r <= 0) eof = 1; else have += (size_t)r;
    }
    resp[got < sizeof(resp) ? got : sizeof(resp) - 1] = 0;
    char *eol = strstr((char *)resp, "\r\n");
    if (eol) *eol = 0;
    int ok = !strncmp((char *)resp, "HTTP/1.", 7);
    printf("%s %s (%s) TCP http://%s%s -> \"%s\", %zu bytes (%.0f ms)\n", ok ? "OK  " : "FAIL", ob->name, p->type,
           argv[4], argv[6], got ? (char *)resp : "(nothing)", got, (now() - t0) * 1e3);
    return !ok;
}
