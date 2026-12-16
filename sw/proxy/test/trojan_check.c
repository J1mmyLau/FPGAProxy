/*
 * Trojan client check (POSIX sockets, Linux / macOS): the proto_trojan plug-in against a server,
 * then an HTTP GET of a destination through it.
 *   TJ_PASSWORD=<password> trojan_check <server> <port> <host> <port> [path] [options]
 *     sni=<name>  fingerprint=<sha256 hex>  skip  ca=<root.der>  alpn=<proto>  if=<interface: macOS>
 *     raw (send "ping\n" instead of an HTTP request: TLS echo servers), dump (print the reply)
 * Prints the reply's first line, its size, the time of the handshake and the plug-in's counters.
 */
#include <arpa/inet.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "pc_proto.h"
#include "pc_x509.h"

void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
void pc_random(uint8_t *b, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(b, 1, n, f) != n) abort();
    fclose(f);
}
int64_t pc_time(void) { return (int64_t)time(NULL); }
int pc_prefer_hw = 0;

static double now_ms(void) { struct timeval t; gettimeofday(&t, NULL); return t.tv_sec * 1e3 + t.tv_usec / 1e3; }

static int send_all(int fd, const uint8_t *b, size_t n) {
    while (n) { ssize_t k = send(fd, b, n, 0); if (k <= 0) return -1; b += k; n -= (size_t)k; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: TJ_PASSWORD=.. trojan_check <server> <port> <host> <port> [path] [sni=..] [fingerprint=..] [skip] [ca=..] [alpn=..] [if=..] [raw]\n"); return 2; }
    const pc_proto_t *p = pc_proto_find("trojan");
    pc_outbound_t ob;
    const char *msg = "", *path = "/", *ifname = NULL, *pw = getenv("TJ_PASSWORD");
    int raw = 0, dump = 0;
    static uint8_t cader[8192];
    memset(&ob, 0, sizeof(ob));
    snprintf(ob.name, sizeof(ob.name), "t"); snprintf(ob.server, sizeof(ob.server), "%s", argv[1]);
    ob.port = (uint16_t)atoi(argv[2]); ob.proto = p;
    if (!pw || p->configure(&ob, "password", pw, &msg) < 0) { fprintf(stderr, "TJ_PASSWORD not set\n"); return 2; }
    for (int i = 5; i < argc; i++) {
        char *a = argv[i], *eq = strchr(a, '=');
        if (a[0] == '/') { path = a; continue; }
        if (!strcmp(a, "skip")) { p->configure(&ob, "skip-cert-verify", "true", &msg); continue; }
        if (!strcmp(a, "raw")) { raw = 1; continue; }
        if (!strcmp(a, "dump")) { dump = 1; continue; }
        if (!eq) { fprintf(stderr, "bad option %s\n", a); return 2; }
        *eq = 0;
        if (!strcmp(a, "ca")) {
            FILE *f = fopen(eq + 1, "rb"); size_t n = f ? fread(cader, 1, sizeof(cader), f) : 0;
            if (!n || pc_x509_add_root(cader, n) < 0) { fprintf(stderr, "ca: cannot use %s\n", eq + 1); return 2; }
        } else if (!strcmp(a, "if")) ifname = eq + 1;
        else if (p->configure(&ob, a, eq + 1, &msg) < 0) { fprintf(stderr, "%s\n", msg); return 2; }
    }
    if (p->configure(&ob, NULL, NULL, &msg) < 0) { fprintf(stderr, "%s\n", msg); return 2; }

    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *ai;
    if (getaddrinfo(argv[1], argv[2], &hints, &ai)) { fprintf(stderr, "cannot resolve the server\n"); return 1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
#ifdef IP_BOUND_IF
    if (ifname) { int ix = (int)if_nametoindex(ifname); setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ix, sizeof(ix)); }
#endif
    struct timeval tv = { 20, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    double t0 = now_ms();
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) { perror("connect"); return 1; }
    double t1 = now_ms();

    pc_target_t dst = { PC_ATYP_DOMAIN, (uint8_t)strlen(argv[3]), {0}, (uint16_t)atoi(argv[4]) };
    memcpy(dst.addr, argv[3], dst.alen);
    static uint8_t sess[PC_SESS_MAX], buf[PC_RX_STEP_MAX], out[65536];
    if (p->init(sess, &ob, &dst) < 0) { printf("FAIL init: %s\n", pc_trojan_error); return 1; }
    size_t n = p->tx(sess, NULL, 0, out, sizeof(out));
    if (!n || send_all(fd, out, n) < 0) { printf("FAIL ClientHello\n"); return 1; }
    char req[512];
    int rl = raw ? snprintf(req, sizeof(req), "ping\n")
                 : snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", path, argv[3]);
    int sent = 0;
    size_t have = 0, total = 0;
    double t_hs = 0;
    char first[200] = "";
    for (;;) {
        size_t need = p->rx_need(sess);
        if (need == 0 || need == PC_PASS) need = 1;
        while (have < need) {
            ssize_t k = recv(fd, buf + have, need - have, 0);
            if (k <= 0) goto done;
            have += (size_t)k;
        }
        uint8_t *o; size_t ol;
        long c = p->rx(sess, buf, have, &o, &ol);
        if (c < 0) { printf("FAIL %s: %s\n", t_hs ? "data" : "handshake", pc_trojan_error); return 1; }
        if (ol) {
            if (!total) { size_t l = ol < sizeof(first) - 1 ? ol : sizeof(first) - 1; memcpy(first, o, l); first[strcspn(first, "\r\n")] = 0; }
            if (dump) { for (size_t i = 0; i < ol && i < 400; i++) putchar(o[i] >= 32 && o[i] < 127 ? o[i] : o[i] == '\n' ? '\n' : '.'); }
            total += ol;
        }
        memmove(buf, buf + c, have - (size_t)c); have -= (size_t)c;
        if (!sent && p->tx_want && p->tx_want(sess)) {
            t_hs = now_ms();
            n = p->tx(sess, (const uint8_t *)req, (size_t)rl, out, sizeof(out));
            if (!n || send_all(fd, out, n) < 0) { printf("FAIL request\n"); return 1; }
            sent = 1;
        }
        if (raw && total >= 4) break;
    }
done:
    close(fd);
    if (!t_hs) { printf("FAIL handshake: %s (connection closed)\n", pc_trojan_error[0] ? pc_trojan_error : "-"); return 1; }
    printf("%s: \"%s\", %zu bytes; TCP connect %.0f ms, TLS handshake %.0f ms; handshakes %u, chains verified %u, from cache %u\n",
           total ? "OK" : "FAIL (no reply)", first, total, t1 - t0, t_hs - t1, pc_trojan_stats[0], pc_trojan_stats[1], pc_trojan_stats[2]);
    return total ? 0 : 1;
}
