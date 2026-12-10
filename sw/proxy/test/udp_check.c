/* UDP codecs against real servers: datagrams to a UDP echo server through the proxy, checked
 * byte for byte (and the reply's source address).
 *   udp_check ss <cipher> <password> <server> <port> <echo-ip> <echo-port>
 *   udp_check vmess <uuid> <cipher> <server> <port> <echo-ip> <echo-port>      (UDP over TCP) */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "pc_proto.h"

int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { while (n) { ssize_t k = getrandom(b, n, 0); if (k > 0) { b += k; n -= (size_t)k; } } }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return (int64_t)time(NULL); }

#define N 50

int main(int argc, char **argv) {
    if (argc != 8) { fprintf(stderr, "usage: see source\n"); return 2; }
    int vm = !strcmp(argv[1], "vmess");
    const pc_proto_t *p = pc_proto_find(argv[1]);
    pc_outbound_t ob; const char *msg = NULL;
    memset(&ob, 0, sizeof(ob)); ob.proto = p;
    if (vm) { p->configure(&ob, "uuid", argv[2], &msg); p->configure(&ob, "cipher", argv[3], &msg); }
    else { p->configure(&ob, "cipher", argv[2], &msg); p->configure(&ob, "password", argv[3], &msg); }
    if (p->configure(&ob, NULL, NULL, &msg) < 0) { printf("FAIL configure: %s\n", msg); return 1; }
    struct sockaddr_in srv = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[5]))};
    inet_pton(AF_INET, argv[4], &srv.sin_addr);
    pc_target_t dst = {.atyp = PC_ATYP_IPV4, .alen = 4, .port = (uint16_t)atoi(argv[7])};
    inet_pton(AF_INET, argv[6], dst.addr);
    static uint8_t in[2000], out[70000], buf[70000];
    int fd, ok = 0;
    struct timeval tv = {3, 0};
    void *s;
    if (vm) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(fd, (struct sockaddr *)&srv, sizeof(srv)) < 0) { perror("connect"); return 1; }
        s = malloc(p->sess_size);
        if (p->init_udp(s, &ob, &dst) < 0) { printf("FAIL init_udp\n"); return 1; }
    } else {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        s = malloc(p->udp_sess_size);
        if (p->udp_init(s, &ob) < 0) { printf("FAIL udp_init\n"); return 1; }
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t have = 0;
    for (int i = 0; i < N; i++) {
        size_t len = 1 + (size_t)rand() % 1400;
        for (size_t k = 0; k < len; k++) in[k] = (uint8_t)(i * 31 + k);
        size_t o;
        if (vm) { o = p->tx(s, in, len, out, sizeof(out)); send(fd, out, o, 0); }
        else { o = p->udp_encode(s, &dst, in, len, out, sizeof(out)); sendto(fd, out, o, 0, (struct sockaddr *)&srv, sizeof(srv)); }
        uint8_t *pl = NULL; long pn = -1; pc_target_t src = {0};
        if (vm) {                                  /* Decode steps until one datagram. */
            for (;;) {
                size_t need = p->rx_need(s);
                if (have >= need && have) {
                    size_t ol = 0; uint8_t *op = NULL;
                    long used = p->rx(s, buf, need, &op, &ol);
                    if (used < 0) break;
                    if (ol) { memcpy(out, op, ol); pl = out; pn = (long)ol; }
                    memmove(buf, buf + used, have - (size_t)used); have -= (size_t)used;
                    if (pl) break;
                    continue;
                }
                ssize_t r = recv(fd, buf + have, sizeof(buf) - have, 0);
                if (r <= 0) break;
                have += (size_t)r;
            }
            src = dst;
        } else {
            ssize_t r = recv(fd, buf, sizeof(buf), 0);
            if (r > 0) pn = p->udp_decode(s, buf, (size_t)r, &src, &pl);
        }
        if (pn == (long)len && !memcmp(pl, in, len) && src.atyp == PC_ATYP_IPV4 && !memcmp(src.addr, dst.addr, 4) && src.port == dst.port) ok++;
        else if (ok + 3 > i) printf("datagram %d (%zu bytes): got %ld, data %s, source atyp %d %d.%d.%d.%d:%u\n", i, len, pn,
                                    pn == (long)len && !memcmp(pl, in, len) ? "ok" : "differs", src.atyp,
                                    src.addr[0], src.addr[1], src.addr[2], src.addr[3], src.port);
    }
    printf("%s %s %s: %d/%d datagrams echoed intact\n", ok == N ? "PASS" : "FAIL", argv[1], vm ? argv[3] : argv[2], ok, N);
    return ok != N;
}
