/*
 * proxyd: transparent multi-protocol proxy for the i9plus router (Linux front end of proxy-core).
 *
 *   nftables redirects LAN TCP to redir-port -> proxyd gets the original destination
 *   (SO_ORIGINAL_DST), sniffs the host name (TLS SNI / HTTP Host), applies the rules and relays
 *   through an outbound protocol plug-in (Shadowsocks...), DIRECT or REJECT.
 *
 *   proxyd -c /etc/proxy.yaml [-s (software crypto)] [-v] [-t (check the configuration and exit)]
 *
 * Single threaded epoll loop; the AEAD engine (if present in the device tree) is mapped from
 * /dev/mem and used by the protocol plug-ins.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <linux/netfilter_ipv4.h>

#include "pc_config.h"
#include "pc_x509.h"
#include "pc_aead.h"
#include "pc_proto.h"

#define UPBUF       8192        /* Client -> remote buffer (encoded). */
#define SNIFF_MAX   2048
#define SNIFF_MS    300
#define MAX_CONNS   128

int pc_prefer_hw = 1;
static int verbose;
static pc_config_t *cfg;
static struct sockaddr_in ob_addr[PC_MAX_OUTBOUNDS];
static int epfd;
static unsigned long n_conns, n_active, n_rejected, bytes_up, bytes_down;

void pc_random(uint8_t *buf, size_t len) {
    while (len) { ssize_t n = getrandom(buf, len, 0); if (n > 0) { buf += n; len -= (size_t)n; } }
}
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return (int64_t)time(NULL); }

static void logm(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap); fputc('\n', stderr);
    va_end(ap);
}

static uint64_t now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Hardware engine discovery (device tree "i9plus,chacha20poly1305", reg = <csr 0x100>, <buf size>) */
static void attach_engine(void) {
    DIR *d = opendir("/proc/device-tree/soc");
    struct dirent *e;
    uint32_t reg[4] = {0};
    int found = 0;
    if (!d) return;
    while ((e = readdir(d))) {
        char p[300]; char compat[64] = {0}; FILE *f;
        snprintf(p, sizeof(p), "/proc/device-tree/soc/%s/compatible", e->d_name);
        if (!(f = fopen(p, "rb"))) continue;
        fread(compat, 1, sizeof(compat) - 1, f); fclose(f);
        if (strcmp(compat, "i9plus,chacha20poly1305")) continue;
        snprintf(p, sizeof(p), "/proc/device-tree/soc/%s/reg", e->d_name);
        if ((f = fopen(p, "rb"))) { found = fread(reg, 4, 4, f) == 4; fclose(f); }
        break;
    }
    closedir(d);
    if (!found) { logm("proxyd: no AEAD engine in the device tree, software crypto"); return; }
    uint32_t csr = ntohl(reg[0]), buf = ntohl(reg[2]), bsz = ntohl(reg[3]);
    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) { logm("proxyd: /dev/mem: %s", strerror(errno)); return; }
    uint8_t *c = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, csr & ~0xfffu);
    uint8_t *b = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, buf);
    close(fd);
    if (c == MAP_FAILED || b == MAP_FAILED) { logm("proxyd: mmap failed"); return; }
    pc_hw_aead_attach((volatile uint32_t *)(c + (csr & 0xfff)), (volatile uint32_t *)b, bsz);
    logm("proxyd: AEAD engine at csr 0x%08x, buffer 0x%08x (%u bytes)", csr, buf, bsz);
}

/* Connections ---------------------------------------------------------------------------------- */

enum { S_SNIFF, S_CONNECT, S_RELAY };

typedef struct conn {
    int cfd, rfd, state, target, c_eof, r_eof, wshut_r, wshut_c, dead, closed;
    uint32_t cev, rev;
    uint64_t deadline;
    struct sockaddr_in odst;
    char host[256];
    const pc_proto_t *proto;
    void *sess;
    uint8_t pre[SNIFF_MAX]; size_t pre_len, pre_off;   /* Sniffed client bytes, sent first. */
    uint8_t up[UPBUF];      size_t up_len, up_off;     /* Encoded, to the remote. */
    uint8_t *rbuf;          size_t rcap, rlen, r_used; /* From the remote (decoded in place). */
    size_t d_off, d_len;                               /* Plaintext in rbuf, to the client. */
    struct conn *next;
} conn_t;

static conn_t *conns;
static uint8_t tmp[UPBUF];

/* epoll user data: pointer with low bit = remote side. */
static void set_events(conn_t *c, int fd, int remote, uint32_t ev) {
    uint32_t *cur = remote ? &c->rev : &c->cev;
    if (fd < 0 || *cur == ev) return;
    struct epoll_event e = {.events = ev, .data.ptr = (void *)((uintptr_t)c | (uintptr_t)remote)};
    epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &e);
    *cur = ev;
}

/* Close now, free after the current epoll batch (other events of the batch may still point to
 * this connection). */
static void conn_free(conn_t *c) {
    if (c->dead) return;
    if (c->cfd >= 0) close(c->cfd);
    if (c->rfd >= 0) close(c->rfd);
    c->cfd = c->rfd = -1;
    c->dead = 1;
    n_active--;
}

static void conn_reap(void) {
    for (conn_t **p = &conns; *p;) {
        conn_t *c = *p;
        if (!c->dead) { p = &c->next; continue; }
        *p = c->next;
        if (c->sess) pc_sess_fini(c->proto, c->sess);
        free(c->sess);
        free(c->rbuf);
        free(c);
    }
}

static int start_remote(conn_t *c) {
    uint32_t ip = ntohl(c->odst.sin_addr.s_addr);
    pc_match_t mt = {c->host[0] ? c->host : NULL, ip, 0, ntohs(c->odst.sin_port), 0, NULL};
    c->target = pc_route(cfg, &mt, NULL);
    if (verbose) logm("proxyd: %s:%u host=%s -> %s", inet_ntoa(c->odst.sin_addr), ntohs(c->odst.sin_port),
        c->host[0] ? c->host : "-", c->target >= 0 ? cfg->outbounds[c->target].name :
        (c->target == PC_TARGET_DIRECT ? "DIRECT" : "REJECT"));
    if (c->target == PC_TARGET_REJECT) { n_rejected++; return -1; }

    struct sockaddr_in to = c->odst;
    if (c->target >= 0) {
        pc_outbound_t *ob = &cfg->outbounds[c->target];
        pc_target_t dst;
        memset(&dst, 0, sizeof(dst));
        if (c->host[0]) {
            dst.atyp = PC_ATYP_DOMAIN; dst.alen = (uint8_t)strlen(c->host);
            memcpy(dst.addr, c->host, dst.alen);
        } else {
            dst.atyp = PC_ATYP_IPV4; dst.alen = 4;
            memcpy(dst.addr, &c->odst.sin_addr.s_addr, 4);
        }
        dst.port = ntohs(c->odst.sin_port);
        c->proto = ob->proto;
        c->sess = malloc(c->proto->sess_size);
        if (!c->sess || c->proto->init(c->sess, ob, &dst) < 0) {
            logm("proxyd: %s: cannot start a %s session", ob->name, ob->proto->type);
            return -1;
        }
        to = ob_addr[c->target];
    }
    c->rcap = 17 * 1024;
    c->rbuf = malloc(c->rcap);
    if (!c->rbuf) return -1;
    c->rfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (c->rfd < 0) return -1;
    int one = 1;
    setsockopt(c->rfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(c->rfd, (struct sockaddr *)&to, sizeof(to)) < 0 && errno != EINPROGRESS) return -1;
    struct epoll_event e = {.events = EPOLLOUT, .data.ptr = (void *)((uintptr_t)c | 1)};
    epoll_ctl(epfd, EPOLL_CTL_ADD, c->rfd, &e);
    c->rev = EPOLLOUT;
    c->state = S_CONNECT;
    set_events(c, c->cfd, 0, 0);
    return 0;
}

/* Upstream: client (sniffed bytes first) -> encode -> remote. 1: blocked on the client side. */
static int pump_up(conn_t *c) {
    ssize_t n;
    for (;;) {
        if (c->up_off < c->up_len) {
            n = send(c->rfd, c->up + c->up_off, c->up_len - c->up_off, MSG_NOSIGNAL);
            if (n < 0) { if (errno == EAGAIN) return 0; return -1; }
            c->up_off += (size_t)n;
            continue;
        }
        c->up_off = c->up_len = 0;
        if (c->wshut_r) return 0;
        size_t m = c->proto ? c->proto->tx_max(c->sess, UPBUF) : PC_PASS;
        if (m == 0) {                       /* Handshake: protocol bytes only, or wait. */
            c->up_len = c->proto->tx(c->sess, NULL, 0, c->up, UPBUF);
            if (c->up_len) continue;
            return 0;
        }
        size_t lim = m == PC_PASS || m > UPBUF ? UPBUF : m;
        uint8_t *dst = m == PC_PASS ? c->up : tmp;
        if (c->pre_off < c->pre_len) {
            n = (ssize_t)(c->pre_len - c->pre_off < lim ? c->pre_len - c->pre_off : lim);
            memcpy(dst, c->pre + c->pre_off, (size_t)n);
            c->pre_off += (size_t)n;
        } else if (c->c_eof) {
            if (c->proto && c->proto->tx_close && !c->closed) {
                c->closed = 1;
                c->up_len = c->proto->tx_close(c->sess, c->up, UPBUF);
                continue;
            }
            shutdown(c->rfd, SHUT_WR); c->wshut_r = 1;
            return 0;
        } else {
            n = recv(c->cfd, dst, lim, 0);
            if (n < 0) {
                if (errno != EAGAIN) return -1;
                if (c->proto && (c->up_len = c->proto->tx(c->sess, NULL, 0, c->up, UPBUF))) continue;
                return 1;
            }
            if (n == 0) { c->c_eof = 1; continue; }
        }
        bytes_up += (size_t)n;
        c->up_len = m == PC_PASS ? (size_t)n : c->proto->tx(c->sess, tmp, (size_t)n, c->up, UPBUF);
    }
}

/* Downstream: remote -> decode in place -> client. 1: blocked on the remote side. */
static int pump_down(conn_t *c) {
    ssize_t n;
    for (;;) {
        if (c->d_len) {
            n = send(c->cfd, c->rbuf + c->d_off, c->d_len, MSG_NOSIGNAL);
            if (n < 0) { if (errno == EAGAIN) return 0; return -1; }
            c->d_off += (size_t)n; c->d_len -= (size_t)n; bytes_down += (size_t)n;
            continue;
        }
        if (c->r_used) {
            memmove(c->rbuf, c->rbuf + c->r_used, c->rlen - c->r_used);
            c->rlen -= c->r_used; c->r_used = 0;
        }
        size_t need = c->proto ? c->proto->rx_need(c->sess) : PC_PASS;
        if (c->rlen && need == PC_PASS) { c->d_off = 0; c->d_len = c->r_used = c->rlen; continue; }
        if (c->rlen && (need == 0 || c->rlen >= need)) {
            uint8_t *out = c->rbuf; size_t olen = 0;
            long used = c->proto->rx(c->sess, c->rbuf, need ? need : c->rlen, &out, &olen);
            if (used < 0) {
                if (!strcmp(c->proto->type, "trojan") && *pc_trojan_error) { logm("proxyd: trojan: %s", pc_trojan_error); pc_trojan_error = ""; }
                return -1;
            }
            c->r_used = (size_t)used; c->d_off = (size_t)(out - c->rbuf); c->d_len = olen;
            continue;
        }
        if (c->r_eof) {
            if (!c->wshut_c) { shutdown(c->cfd, SHUT_WR); c->wshut_c = 1; }
            return 0;
        }
        if (need != PC_PASS && need > c->rcap) {
            uint8_t *nb = realloc(c->rbuf, need);
            if (!nb) return -1;
            c->rbuf = nb; c->rcap = need;
        }
        n = recv(c->rfd, c->rbuf + c->rlen, c->rcap - c->rlen, 0);
        if (n < 0) { if (errno == EAGAIN) return 1; return -1; }
        if (n == 0) { c->r_eof = 1; continue; }
        c->rlen += (size_t)n;
    }
}

/* Move data in both directions as far as possible, then update the epoll interest sets. */
static int pump(conn_t *c) {
    int up = pump_up(c), down;
    if (up < 0 || (down = pump_down(c)) < 0) return -1;
    if (c->proto && (up = pump_up(c)) < 0) return -1;      /* A reply may have unblocked it. */
    if (c->wshut_r && c->wshut_c) return -1;                /* Both directions finished. */
    int up_pending = c->up_off < c->up_len;
    set_events(c, c->cfd, 0, (up == 1 ? EPOLLIN : 0) | (c->d_len ? EPOLLOUT : 0));
    set_events(c, c->rfd, 1, (up_pending ? EPOLLOUT : 0) | (down == 1 ? EPOLLIN : 0));
    return 0;
}

static void on_client(conn_t *c) {
    if (c->state == S_SNIFF) {
        ssize_t n = recv(c->cfd, c->pre + c->pre_len, SNIFF_MAX - c->pre_len, 0);
        if (n == 0 || (n < 0 && errno != EAGAIN)) { conn_free(c); return; }
        if (n > 0) c->pre_len += (size_t)n;
        int r = pc_sniff_host(c->pre, c->pre_len, c->host, sizeof(c->host));
        if (r == -1 && c->pre_len < SNIFF_MAX) return;   /* Need more (until the deadline). */
        if (r != 1) c->host[0] = 0;
        if (start_remote(c) < 0) conn_free(c);
        return;
    }
    if (pump(c) < 0) conn_free(c);
}

static void on_remote(conn_t *c) {
    if (c->state == S_CONNECT) {
        int err = 0; socklen_t l = sizeof(err);
        getsockopt(c->rfd, SOL_SOCKET, SO_ERROR, &err, &l);
        if (err) { if (verbose) logm("proxyd: connect: %s", strerror(err)); conn_free(c); return; }
        c->state = S_RELAY;
    }
    if (pump(c) < 0) conn_free(c);
}

static void on_accept(int lfd) {
    for (;;) {
        struct sockaddr_in from; socklen_t fl = sizeof(from);
        int fd = accept4(lfd, (struct sockaddr *)&from, &fl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        if (n_active >= MAX_CONNS) { close(fd); n_rejected++; continue; }
        conn_t *c = calloc(1, sizeof(*c));
        if (!c) { close(fd); continue; }
        c->cfd = fd; c->rfd = -1; c->state = S_SNIFF;
        socklen_t ol = sizeof(c->odst);
        if (getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &c->odst, &ol) < 0) { close(fd); free(c); continue; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        c->deadline = now_ms() + SNIFF_MS;
        c->next = conns; conns = c;
        n_conns++; n_active++;
        struct epoll_event e = {.events = EPOLLIN, .data.ptr = c};
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &e);
        c->cev = EPOLLIN;
    }
}

static volatile sig_atomic_t dump_stats;
static void on_usr1(int s) { (void)s; dump_stats = 1; }

static int resolve(const char *host, uint16_t port, struct sockaddr_in *out) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res;
    if (getaddrinfo(host, NULL, &hints, &res)) return -1;
    *out = *(struct sockaddr_in *)res->ai_addr;
    out->sin_port = htons(port);
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char **argv) {
    const char *path = "/etc/proxy.yaml";
    int check_only = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-c") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "-s")) pc_prefer_hw = 0;
        else if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-t")) { check_only = 1; pc_prefer_hw = 0; }
        else { fprintf(stderr, "usage: %s [-c config] [-s] [-v] [-t]\n", argv[0]); return 1; }
    }
    if (pc_prefer_hw && !check_only) attach_engine();

    FILE *f = fopen(path, "rb");
    if (!f) { logm("proxyd: %s: %s", path, strerror(errno)); return 1; }
    static char text[65536];
    size_t tl = fread(text, 1, sizeof(text) - 1, f); fclose(f); text[tl] = 0;
    const char *err; int line;
    cfg = pc_config_load(text, &err, &line);
    if (!cfg) { logm("proxyd: %s:%d: %s", path, line, err); return 1; }
    const char *xr = getenv("PC_EXTRA_ROOT");   /* (Tests: a root certificate, DER, trusted as well.) */
    if (xr) {
        static uint8_t der[8192];
        FILE *rf = fopen(xr, "rb");
        size_t dl = rf ? fread(der, 1, sizeof(der), rf) : 0;
        if (rf) fclose(rf);
        if (!dl || pc_x509_add_root(der, dl) < 0) { logm("proxyd: PC_EXTRA_ROOT %s: not a usable RSA certificate", xr); return 1; }
    }
    for (int i = 0; i < cfg->n_outbounds; i++) {
        pc_outbound_t *ob = &cfg->outbounds[i];
        if (!check_only && resolve(ob->server, ob->port, &ob_addr[i]) < 0) logm("proxyd: cannot resolve %s", ob->server);
        logm("proxyd: outbound %s: %s %s:%u%s", ob->name, ob->proto->type, ob->server, ob->port, ob->udp ? " (udp)" : "");
    }
    if (check_only) {
        logm("proxyd: %s: OK (%d proxies, %d groups, %d rules, %d skipped)", path, cfg->n_outbounds, cfg->n_groups,
             cfg->n_rules, cfg->n_skipped);
        return 0;
    }
    logm("proxyd: %d rules, crypto backend: %s", cfg->n_rules, pc_hw_aead_present() && pc_prefer_hw ? "FPGA" : "software");

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in la = {.sin_family = AF_INET, .sin_port = htons(cfg->redir_port)};
    if (bind(lfd, (struct sockaddr *)&la, sizeof(la)) < 0 || listen(lfd, 64) < 0) {
        logm("proxyd: listen :%u: %s", cfg->redir_port, strerror(errno)); return 1;
    }
    epfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event e = {.events = EPOLLIN, .data.ptr = NULL};
    epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &e);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, on_usr1);
    logm("proxyd: listening on :%u", cfg->redir_port);

    struct epoll_event evs[32];
    for (;;) {
        int n = epoll_wait(epfd, evs, 32, 100);
        for (int i = 0; i < n; i++) {
            if (!evs[i].data.ptr) { on_accept(lfd); continue; }
            uintptr_t u = (uintptr_t)evs[i].data.ptr;
            conn_t *c = (conn_t *)(u & ~(uintptr_t)1);
            if (c->dead) continue;
            if (u & 1) on_remote(c); else on_client(c);
        }
        /* Sniff deadlines (server-first protocols). */
        uint64_t t = now_ms();
        for (conn_t *c = conns, *nx; c; c = nx) {
            nx = c->next;
            if (!c->dead && c->state == S_SNIFF && t >= c->deadline) {
                c->host[0] = 0;
                if (start_remote(c) < 0) conn_free(c);
            }
        }
        conn_reap();
        if (dump_stats) {
            dump_stats = 0;
            logm("proxyd: conns %lu (active %lu, rejected %lu), up %lu B, down %lu B, vless vision direct up %lu down %lu, "
                 "trojan handshakes %lu chains %lu cached %lu",
                 n_conns, n_active, n_rejected, bytes_up, bytes_down,
                 (unsigned long)pc_vless_direct[0], (unsigned long)pc_vless_direct[1],
                 (unsigned long)pc_trojan_stats[0], (unsigned long)pc_trojan_stats[1], (unsigned long)pc_trojan_stats[2]);
        }
    }
}
