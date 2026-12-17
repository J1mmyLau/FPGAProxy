/* Host test: the receive window taken back (proxy_lwip.c wnd_idle()) against lwIP's queue of
 * segments received out of order ("tcp_receive: ooseq tcplen > rcv_wnd": watchdog resets on the
 * board, 12-16). Real segments (checksums and all) through ip4_input() into a connection of the
 * patched lwIP; each scenario in a child process (an assertion ends it: exit code 2).
 * On the build host, against a patched lwIP tree (src/ with lwip-patches/ applied):
 *   T=/tmp/t; mkdir -p $T/generated && echo '#define CONFIG_CLOCK_FREQUENCY 100000000' > $T/generated/soc.h
 *   L=<lwip tree>; gcc -O1 -w -DNEW=1 -I$T -I. -I$L/src/include test_tcpwnd.c $L/src/core/*.c \
 *       $L/src/core/ipv4/*.c $L/src/netif/ethernet.c -o $T/tcpwnd && $T/tcpwnd
 * NEW=1: with lwip-patches/0016 (expected: no assertion); NEW=0: without (expected: S1-S4 assert). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/ip4.h"
#include "lwip/inet_chksum.h"
#include "lwip/netif.h"
#include "lwip/prot/tcp.h"
#include "lwip/ip.h"

#ifndef NEW
#define NEW 1
#endif

/* Stubs ---------------------------------------------------------------------------------------- */
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
void *pc_calloc(size_t n, size_t s) { return calloc(n, s); }
int i9_tmr_over(void) { return 0; }
void i9_set_time(uint32_t s) { (void)s; }
uint32_t i9_rand32(void) { return (uint32_t)rand(); }
u32_t sys_now(void) { return 0; }
uint32_t i9_now_us(void) { return 0; }
int i9_rx_refuse(struct tcp_pcb *p, int o) { (void)p; (void)o; return 0; }
int i9_ip4_intercept(struct pbuf *p, const struct ip_hdr *h, struct netif *n) { (void)p; (void)h; (void)n; return 0; }
struct tcp_pcb_listen *i9_tcp_catchall(struct netif *n) { (void)n; return NULL; }
struct udp_pcb *i9_udp_catchall(struct netif *n) { (void)n; return NULL; }
int i9_ip4_input(struct pbuf *p, struct netif *n) { (void)p; (void)n; return 0; }
struct pbuf *i9_pbuf_slice(struct pbuf *o, const void *d, unsigned short l) { (void)o; (void)d; (void)l; return NULL; }
void i9_assert_fail(const char *m, const char *f, int l) {
    printf("      lwIP assertion: %s (%s:%d)\n", m, f, l);
    fflush(stdout);
    _exit(2);
}

/* A connection to 10.0.0.1:80 from 10.0.0.2 ------------------------------------------------- */
static struct netif nif;
static struct tcp_pcb *pcb;
static u32_t isn, base;                 /* Our SYN's sequence number; the peer's first data byte. */
static u32_t delivered;
static err_t out(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)n; (void)a;
    u8_t h[60];
    pbuf_copy_partial(p, h, sizeof(h), 0);
    if (h[9] == IP_PROTO_TCP && (h[20 + 13] & TCP_SYN)) isn = (u32_t)h[24] << 24 | h[25] << 16 | h[26] << 8 | h[27];
    return ERR_OK;
}
static err_t nif_init(struct netif *n) { n->output = out; n->mtu = 1500; n->name[0] = 't'; n->name[1] = '0'; return ERR_OK; }
static err_t on_recv(void *arg, struct tcp_pcb *t, struct pbuf *p, err_t err) {
    (void)arg; (void)t; (void)err;
    if (p) { delivered += p->tot_len; pbuf_free(p); }     /* (No tcp_recved: the scenario does it.) */
    return ERR_OK;
}

/* A segment from the peer: flags, sequence number, payload length (bytes of the pattern). */
static void seg(u8_t flags, u32_t seq, u32_t len, int syn_opts) {
    u16_t thl = syn_opts ? 28 : 20;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(20 + thl + len), PBUF_RAM);
    u8_t *b = p->payload, *t = b + 20;
    memset(b, 0, 20 + thl);
    for (u32_t i = 0; i < len; i++) t[thl + i] = (u8_t)(seq + i);
    b[0] = 0x45; b[2] = (u8_t)((20 + thl + len) >> 8); b[3] = (u8_t)(20 + thl + len); b[8] = 64; b[9] = IP_PROTO_TCP;
    b[12] = 10; b[15] = 1; b[16] = 10; b[19] = 2;
    u16_t c = inet_chksum(b, 20); memcpy(b + 10, &c, 2);
    t[0] = 0; t[1] = 80; t[2] = (u8_t)(pcb->local_port >> 8); t[3] = (u8_t)pcb->local_port;
    t[4] = (u8_t)(seq >> 24); t[5] = (u8_t)(seq >> 16); t[6] = (u8_t)(seq >> 8); t[7] = (u8_t)seq;
    u32_t ack = isn + 1;
    t[8] = (u8_t)(ack >> 24); t[9] = (u8_t)(ack >> 16); t[10] = (u8_t)(ack >> 8); t[11] = (u8_t)ack;
    t[12] = (u8_t)((thl / 4) << 4); t[13] = flags; t[14] = 0xff; t[15] = 0xff;
    if (syn_opts) { u8_t o[8] = {2, 4, 0x05, 0xb4, 1, 3, 3, 7}; memcpy(t + 20, o, 8); }  /* MSS 1460, scale 7 */
    ip4_addr_t s, d; IP4_ADDR(&s, 10, 0, 0, 1); IP4_ADDR(&d, 10, 0, 0, 2);
    pbuf_remove_header(p, 20);
    c = ip_chksum_pseudo(p, IP_PROTO_TCP, p->tot_len, (ip_addr_t *)&s, (ip_addr_t *)&d);
    memcpy(t + 16, &c, 2);
    pbuf_add_header(p, 20);
    ip4_input(p, &nif);
}
static void data(u32_t off, u32_t len) {   /* Peer's bytes [off, off + len), in pieces of <= 60000. */
    while (len) { u32_t n = len > 60000 ? 60000 : len; seg(TCP_ACK | TCP_PSH, base + off, n, 0); off += n; len -= n; }
}
static void data_segs(u32_t from, u32_t to) { for (u32_t o = from; o < to; o += 1460) data(o, to - o < 1460 ? to - o : 1460); }
static void recved(u32_t n) { while (n) { u16_t k = n > 0xffff ? 0xffff : (u16_t)n; tcp_recved(pcb, k); n -= k; } }

static void open_conn(void) {
    lwip_init();
    ip4_addr_t a, m, g; IP4_ADDR(&a, 10, 0, 0, 2); IP4_ADDR(&m, 255, 255, 255, 0); IP4_ADDR(&g, 10, 0, 0, 1);
    netif_add(&nif, &a, &m, &g, NULL, nif_init, ip4_input);
    netif_set_default(&nif); netif_set_link_up(&nif); netif_set_up(&nif);
    pcb = tcp_new();
    tcp_recv(pcb, on_recv);
    ip_addr_t dst; IP_ADDR4(&dst, 10, 0, 0, 1);
    tcp_connect(pcb, &dst, 80, NULL);
    seg(TCP_SYN | TCP_ACK, 5000, 0, 1);
    base = 5001;
    if (pcb->state != ESTABLISHED || !(pcb->flags & TF_WND_SCALE)) { printf("      not established (state %d)\n", pcb->state); _exit(1); }
}
static void grow(void) {                   /* wnd_tune(): grown to 1 MB, all of it open. */
    pcb->rcv_wnd_max = 1 << 20; pcb->rcv_wnd = 1 << 20; tcp_update_rcv_ann_wnd(pcb);
}
static void cut(void) {                    /* wnd_idle() before 12-16: limit and window. */
    pcb->rcv_wnd_max = TCP_WND; if (pcb->rcv_wnd > TCP_WND) pcb->rcv_wnd = TCP_WND;
}
static void lower(void) { pcb->rcv_wnd_max = TCP_WND; }   /* wnd_idle() now: the limit only. */
static u32_t got(void) { return pcb->rcv_nxt - base; }
#define EXIT(ok, ...) do { printf("      " __VA_ARGS__); printf("\n"); fflush(stdout); _exit((ok) ? 0 : 1); } while (0)

/* Scenarios: exit 0 = what it shows holds, 1 = not, 2 = lwIP assertion. */
static void s1(void) {   /* Old wnd_idle: window cut while segments wait out of order. */
    open_conn(); grow();
    data_segs(1460, 200 * 1024);           /* Hole at 0: 200 KB queued. */
    cut();
    data(0, 1460);                         /* The retransmission. */
    EXIT(!pcb->ooseq && got() <= TCP_WND, "hole filled: %lu bytes in order (what fits), the rest of the queue %s",
         (unsigned long)got(), pcb->ooseq ? "kept" : "dropped");
}
static void s2(void) {   /* First fix: cut only with the queue empty; the peer still sends to the old edge. */
    open_conn(); grow();
    cut();
    data(20 * 1024, 50000);                /* Starts inside the cut window, ends past it (a GRO-merged run). */
    data(0, 20 * 1024);
    EXIT(!pcb->ooseq && got() == 20 * 1024, "hole filled: %lu bytes in order, queue %s", (unsigned long)got(), pcb->ooseq ? "kept" : "dropped");
}
static void s3(void) {   /* Limit lowered, window not cut; then the application takes data (tcp_recved). */
    open_conn(); grow();
    data(0, 100 * 1024);                   /* In order, not yet taken. */
    lower();
    data_segs(100 * 1024 + 1460, 300 * 1024);
    u32_t edge = pcb->rcv_nxt + pcb->rcv_wnd;
    recved(100 * 1024);
    u32_t edge2 = pcb->rcv_nxt + pcb->rcv_wnd;
    data(100 * 1024, 1460);
    EXIT(got() == 300 * 1024 && !pcb->ooseq && edge2 == edge, "right edge %s by tcp_recved (%ld bytes); %lu bytes in order",
         edge2 == edge ? "kept" : "moved back", (long)(edge2 - edge), (unsigned long)got());
}
static void s4(void) {   /* A peer sending past the window (never cut): the queue's first segment. */
    open_conn();
    data(10 * 1024, 60000);                /* Window TCP_WND: ends ~5 KB past it. */
    data(0, 10 * 1024);
    EXIT(!pcb->ooseq && got() == 10 * 1024, "hole filled: %lu bytes in order, queue %s", (unsigned long)got(), pcb->ooseq ? "kept" : "dropped");
}
static void s5(void) {   /* Now: the limit lowered, the window comes down as data flows, its edge never back. */
    open_conn(); grow();
    data(0, 300 * 1024); recved(300 * 1024);
    lower();
    u32_t edge = pcb->rcv_nxt + pcb->rcv_wnd, back = 0;
    for (u32_t o = 300 * 1024; o < 1600 * 1024; o += 1460) {
        data(o, 1460); recved(1460);
        u32_t e = pcb->rcv_nxt + pcb->rcv_wnd;
        if (TCP_SEQ_LT(e, edge)) back++;
        edge = e;
    }
    EXIT(!back && pcb->rcv_wnd == TCP_WND && got() >= 1600 * 1024, "edge moved back %lu times; window now %lu (TCP_WND %lu)",
         (unsigned long)back, (unsigned long)pcb->rcv_wnd, (unsigned long)TCP_WND);
}

int main(void) {
    struct { void (*f)(void); const char *what; int want_old, want_new; } t[] = {
        {s1, "S1 window cut with segments queued out of order (wnd_idle before 12-16)", 2, 0},
        {s2, "S2 cut with the queue empty, the peer sends to the old edge (first fix)", 2, 0},
        {s3, "S3 limit lowered only, then tcp_recved()                              ", 2, 0},
        {s4, "S4 a peer sending past the window                                     ", 2, 0},
        {s5, "S5 now: the window comes down as data flows, edge never back          ", 1, 0},
    };
    int fails = 0;
    printf("lwIP %s lwip-patches/0016\n", NEW ? "with" : "without");
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        printf("  %s\n", t[i].what); fflush(stdout);
        pid_t c = fork();
        if (!c) { t[i].f(); _exit(1); }
        int st; waitpid(c, &st, 0);
        int r = WIFEXITED(st) ? WEXITSTATUS(st) : 3, want = NEW ? t[i].want_new : t[i].want_old;
        const char *rs = r == 0 ? "holds" : r == 2 ? "ASSERTION (reset on the board)" : r == 1 ? "does not hold" : "crashed";
        printf("    -> %s: %s\n", rs, r == want ? "as expected" : "UNEXPECTED");
        fails += r != want;
    }
    printf("RESULT: %s\n", fails ? "FAIL" : "ALL AS EXPECTED");
    return fails != 0;
}
