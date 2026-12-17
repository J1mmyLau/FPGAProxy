/* Host link simulation: the patched lwIP sends a bulk transfer (an upload through the proxy) over a
 * modelled Internet path, in virtual time; goodput per path, to compare congestion controls.
 *   sender (lwIP) -> random loss -> bottleneck (rate, drop-tail buffer) -> delay -> receiver
 *   receiver (SACK, an ACK per 2 segments, at once when out of order) -> delay -> sender
 * On the build host, against a patched lwIP tree (src/ with lwip-patches/ applied):
 *   T=/tmp/t; mkdir -p $T/generated && echo '#define CONFIG_CLOCK_FREQUENCY 100000000' > $T/generated/soc.h
 *   L=<lwip tree>; gcc -O2 -w -I$T -I. -I$L/src/include test_tcpcc.c $L/src/core/*.c \
 *       $L/src/core/ipv4/*.c $L/src/netif/ethernet.c -o $T/tcpcc
 *   $T/tcpcc algo                                      the grid, one line per path
 *   $T/tcpcc algo rtt_ms loss rate_mbit buf_bdp secs   one path, cwnd over time
 * algo: 0 NewReno, 1 CUBIC, 2 BBR (lwip-patches/0017; only 0 without it).
 * Environment: POLL_US=n how late a paced segment goes; REORDER=p part of the frames overtaken (by
 * RTT / 8); NOSACK=1; GSO=1 the peer takes 1460 bytes: segments of 11 frames; RTT2=ms the path's RTT
 * from the middle on; APP=mbit the data comes at most at this rate (the
 * router's CPU, or the client), up to 64 KB saved up; CPU=us a frame
 * takes the router that long to send, and what arrives meanwhile waits for it; LOOP=us (with CPU) each
 * turn of its main loop takes at least that long once the transfer runs (the lowest RTT is measured
 * before: the router is quick when idle); BURST=kb,ms sends of that size at that period: mean time to deliver one;
 * TRACE=ms,from the connection's state at that period, from that time (ms) on. */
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
#include "lwip/timeouts.h"
#include "lwip/prot/tcp.h"
#include "lwip/ip.h"
#if LWIP_TCP_CC
#include "lwip/priv/tcp_cc.h"
#endif

static int peer_mss = 1452;              /* What servers' SYN-ACKs carry behind the ISP gateway (PPPoE). */
#define WIRE_OVH  38                     /* Ethernet header, FCS, preamble, gap. */
#define SND_LIMIT (2 * 1024 * 1024)      /* proxy_lwip.c WND_MAX: the send buffer, grown. */

static double reorder; static int no_sack, gso; static uint32_t rtt2_ms, burst_kb, burst_ms; static double app_mbit; static uint32_t trace_ms, trace_from;
static double cpu_us, loop_us, cpu_free;          /* CPU time of one frame sent; when the router is done with what it does */

/* Stubs ---------------------------------------------------------------------------------------- */
static uint64_t now_us = 1000000;
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
void *pc_calloc(size_t n, size_t s) { return calloc(n, s); }
int i9_tmr_over(void) { return 0; }
void i9_set_time(uint32_t s) { (void)s; }
static uint32_t rng = 12345;
uint32_t i9_rand32(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }
u32_t sys_now(void) { return (u32_t)(now_us / 1000); }
uint32_t i9_now_us(void) { return (uint32_t)now_us; }
int i9_rx_refuse(struct tcp_pcb *p, int o) { (void)p; (void)o; return 0; }
static int algo; static uint32_t poll_us = 200;      /* (The main loop: how late a paced segment may go.) */
int i9_ip4_intercept(struct pbuf *p, const struct ip_hdr *h, struct netif *n) { (void)p; (void)h; (void)n; return 0; }
struct tcp_pcb_listen *i9_tcp_catchall(struct netif *n) { (void)n; return NULL; }
struct udp_pcb *i9_udp_catchall(struct netif *n) { (void)n; return NULL; }
int i9_ip4_input(struct pbuf *p, struct netif *n) { (void)p; (void)n; return 0; }
struct pbuf *i9_pbuf_slice(struct pbuf *o, const void *d, unsigned short l) { (void)o; (void)d; (void)l; return NULL; }
void i9_assert_fail(const char *m, const char *f, int l) {
    printf("lwIP assertion: %s (%s:%d)\n", m, f, l); fflush(stdout); _exit(2);
}

/* Events ---------------------------------------------------------------------------------------- */
enum { EV_DATA, EV_ACK, EV_SYNACK, EV_DELACK };
typedef struct { uint64_t t, n; int kind; uint32_t a, b; int ns; uint32_t sk[6]; } ev_t;
static ev_t *heap; static int nh, caph; static uint64_t evn;
static int before(const ev_t *x, const ev_t *y) { return x->t < y->t || (x->t == y->t && x->n < y->n); }
static void push(ev_t e) {
    e.n = evn++;
    if (nh == caph) { caph = caph ? caph * 2 : 4096; heap = realloc(heap, caph * sizeof(ev_t)); }
    int i = nh++;
    while (i && before(&e, &heap[(i - 1) / 2])) { heap[i] = heap[(i - 1) / 2]; i = (i - 1) / 2; }
    heap[i] = e;
}
static ev_t pop(void) {
    ev_t r = heap[0], e = heap[--nh];
    int i = 0;
    for (;;) {
        int c = 2 * i + 1;
        if (c >= nh) break;
        if (c + 1 < nh && before(&heap[c + 1], &heap[c])) c++;
        if (!before(&heap[c], &e)) break;
        heap[i] = heap[c]; i = c;
    }
    heap[i] = e;
    return r;
}

/* Path ------------------------------------------------------------------------------------------ */
static uint32_t owd_us; static double loss, rate_bps, buf_bytes;
static double link_free;                  /* When the bottleneck has sent all it holds (us). */
static uint64_t n_frames, n_rand, n_tail; static double q_sum, q_max;   /* ...; queueing delay, us */
static double uni(void) { static uint64_t s = 88172645463325252ull; s ^= s << 13; s ^= s >> 7; s ^= s << 17; return (double)(s >> 11) / 9007199254740992.0; }
static void path_send(uint32_t seq, uint32_t len, uint32_t iplen) {
    double size = iplen + WIRE_OVH;
    n_frames++;
    if (uni() < loss) { n_rand++; return; }
    double at = (double)now_us;
    if (cpu_us > 0) at = cpu_free = LWIP_MAX(cpu_free, at) + cpu_us;
    double wait = link_free > at ? link_free - at : 0;
    if (wait * rate_bps / 8e6 + size > buf_bytes) { n_tail++; return; }
    q_sum += wait; if (wait > q_max) q_max = wait;
    link_free = at + wait + size * 8e6 / rate_bps;
    push((ev_t){.t = (uint64_t)link_free + owd_us + (reorder > 0 && uni() < reorder ? owd_us / 4 : 0),
                .kind = EV_DATA, .a = seq, .b = seq + len});
}

/* Receiver -------------------------------------------------------------------------------------- */
typedef struct { uint32_t s, e; uint64_t stamp; } blk_t;
static uint32_t r_nxt, del_gen; static int r_pend; static uint64_t r_stamp;
static blk_t ooo[16384]; static int n_ooo;
static void r_ack(void) {
    ev_t e = {.t = now_us + owd_us, .kind = EV_ACK, .a = r_nxt};
    int used[3];
    for (e.ns = 0; !no_sack && e.ns < 3 && e.ns < n_ooo; e.ns++) {          /* The most recent blocks first. */
        int best = -1;
        for (int i = 0; i < n_ooo; i++) {
            int dup = 0;
            for (int k = 0; k < e.ns; k++) dup |= used[k] == i;
            if (!dup && (best < 0 || ooo[i].stamp > ooo[best].stamp)) best = i;
        }
        used[e.ns] = best; e.sk[2 * e.ns] = ooo[best].s; e.sk[2 * e.ns + 1] = ooo[best].e;
    }
    push(e);
    r_pend = 0; del_gen++;
}
static void r_data(uint32_t s, uint32_t e) {
    if ((int32_t)(e - r_nxt) <= 0) { r_ack(); return; }           /* A duplicate. */
    if ((int32_t)(s - r_nxt) > 0) {                               /* Past a hole. */
        int i = 0, j;
        while (i < n_ooo && (int32_t)(ooo[i].e - s) < 0) i++;
        for (j = i; j < n_ooo && (int32_t)(ooo[j].s - e) <= 0; j++) {
            if ((int32_t)(ooo[j].s - s) < 0) s = ooo[j].s;
            if ((int32_t)(ooo[j].e - e) > 0) e = ooo[j].e;
        }
        memmove(&ooo[i + 1], &ooo[j], (n_ooo - j) * sizeof(blk_t));
        n_ooo += 1 - (j - i);
        ooo[i] = (blk_t){s, e, ++r_stamp};
        r_ack();
        return;
    }
    int had = n_ooo;
    r_nxt = e;
    while (n_ooo && (int32_t)(ooo[0].s - r_nxt) <= 0) {
        if ((int32_t)(ooo[0].e - r_nxt) > 0) r_nxt = ooo[0].e;
        memmove(&ooo[0], &ooo[1], --n_ooo * sizeof(blk_t));
    }
    if (had || ++r_pend >= 2) r_ack();
    else push((ev_t){.t = now_us + 40000, .kind = EV_DELACK, .a = del_gen});
}

/* Sender ---------------------------------------------------------------------------------------- */
static struct netif nif; static struct tcp_pcb *pcb; static uint32_t iss; static int up;
static err_t out(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)n; (void)a;
    uint8_t h[40];
    pbuf_copy_partial(p, h, 40, 0);
    if (h[9] != IP_PROTO_TCP) return ERR_OK;
    uint32_t seq = (uint32_t)h[24] << 24 | h[25] << 16 | h[26] << 8 | h[27], thl = (h[32] >> 4) * 4, ipl = h[2] << 8 | h[3];
    if (h[33] & TCP_SYN) { if (!up) { iss = seq; push((ev_t){.t = now_us + 2 * owd_us, .kind = EV_SYNACK}); } return ERR_OK; }
    uint32_t len = ipl - 20 - thl;
    for (uint32_t o = 0; o < len; o += 1460) {                    /* (GSO: a frame per 1460 bytes.) */
        uint32_t k = LWIP_MIN(len - o, 1460);
        path_send(seq + o, k, k + 20 + thl);
    }
    return ERR_OK;
}
static err_t nif_init(struct netif *n) { n->output = out; n->mtu = 1500; n->name[0] = 't'; n->name[1] = '0'; return ERR_OK; }
static void seg_in(int syn, uint32_t ack, const uint32_t *sk, int ns) {
    uint32_t ol = syn ? 12 : ns ? 4 + 8 * ns : 0, thl = 20 + ol;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(20 + thl), PBUF_RAM);
    uint8_t *b = p->payload, *t = b + 20;
    memset(b, 0, 20 + thl);
    b[0] = 0x45; b[3] = (uint8_t)(20 + thl); b[8] = 64; b[9] = IP_PROTO_TCP; b[12] = 10; b[15] = 1; b[16] = 10; b[19] = 2;
    u16_t c = inet_chksum(b, 20); memcpy(b + 10, &c, 2);
    uint32_t seq = syn ? 5000 : 5001, w = 0xffff;
    t[1] = 80; t[2] = (uint8_t)(pcb->local_port >> 8); t[3] = (uint8_t)pcb->local_port;
    for (int i = 0; i < 4; i++) { t[4 + i] = (uint8_t)(seq >> (24 - 8 * i)); t[8 + i] = (uint8_t)(ack >> (24 - 8 * i)); }
    t[12] = (uint8_t)((thl / 4) << 4); t[13] = TCP_ACK | (syn ? TCP_SYN : 0); t[14] = (uint8_t)(w >> 8); t[15] = (uint8_t)w;
    if (syn) { uint8_t o[12] = {2, 4, (uint8_t)(peer_mss >> 8), (uint8_t)peer_mss, 1, 1, (uint8_t)(no_sack ? 1 : 4), (uint8_t)(no_sack ? 1 : 2), 1, 3, 3, 7}; memcpy(t + 20, o, 12); }
    else if (ns) {
        t[20] = t[21] = 1; t[22] = 5; t[23] = (uint8_t)(2 + 8 * ns);
        for (int k = 0; k < 2 * ns; k++) for (int i = 0; i < 4; i++) t[24 + 4 * k + i] = (uint8_t)(sk[k] >> (24 - 8 * i));
    }
    ip4_addr_t s, d; IP4_ADDR(&s, 10, 0, 0, 1); IP4_ADDR(&d, 10, 0, 0, 2);
    pbuf_remove_header(p, 20);
    c = ip_chksum_pseudo(p, IP_PROTO_TCP, p->tot_len, (ip_addr_t *)&s, (ip_addr_t *)&d); memcpy(t + 16, &c, 2);
    pbuf_add_header(p, 20);
    ip4_input(p, &nif);
}
static uint8_t blob[1 << 16];
/* The proxy's send buffer grows as in proxy_lwip.c wnd_tune(). */
static uint64_t ep_t; static uint32_t ep_una, ep_full, sbuf = TCP_SND_BUF;
static void tune(void) {
    if (!up) return;
    if (tcp_sndbuf(pcb) < 2 * TCP_MSS && !pcb->unsent) ep_full = 1;
    if (now_us - ep_t < 2 * owd_us) return;
    if ((pcb->lastack - ep_una >= sbuf / 2 || ep_full) && sbuf < SND_LIMIT && !burst_kb) {
        uint32_t g = LWIP_MIN(sbuf, SND_LIMIT - sbuf);
        sbuf += g; pcb->snd_buf += g;
#if LWIP_TCP_CC
        tcp_cc_more(pcb);
#endif
    }
    ep_una = pcb->lastack; ep_full = 0; ep_t = now_us;
}
static uint64_t b_next, b_t0; static uint32_t b_left, b_n; static double b_sum, b_max;
static void fill(void) {
    if (!up) return;
    if (burst_kb) {                                               /* One after the other. */
        if (b_t0 && !b_left && pcb->unacked == NULL && pcb->unsent == NULL) {
            double d = (double)(now_us - b_t0) / 1000;
            b_sum += d; b_n++; if (d > b_max) b_max = d;
            b_t0 = 0;
        }
        if (!b_t0 && now_us >= b_next) { b_t0 = now_us; b_next = now_us + burst_ms * 1000ull; b_left = burst_kb << 10; }
        while (b_left && tcp_sndbuf(pcb) >= 2 * (u32_t)peer_mss) {
            u32_t n = LWIP_MIN(LWIP_MIN(tcp_sndbuf(pcb), 32 * peer_mss), b_left);
            if (tcp_write(pcb, blob, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
            b_left -= n;
        }
        tcp_output(pcb);
        return;
    }
    static double tok; static uint64_t tok_t;
    if (app_mbit > 0) { tok = LWIP_MIN(tok + (double)(now_us - tok_t) * app_mbit / 8, 65536.0); tok_t = now_us; }
    while (tcp_sndbuf(pcb) >= 8 * (u32_t)peer_mss && tcp_sndqueuelen(pcb) < TCP_SND_QUEUELEN - 64) {
        u32_t n = LWIP_MIN(tcp_sndbuf(pcb), 32 * peer_mss);
        if (app_mbit > 0) { if (tok < 4 * peer_mss) break; n = LWIP_MIN(n, (u32_t)tok); tok -= n; }
        if (tcp_write(pcb, blob, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
    }
    tcp_output(pcb);
}
static void on_err(void *arg, err_t e) { (void)arg; printf("connection lost (%d)\n", e); fflush(stdout); _exit(3); }

/* One path: prints a line. ----------------------------------------------------------------------- */
static double run(double rtt_ms, double p, double mbit, double bdp, double secs, int verbose) {
    owd_us = (uint32_t)(rtt_ms * 500); loss = p; rate_bps = mbit * 1e6;
    buf_bytes = LWIP_MAX(bdp * rate_bps / 8 * rtt_ms / 1000, 30000);
    lwip_init();
    ip4_addr_t a, m, g; IP4_ADDR(&a, 10, 0, 0, 2); IP4_ADDR(&m, 255, 255, 255, 0); IP4_ADDR(&g, 10, 0, 0, 1);
    netif_add(&nif, &a, &m, &g, NULL, nif_init, ip4_input);
    netif_set_default(&nif); netif_set_link_up(&nif); netif_set_up(&nif);
    pcb = tcp_new(); tcp_err(pcb, on_err); tcp_nagle_disable(pcb);
    ip_addr_t dst; IP_ADDR4(&dst, 10, 0, 0, 1);
#if LWIP_TCP_CC
    tcp_cc_set(pcb, (u8_t)algo);
#endif
    tcp_connect(pcb, &dst, 80, NULL);
    uint64_t t0 = now_us, end = t0 + (uint64_t)(secs * 1e6), mark = t0 + 5000000, show = t0;
    double at5 = 0, acked = 0; uint32_t una = 0;
    while (now_us < end) {
        uint64_t ms = (now_us / 1000 + 1) * 1000;
#if LWIP_TCP_CC
        if (tcp_cc_waiting()) ms = LWIP_MIN(ms, (now_us / poll_us + 1) * poll_us);
#endif
        int busy = (double)now_us < cpu_free;
        static ev_t late[8192]; static int n_late;
        if (cpu_us > 0) ms = busy ? (uint64_t)cpu_free + 1 : ms;
        if (!nh || heap[0].t >= ms) now_us = ms;
        else if (busy && heap[0].kind == EV_ACK && n_late < 8192) {
            late[n_late++] = pop(); continue;
        } else {
            ev_t e = pop();
            if (e.t > now_us) now_us = e.t;
            if (e.kind == EV_DATA) r_data(e.a, e.b);
            else if (e.kind == EV_DELACK) { if (e.a == del_gen && r_pend) r_ack(); }
            else if (e.kind == EV_SYNACK) {
                r_nxt = iss + 1; seg_in(1, iss + 1, NULL, 0); up = 1;
                if (gso) { pcb->mss = 11 * 1460; pcb->cwnd = 2 * pcb->mss; }       /* (proxy_lwip.c gso_enable.) */
                ep_t = now_us; ep_una = iss + 1;
                if (burst_kb) pcb->snd_buf += SND_LIMIT - TCP_SND_BUF;
            } else seg_in(0, e.a, e.sk, e.ns);
        }
        if ((double)now_us < cpu_free) continue;
        for (int i = 0; i < n_late; i++) seg_in(0, late[i].a, late[i].sk, late[i].ns);
        n_late = 0;
        if (now_us % 1000 == 0 || cpu_us > 0) sys_check_timeouts();
#if LWIP_TCP_CC
        tcp_cc_poll();
#endif
        if (rtt2_ms && now_us >= t0 + (end - t0) / 2) owd_us = rtt2_ms * 500;
        tune();
        fill();
        if (loop_us > 0 && up && now_us > t0 + 20000) cpu_free = LWIP_MAX(cpu_free, (double)now_us) + loop_us;
        if (up) { if (una) acked += pcb->lastack - una; una = pcb->lastack; }
        if (now_us >= mark && !at5) at5 = acked;
#if LWIP_TCP_CC
        static uint64_t tr_next;
        if (trace_ms && now_us >= tr_next && now_us - t0 >= trace_from * 1000ull && (pcb->unacked || pcb->unsent)) {
            const struct tcp_cc *c = pcb->cc;
            tr_next = now_us + trace_ms * 1000ull;
            printf("  %8.1f ms  left %5lu KB  out %5lu KB", (now_us - t0) / 1e3, (unsigned long)b_left >> 10, (unsigned long)(pcb->snd_nxt - pcb->lastack) >> 10);
            if (c) printf("  sacked %5lu lost %5lu  cwnd %5lu KB  state %u full %u rec %u reord %u  rate %6lu KB/s bw %6lu  min %6lu us  tlp %lu fast %lu rto %lu",
                (unsigned long)c->sacked >> 10, (unsigned long)c->lost >> 10, (unsigned long)c->cwnd >> 10, c->state, c->full, c->recovery, c->reordered,
                (unsigned long)c->rate >> 10, (unsigned long)c->best >> 10, (unsigned long)c->min_rtt, (unsigned long)tcp_stat_tlp, (unsigned long)tcp_stat_fast, (unsigned long)tcp_stat_rto);
            printf("\n");
        }
#endif
        if (verbose && now_us >= show) {
            printf("  t %5.1f s  cwnd %7lu KB  ssthresh %10lu KB  in flight %7lu KB  acked %8.1f MB\n", (now_us - t0) / 1e6,
                   (unsigned long)pcb->cwnd >> 10, (unsigned long)pcb->ssthresh >> 10,
                   (unsigned long)(pcb->snd_nxt - pcb->lastack) >> 10, acked / 1e6);
            show += (uint64_t)(secs * 1e6 / 30);
        }
    }
    double g5 = at5 * 8 / 5e6, gl = (acked - at5) * 8 / ((secs - 5) * 1e6), all = acked * 8.0 / (secs * 1e6);
    printf("%4g ms  loss %-6g %4.0f Mbit/s  buffer %4.2f BDP | first 5 s %6.1f  then %6.1f  all %6.1f Mbit/s (%3.0f%%) | lost %5.2f%% random %5.2f%% queue | queue %5.1f ms, max %5.1f | fast %4lu rto %3lu tlp %3lu\n",
           rtt_ms, p, mbit, bdp, g5, gl, all, all / mbit * 100, 100.0 * n_rand / LWIP_MAX(n_frames, 1),
           100.0 * n_tail / LWIP_MAX(n_frames, 1), q_sum / LWIP_MAX(n_frames, 1) / 1000, q_max / 1000, (unsigned long)tcp_stat_fast, (unsigned long)tcp_stat_rto, (unsigned long)tcp_stat_tlp);
    if (burst_kb) printf("      bursts of %u KB every %u ms: %u, mean %.0f ms, max %.0f ms\n", (unsigned)burst_kb, (unsigned)burst_ms, (unsigned)b_n, b_sum / LWIP_MAX(b_n, 1), b_max);
    fflush(stdout);
    return all;
}

int main(int argc, char **argv) {
    if (argc > 1) algo = atoi(argv[1]);
    if (getenv("POLL_US")) poll_us = (uint32_t)atoi(getenv("POLL_US"));
    if (getenv("REORDER")) reorder = atof(getenv("REORDER"));
    if (getenv("CPU")) cpu_us = atof(getenv("CPU"));
    if (getenv("LOOP")) loop_us = atof(getenv("LOOP"));
    if (getenv("TRACE")) sscanf(getenv("TRACE"), "%u,%u", &trace_ms, &trace_from);
    if (getenv("APP")) app_mbit = atof(getenv("APP"));
    if (getenv("NOSACK")) no_sack = 1;
    if (getenv("GSO")) { gso = 1; peer_mss = 1460; }
    if (getenv("RTT2")) rtt2_ms = (uint32_t)atoi(getenv("RTT2"));
    if (getenv("BURST")) sscanf(getenv("BURST"), "%u,%u", &burst_kb, &burst_ms);
    if (argc >= 7) { run(atof(argv[2]), atof(argv[3]), atof(argv[4]), atof(argv[5]), atof(argv[6]), 1); return 0; }
    static const uint32_t rtts[] = {3, 30, 80, 180}; static const double losses[] = {0, 1e-4, 1e-3, 1e-2};
    static const double rates[] = {50, 200}, bufs[] = {0.25, 1};
    for (unsigned r = 0; r < 4; r++) for (unsigned q = 0; q < 2; q++) for (unsigned b = 0; b < 2; b++) for (unsigned l = 0; l < 4; l++) {
        pid_t c = fork();                                  /* (lwIP's state: one path per process.) */
        if (!c) { run(rtts[r], losses[l], rates[q], bufs[b], 30, 0); _exit(0); }
        int st; waitpid(c, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("%4lu ms loss %g: FAILED (status %d)\n", (unsigned long)rtts[r], losses[l], st);
        fflush(stdout);
    }
    return 0;
}
