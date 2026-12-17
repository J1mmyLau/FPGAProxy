/* Host link simulation: downloads through the proxy. lwIP on both ends (one stack, two interfaces):
 *   servers (BBR or CUBIC, lwip-patches/0017) -> random loss -> bottleneck (rate, drop-tail) -> delay ->
 *   the router's remote side (receive window grown as in proxy_lwip.c wnd_tune(), data taken at the
 *   CPU's rate) -> delay -> servers
 * in virtual time, with the memory the router needs: RX DMA buffers (half of them lent), then heap.
 * Build: as test_tcpcc.c (tree with lwip-patches/ up to 0018; -DNO_RX_REFUSE: without its check).
 *   tcprx server_algo rtt_ms loss rate_mbit buf_bdp secs conns
 * The line's buffer is the only loss a large window brings here; on a real line it brought more
 * (proxy_lwip.c, WND_PER_US).
 * Environment: WND=kb (a fixed limit; default: by the RTT), BUDGET=kb (WND_BUDGET), CPU=mbit the router's own speed, HEAP=kb free,
 * OVER=n (all windows together at most n/4 of the room there is; 8, 0: no such limit), GUARD=kb (free heap
 * below which windows stop growing),
 * OLDGUARD=1 (grow only with ADMIT_RESERVE + 2 x the step free), STALL=1 the clients stop at the middle. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_cc.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "lwip/prot/tcp.h"
#include "lwip/ip.h"

#define WIRE_OVH 38
#define LENT     512                     /* netif_ethdma.c: WAN buffers lent before frames are copied. */
#define FRAME    1600                    /* A copied frame in the heap (pbuf, TCP segment, rounding). */
#define MAXC     16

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
int i9_ip4_intercept(struct pbuf *p, const struct ip_hdr *h, struct netif *n) { (void)p; (void)h; (void)n; return 0; }
struct tcp_pcb_listen *i9_tcp_catchall(struct netif *n) { (void)n; return NULL; }
struct udp_pcb *i9_udp_catchall(struct netif *n) { (void)n; return NULL; }
int i9_ip4_input(struct pbuf *p, struct netif *n) { (void)p; (void)n; return 0; }
struct pbuf *i9_pbuf_slice(struct pbuf *o, const void *d, unsigned short l) { (void)o; (void)d; (void)l; return NULL; }
void i9_assert_fail(const char *m, const char *f, int l) { printf("lwIP assertion: %s (%s:%d)\n", m, f, l); fflush(stdout); _exit(2); }

/* Packets on the way (a heap by time). */
typedef struct { uint64_t t, n; int to_router; uint16_t len; uint8_t *d; } ev_t;
static ev_t *heap; static int nh, caph; static uint64_t evn;
static int before(const ev_t *x, const ev_t *y) { return x->t < y->t || (x->t == y->t && x->n < y->n); }
static void push(ev_t e) {
    e.n = evn++;
    if (nh == caph) { caph = caph ? caph * 2 : 4096; heap = realloc(heap, (size_t)caph * sizeof(ev_t)); }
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

static struct netif srv, rtr;
static uint32_t owd_us; static double loss, rate_bps, buf_bytes, link_free; static uint64_t n_frames, n_lost, n_tail, n_nomem;
static uint64_t loss_seed = 88172645463325252ull;
static double uni(void) { uint64_t s = loss_seed; s ^= s << 13; s ^= s >> 7; s ^= s << 17; loss_seed = s; return (double)(s >> 11) / 9007199254740992.0; }
static err_t out(struct netif *n, struct pbuf *p, const ip4_addr_t *a) {
    (void)a;
    uint64_t t = now_us;
    if (n == &srv) {                                             /* Down: loss, bottleneck. */
        double size = p->tot_len + WIRE_OVH, wait = link_free > (double)now_us ? link_free - (double)now_us : 0;
        n_frames++;
        if (uni() < loss) { n_lost++; return ERR_OK; }
        if (wait * rate_bps / 8e6 + size > buf_bytes) { n_tail++; return ERR_OK; }
        link_free = (double)now_us + wait + size * 8e6 / rate_bps;
        t = (uint64_t)link_free;
    }
    ev_t e = {.t = t + owd_us, .to_router = n == &srv, .len = p->tot_len, .d = malloc(p->tot_len)};
    pbuf_copy_partial(p, e.d, p->tot_len, 0);
    push(e);
    return ERR_OK;
}
static err_t nif_init(struct netif *n) { n->output = out; n->mtu = 1500; n->name[0] = 't'; return ERR_OK; }

/* Router side: the proxy's connections. */
typedef struct { struct tcp_pcb *pcb; uint32_t r_len, r_wmax, rtt, ep_in; uint64_t ep_t0, got; } conn_t;
static conn_t cn[MAXC]; static int nc, stalled;
static uint32_t wnd_max, /* 0: by the RTT, as wnd_cap(). */ wnd_budget = 5120 << 10, heap_kb = 4400, wnd_extra; static int oldguard;
static uint32_t held_frames;             /* In r_in and the out-of-order queues (counted each ms). */
static uint32_t peak_held, peak_oo, min_heap = ~0u;
static uint32_t heap_free(void) {
    uint32_t used = held_frames > LENT ? (held_frames - LENT) * FRAME : 0, h = heap_kb << 10;
    return used < h ? h - used : 0;
}
static uint32_t n_ref_in;
int i9_rx_refuse(struct tcp_pcb *pcb, int ooo) {                 /* (As in proxy_lwip.c.) */
    uint32_t h = heap_free();
    if (pcb->local_port == 80 || h >= 1536 * 1024 || pcb->rcv_wnd_max <= TCP_WND) return 0;
    if (ooo) return h < 1152 * 1024 || pcb->rcv_wnd_max > 256 * 1024;
    if (h >= 1152 * 1024 || ((conn_t *)pcb->callback_arg)->r_len < TCP_WND) return 0;
    n_ref_in++;
    return 1;
}
static uint32_t guard = 1536 << 10, over = 8;        /* over: promised / room, in quarters. */
static uint32_t grow_by(uint32_t cur, uint32_t rtt_us) {
    uint32_t g = cur, h = heap_free(), room = (704 << 10) + (h > (1536 << 10) ? (h - (1536 << 10)) / 10 * 9 : 0);
    uint32_t max = wnd_max ? wnd_max : rtt_us * 11 < (1024 << 10) ? 1024 << 10 : LWIP_MIN(rtt_us * 11, 2048u << 10), budget = wnd_budget;
    if (!oldguard && over) { max = LWIP_MIN(max, room); budget = LWIP_MIN(budget, room / 4 * over); }
    if (cur + g > max) g = max > cur ? max - cur : 0;
    if (wnd_extra + g > budget) g = budget > wnd_extra ? budget - wnd_extra : 0;
    if (heap_free() < (oldguard ? 1024 * 1024 + 2 * g : LWIP_MIN(guard, 1024 * 1024 + 2 * g))) g = 0;
    return g & ~0xfffu;
}
static void tune(conn_t *c, uint32_t in, uint32_t backlog) {
    c->ep_in += in;
    if (now_us - c->ep_t0 < c->rtt) return;
    if (c->ep_in >= c->r_wmax / 2 && backlog <= c->r_wmax / 4) {
        uint32_t g = grow_by(c->r_wmax, c->rtt);
        if (g) { c->r_wmax += g; c->pcb->rcv_wnd_max += g; wnd_extra += g; for (uint32_t k = g; k;) { u16_t s = (u16_t)LWIP_MIN(k, 0xf000); tcp_recved(c->pcb, s); k -= s; } }
    }
    c->ep_in = 0; c->ep_t0 = now_us;
}
static err_t r_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    conn_t *c = arg; (void)pcb; (void)err;
    if (!p) return ERR_OK;
    uint32_t backlog = c->r_len;
    c->r_len += p->tot_len;
    tune(c, p->tot_len, backlog);
    pbuf_free(p);
    return ERR_OK;
}
static err_t r_conn(void *arg, struct tcp_pcb *pcb, err_t err) {
    conn_t *c = arg; (void)pcb; (void)err;
    c->rtt = (uint32_t)(now_us - c->ep_t0); c->ep_t0 = now_us; c->r_wmax = TCP_WND;
    return ERR_OK;
}
static void r_err(void *arg, err_t e) { (void)arg; printf("connection lost (%d)\n", e); fflush(stdout); _exit(3); }
static void drain(double bytes) {                                /* The CPU takes what came, in turn. */
    static int at;
    if (stalled) return;
    for (int k = 0; k < nc && bytes >= 1; k++) {
        conn_t *c = &cn[(at + k) % nc];
        uint32_t n = LWIP_MIN(c->r_len, (uint32_t)bytes);
        c->r_len -= n; c->got += n; bytes -= n;
        while (n) { u16_t s = (u16_t)LWIP_MIN(n, 0xf000); tcp_recved(c->pcb, s); n -= s; }
    }
    at++;
}

/* Servers. */
static struct tcp_pcb *sp[MAXC]; static int ns, algo; static uint8_t blob[1 << 16];
static void s_err(void *arg, err_t e) { (void)arg; printf("server: connection lost (%d)\n", e); fflush(stdout); _exit(3); }
static err_t s_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg; (void)err;
    tcp_nagle_disable(pcb); tcp_cc_set(pcb, (u8_t)algo); tcp_err(pcb, s_err);
    pcb->snd_buf += (6 << 20) - TCP_SND_BUF;
    sp[ns++] = pcb;
    return ERR_OK;
}
static void s_fill(void) {
    for (int i = 0; i < ns; i++) {
        while (tcp_sndbuf(sp[i]) >= 16 * 1452 && tcp_sndqueuelen(sp[i]) < TCP_SND_QUEUELEN - 64)
            if (tcp_write(sp[i], blob, 16 * 1448, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        tcp_output(sp[i]);
    }
}

int main(int argc, char **argv) {
    if (argc < 8) return 1;
    algo = atoi(argv[1]); double rtt = atof(argv[2]), mbit = atof(argv[4]), secs = atof(argv[6]), cpu = 250;
    loss = atof(argv[3]); int want = atoi(argv[7]);
    owd_us = (uint32_t)(rtt * 500); rate_bps = mbit * 1e6; buf_bytes = LWIP_MAX(atof(argv[5]) * rate_bps / 8 * rtt / 1000, 30000);
    if (getenv("WND")) wnd_max = (uint32_t)atoi(getenv("WND")) << 10;
    if (getenv("BUDGET")) wnd_budget = (uint32_t)atoi(getenv("BUDGET")) << 10;
    if (getenv("HEAP")) heap_kb = (uint32_t)atoi(getenv("HEAP"));
    if (getenv("CPU")) cpu = atof(getenv("CPU"));
    if (getenv("OVER")) over = (uint32_t)atoi(getenv("OVER"));
    if (getenv("GUARD")) guard = (uint32_t)atoi(getenv("GUARD")) << 10;
    if (getenv("SEED")) rng = (uint32_t)atoi(getenv("SEED")), loss_seed ^= (uint64_t)rng * 0x9e3779b97f4a7c15ull;
    oldguard = getenv("OLDGUARD") != NULL;
    int stall = getenv("STALL") != NULL;
    lwip_init();
    ip4_addr_t a, m, g; IP4_ADDR(&m, 255, 255, 255, 0); IP4_ADDR(&g, 0, 0, 0, 0);
    IP4_ADDR(&a, 10, 0, 1, 1); netif_add(&srv, &a, &m, &g, NULL, nif_init, ip4_input); netif_set_up(&srv); netif_set_link_up(&srv);
    IP4_ADDR(&a, 10, 0, 2, 2); netif_add(&rtr, &a, &m, &g, NULL, nif_init, ip4_input); netif_set_up(&rtr); netif_set_link_up(&rtr);
    struct tcp_pcb *l = tcp_new(); tcp_bind(l, IP_ANY_TYPE, 80); tcp_bind_netif(l, &srv); l = tcp_listen(l); tcp_accept(l, s_accept);
    ip_addr_t dst; IP_ADDR4(&dst, 10, 0, 1, 1);
    for (nc = 0; nc < want; nc++) {
        conn_t *c = &cn[nc];
        c->pcb = tcp_new(); tcp_bind_netif(c->pcb, &rtr); tcp_arg(c->pcb, c); tcp_recv(c->pcb, r_recv); tcp_err(c->pcb, r_err);
        c->ep_t0 = now_us;
        if (tcp_connect(c->pcb, &dst, 80, r_conn) != ERR_OK) { printf("connect failed\n"); return 1; }
    }
    uint64_t t0 = now_us, end = t0 + (uint64_t)(secs * 1e6), last = now_us, at5 = 0, half = t0 + (end - t0) / 2;
    while (now_us < end) {
        uint64_t next = (now_us / 250 + 1) * 250;
        if (!nh || heap[0].t >= next) now_us = next;
        else {
            ev_t e = pop();
            if (e.t > now_us) now_us = e.t;
            if (e.to_router && held_frames > LENT && heap_free() < 2 * FRAME) n_nomem++;      /* No buffer. */
            else {
                struct pbuf *p = pbuf_alloc(PBUF_RAW, e.len, PBUF_RAM);
                memcpy(p->payload, e.d, e.len);
                struct netif *in = e.to_router ? &rtr : &srv;
                if (in->input(p, in) != ERR_OK) pbuf_free(p);
                if (e.to_router) held_frames++;                   /* (Exact again at the next tick.) */
            }
            free(e.d);
        }
        if (now_us - last >= 250) {
            if (stall) stalled = now_us > half;
            drain((double)(now_us - last) * cpu / 8);
            last = now_us;
            if (now_us % 1000 == 0) sys_check_timeouts();
            tcp_cc_poll();
            s_fill();
            uint32_t oo = 0, q = 0;
            for (int i = 0; i < nc; i++) { for (struct tcp_seg *s = cn[i].pcb->ooseq; s; s = s->next) oo += (s->len + 1451) / 1452; q += (cn[i].r_len + 1451) / 1452; }
            held_frames = oo + q;
            if (oo > peak_oo) peak_oo = oo;
            if (held_frames > peak_held) peak_held = held_frames;
            if (heap_free() < min_heap) min_heap = heap_free();
            if (!at5 && now_us >= t0 + 5000000) for (int i = 0; i < nc; i++) at5 += cn[i].got;
        }
    }
    uint64_t all = 0; for (int i = 0; i < nc; i++) all += cn[i].got;
    printf("%s rtt %3.0f loss %-6g %3.0f Mbit/s %dx wnd %4u KB budget %5u KB | first 5 s %6.1f then %6.1f Mbit/s | lost %.2f%% tail %.2f%% | held max %4u KB (out of order %4u), heap min %4u KB | refused %lu (%lu in order), no memory %lu\n",
           algo == 1 ? "cubic" : "bbr  ", rtt, loss, mbit, nc, wnd_max >> 10, wnd_budget >> 10, at5 * 8 / 5e6, (double)(all - at5) * 8 / ((secs - 5) * 1e6),
           100.0 * n_lost / LWIP_MAX(n_frames, 1), 100.0 * n_tail / LWIP_MAX(n_frames, 1),
           (unsigned)(peak_held * 1452ul >> 10), (unsigned)(peak_oo * 1452ul >> 10), min_heap >> 10,
#ifdef TCP_RX_REFUSE
           (unsigned long)tcp_stat_rx_refused,
#else
           0ul,
#endif
           (unsigned long)n_ref_in,
           (unsigned long)n_nomem);
    return 0;
}
