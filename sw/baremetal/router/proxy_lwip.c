/*
 * Transparent proxy on lwIP (raw API): intercepted LAN TCP connections are sniffed (TLS SNI /
 * HTTP Host), routed by the rules, and relayed through a proxy-core protocol plug-in, DIRECT, or
 * rejected.
 *
 * Built for many connections in little RAM: a connection owns no data buffers. Received data
 * stays in the lwIP pbufs until the other side's send queue takes it (only then is the window
 * credit returned, so a slow side throttles the fast one through the TCP window); a protocol step
 * is decoded in place in one shared scratch buffer and copied into the send queue. When a queue
 * or the lwIP heap is full the pump just pauses: the protocol session is restored from a snapshot
 * taken before the encode/decode, nothing is lost, and the connection is retried later. Under RX
 * buffer pressure, held data is moved out of the MAC's DMA buffers into the heap.
 *
 * Chained outbounds ("dialer-proxy"): a connection routed to one connects to a listener on the
 * loopback interface instead of the proxy server; that connection (a chain hop) is relayed through
 * the dialer-proxy target to the chained proxy's server. Two connections, each with its own
 * protocol session: everything else (flow control, steps gathered, undo) is the usual relay.
 */
#include <string.h>
#include <stdio.h>
#include "lwip/tcp.h"
#include "lwip/ip.h"
#include "lwip/dns.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/stats.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"
#include "lwip/priv/tcp_cc.h"
#include "lwip/prot/udp.h"
#include <generated/csr.h>
#include "i9_hooks.h"
#include "router.h"
#include "pc_config.h"
#include "pc_proto.h"
#include "pc_aead.h"

#define SNIFF_MAX     2048
#define SNIFF_MS      500
#define MAX_CONNS     8192             /* Bound of the bookkeeping; the real limit is the memory: */
#define ADMIT_RESERVE (1024 * 1024)    /* new connections need this much free (else evict idle ones) */
#define ENC_BUF       (16 * 1024)
#define IDLE_MS       (300 * 1000)
#define EVICT_IDLE_MS (30 * 1000)      /* At the limit, a new connection replaces one idle this long. */
#define HEAP_RESERVE  (256 * 1024)     /* Heap kept for control segments, RX compaction, new pcbs. */
#define SMALL_STEP    (16 * 1024 + 512)  /* Larger protocol steps are gathered per connection. */
#define PERIOD_MS     50
/* A connection's receive window, at most, and the growth of all of them above the default (wnd_tune).
 * A window is a promise: it takes memory only while a hole waits for its retransmission (then up to
 * all of it: a window above what fits, ~3.3 MB, is slower: part of it is refused, and lost) or the
 * client is slower than the server. So they promise more than there is, and i9_rx_refuse() keeps
 * the rest of the router in memory; with less heap free the limits come down (rx_room()).
 * A connection's limit follows its RTT (wnd_cap()): a server's slow start runs up to the window, and
 * past what the line buffers it loses hundreds of segments. Measured on the board (12-17, downloads
 * through the proxy, medians in Mbit/s, limit 1 / 2 / 3 MB): RTT 77 ms 66 / 62 / 25, 188 ms
 * 20 / 28 / 17. (test_tcprx.c found 3 MB the fastest: its line has no such losses.) */
#define WND_LOW       (1024 * 1024)
#define WND_MAX       (2 * 1024 * 1024)
#define WND_PER_US    11                 /* Bytes per us of RTT between them: 88 Mbit/s. */
#define WND_BUDGET    (5 * 1024 * 1024)
#ifdef I9_TUNE      /* Trial builds: changed at run time (control.c, PUT /debug/tune), for A/B tests on one line. */
extern uint32_t i9_tune_wnd, i9_tune_budget, i9_tune_cc;
#define WND_MAX_NOW(pc) (i9_tune_wnd ? i9_tune_wnd : wnd_cap(pc))    /* (0: by the RTT.) */
#define WND_BUDGET_NOW i9_tune_budget
#define REMOTE_CC_NOW  i9_tune_cc
#else
#define WND_MAX_NOW(pc) wnd_cap(pc)
#define WND_BUDGET_NOW WND_BUDGET
#define REMOTE_CC_NOW  REMOTE_CC
#endif
/* Free heap below which data out of order, and data for a client that does not take it, is refused
 * (lwip-patches/0018): above ADMIT_RESERVE, so that new connections still find room. */
#define RX_OOO_RESERVE (ADMIT_RESERVE + 512 * 1024)
#define RX_RESERVE    (ADMIT_RESERVE + 128 * 1024)
#define RX_LENT       (704 * 1024)
#define WND_SMALL     (256 * 1024)     /* (Windows up to this: out of order too until RX_RESERVE.) */
/* Send buffers (copies of the data: memory really used): at most, and the growth of all. */
#define SBUF_MAX      (2 * 1024 * 1024)
#define SBUF_BUDGET   (3 * 1024 * 1024)
/* Congestion control towards servers (lwip-patches/0017, measured with test_tcpcc.c): BBR. The LAN
 * side keeps lwIP's NewReno (a short path, little loss). */
#ifndef REMOTE_CC
#define REMOTE_CC     TCP_CC_BBR
#endif
#ifndef WND_IDLE_MS
#define WND_IDLE_MS   2000               /* Idle this long: back to the defaults. */
#endif
#define RTT_MIN       (CONFIG_CLOCK_FREQUENCY / 10000)   /* 100 us */
/* Segmentation offload: connections whose MSS is the Ethernet one send segments of GSO_MSS, cut
 * into frames by the MAC driver (netif_ethdma.c): lwIP's per-segment work once per 11 frames. */
#ifdef ETHDMA_NBUFS
#define GSO_MSS       (11 * TCP_MSS)
#endif

enum { S_SNIFF, S_CONNECT, S_RELAY, S_DEAD };

typedef struct pconn {
    struct pconn    *next;
    struct tcp_pcb  *c, *r;          /* Client (LAN) side, remote side. */
    const pc_proto_t *proto;
    void            *sess;
    cfg_gen_t       *gen;            /* Configuration the connection was routed with (held). */
    /* Received, not yet forwarded / decoded: pbuf chains with a tail and a 32-bit length (a window
     * above 64 KB holds more than the 16-bit tot_len of a chain counts: only each pbuf's len and
     * next are meaningful in them). */
    struct pbuf     *c_in, *c_tail;  /* From client. */
    struct pbuf     *r_in, *r_tail;  /* From remote. */
    uint32_t         c_len, r_len;
    uint8_t         *big;            /* Large protocol step being gathered / its plaintext. */
    uint32_t         big_have, big_off, big_len;
    uint32_t         r_credit;       /* Bytes at the front of r_in already given back to the window. */
    uint32_t         c_wnd, r_wnd;   /* Window credit to return at the end of the pump (one update). */
    /* Remote side window / send buffer tuning (wnd_tune): its receive window limit, send buffer
     * above TCP_SND_BUF, RTT (cycles, from the handshake), epoch start and bytes in / acked in it. */
    uint32_t         r_wmax, s_extra, rtt, ep_t0, ep_in, ep_acked;
    /* Seen in the epoch: the send buffer full with everything in flight while the client had
     * more (ep_sfull): the buffer is the limit even when the handshake RTT is short of the loaded
     * one (queues on the path). (Its receive side twin, "the remote used up the announced window",
     * also fires when only the window updates lag behind a busy CPU: it grew windows in the
     * simulation, RTT ~0, and cost a quarter of the download speed.) */
    uint8_t          ep_sfull;
    uint32_t         deadline, last;
    uint32_t         t0, nup, ndown; /* Perf: start cycle (low 32 bits), bytes per direction. */
    ip4_addr_t       odst;
    u16_t            oport;
    int8_t           target;
    uint8_t          state, c_eof, r_eof, fin_r, fin_c;
    uint8_t          kill;           /* 1: close, 2: abort (done from proxy_poll). */
    uint8_t          pend;           /* On the pending list (pump at the end of the pass). */
    struct pconn    *pend_next;
    int16_t          via;            /* Chain hop: routed to this target + 1 (not by the rules). */
    char             host[96];
} pconn_t;

static uint16_t redir_port;
#define CHAIN_PORT     7893            /* Listener of the chain hops, on 127.0.0.1. */
#define CHAIN_PENDING  32              /* Chained connections connecting to it at the same time. */
static struct { u16_t port; struct pconn *pc; } chain_wait[CHAIN_PENDING];
static uint32_t n_chained;
static struct netif *lan_if, *wan_if;
static struct tcp_pcb_listen *catchall;
static pconn_t *conns;
static uint32_t n_active, n_total, n_rejected, n_failed, n_evicted, n_paused, peak_active;
/* Why established connections ended abnormally: lwIP error callbacks (client / remote side: RST
 * received, aborted by lwIP: retransmissions exhausted, out of memory), codec errors, idle. */
static uint32_t n_err_c[3], n_err_r[3], n_codec, n_idle;
static inline int err_class(err_t e) { return e == ERR_RST ? 0 : e == ERR_ABRT ? 1 : 2; }
static uint32_t kill_pending;
#ifdef I9_TUNE
uint32_t i9_tune_wnd, i9_tune_budget = WND_BUDGET, i9_tune_cc = REMOTE_CC;
#endif
static uint32_t wnd_extra, sbuf_extra, n_wnd_grow, n_sbuf_grow;    /* Window / send buffer growth (wnd_tune). */
static uint32_t n_wnd_back, n_wnd_back_ooseq;           /* Taken back idle (with segments out of order). */
static uint64_t bytes_up, bytes_down;
#if LWIP_TCP_SACK_RECOVERY && TCP_TLP
#define TLP_COUNT tcp_stat_tlp
#else
#define TLP_COUNT 0
#endif

/* Shared buffers. enc sits 2 bytes past a word boundary: a protocol chunk's payload after a 2-byte
 * length (+ 16-byte tag, + 32-byte salt for the first one) is then 4-byte aligned, as the crypto
 * DMA requires (else it bounces). The scratch buffer holds one decoded step. */
static uint32_t enc_words[ENC_BUF / 4 + 64], tmp_words[ENC_BUF / 4 + 16];   /* (tmp: room for a trailer.) */
static uint32_t scratch_words[SMALL_STEP / 4 + 16];
static uint32_t snap_words[PC_SESS_MAX / 4];
#define enc     ((uint8_t *)enc_words + 2)
#define tmp     ((uint8_t *)tmp_words)
#define scratch ((uint8_t *)scratch_words)
#define snap    ((uint8_t *)snap_words)

uint64_t i9_cycles(void);
void *pc_cpu_memcpy(void *dst, const void *src, size_t n);
__attribute__((weak)) int i9_rx_pressure(void) { return 0; }

/* Zero-copy slice pbuf referencing a detached owner pbuf (used by tcp_write_ref). */
typedef struct {
    struct pbuf_custom pc;
    struct pbuf *owner;
} zc_slice_t;

static void zc_slice_free(struct pbuf *p) {
    zc_slice_t *s = (zc_slice_t *)p;
    pbuf_free(s->owner);
    pc_free(s);
}

struct pbuf *i9_pbuf_slice(struct pbuf *owner, const void *ptr, u16_t len) {
    zc_slice_t *s = pc_alloc(sizeof(*s));
    if (!s) return NULL;
    s->pc.custom_free_function = zc_slice_free;
    s->owner = owner;
    pbuf_ref(owner);
    struct pbuf *p = pbuf_alloced_custom(PBUF_RAW, len, PBUF_REF, &s->pc, (void *)(uintptr_t)ptr, len);
    if (!p) { pbuf_free(owner); pc_free(s); return NULL; }
    return p;
}

/* Interception hooks (called by lwIP) ----------------------------------------------------------- */

int i9_ip4_intercept(struct pbuf *p, const struct ip_hdr *iph, struct netif *inp) {
    (void)p;
    if (inp != lan_if) return 0;
    if (ip4_addr_ismulticast(&iph->dest) || ip4_addr_isbroadcast_u32(iph->dest.addr, inp)) return 0;
    if (IPH_PROTO(iph) == IP_PROTO_TCP) return catchall != NULL;
    if (IPH_PROTO(iph) == IP_PROTO_UDP) {                      /* UDP proxy / DNS hijack. */
        const struct udp_hdr *u = (const struct udp_hdr *)((const u8_t *)iph + IPH_HL_BYTES(iph));
        return i9_udp_enabled() || u->dest == PP_HTONS(53);
    }
    return 0;
}

struct tcp_pcb_listen *i9_tcp_catchall(struct netif *inp) {
    if (inp != lan_if) return NULL;
    /* The router's own addresses, on a port nothing listens on: refused (RST), not proxied to itself. */
    const ip4_addr_t *dst = ip4_current_dest_addr();
    if (ip4_addr_eq(dst, netif_ip4_addr(lan_if)) || (wan_if && ip4_addr_eq(dst, netif_ip4_addr(wan_if))))
        return NULL;
    return catchall;
}

/* Memory accounting ------------------------------------------------------------------------------ */

size_t pc_heap_free(void);
static size_t heap_free(void) { return pc_heap_free(); }      /* One heap for lwIP and the proxy. */

/* Bytes that may be queued on `pcb` now (0: wait). */
static size_t room_of(struct tcp_pcb *pcb) {
    if (tcp_sndqueuelen(pcb) + 8 > TCP_SND_QUEUELEN) return 0;
    size_t room = tcp_sndbuf(pcb), heap = heap_free();
    /* Each MSS segment costs its pbuf + headers (~100 bytes) on top of the data. */
    size_t lim = heap > HEAP_RESERVE ? (heap - HEAP_RESERVE) / 16 * 15 : 0;
    if (room > lim) room = lim;
    return room < 64 ? 0 : room;
}

/* Input queues --------------------------------------------------------------------------------- */

static void q_drop(struct pbuf **h, struct pbuf **t, uint32_t *len, uint32_t n);
static void q_add(struct pbuf **h, struct pbuf **t, uint32_t *len, struct pbuf *p) {
    struct pbuf *e = p;
    *len += p->tot_len;
    while (e->next) e = e->next;
    if (*h) (*t)->next = p; else *h = p;
    *t = e;
    q_drop(h, t, len, 0);                /* (Empty pbufs at the front.) */
}
/* Free n bytes from the front (and empty pbufs there). */
static void q_drop(struct pbuf **h, struct pbuf **t, uint32_t *len, uint32_t n) {
    struct pbuf *p = *h;
    *len -= n;
    while (p && (n || !p->len)) {
        if (n >= p->len) { struct pbuf *f = p; n -= p->len; p = p->next; f->next = NULL; pbuf_free(f); }
        else { pbuf_remove_header(p, (u16_t)n); n = 0; }
    }
    *h = p;
    if (!p) *t = NULL;
}
static void q_free(struct pbuf **h, struct pbuf **t, uint32_t *len) {
    if (*h) pbuf_free(*h);
    *h = *t = NULL; *len = 0;
}
#define C_ADD(pc, p)  q_add(&(pc)->c_in, &(pc)->c_tail, &(pc)->c_len, (p))
#define R_ADD(pc, p)  q_add(&(pc)->r_in, &(pc)->r_tail, &(pc)->r_len, (p))
#define C_DROP(pc, n) q_drop(&(pc)->c_in, &(pc)->c_tail, &(pc)->c_len, (n))
#define R_DROP(pc, n) q_drop(&(pc)->r_in, &(pc)->r_tail, &(pc)->r_len, (n))

/* Copy what a queue holds in the MAC's DMA buffers into heap pbufs (when RX buffers run low). */
static void compact(struct pbuf **h, struct pbuf **t) {
    struct pbuf **pp = h;
    for (struct pbuf *p = *h; p; pp = &p->next, p = p->next) {
        if (!(p->flags & PBUF_FLAG_IS_CUSTOM) || !p->len) continue;
        if (heap_free() < HEAP_RESERVE / 2 + p->len) break;
        struct pbuf *q = pbuf_alloc(PBUF_RAW, p->len, PBUF_RAM);
        if (!q) break;
        memcpy(q->payload, p->payload, p->len);
        q->next = p->next;
        *pp = q;
        if (*t == p) *t = q;
        p->next = NULL;
        pbuf_free(p);
        p = q;
    }
}

/* Connection teardown ------------------------------------------------------------------------- */

static void wnd_flush(struct tcp_pcb *pcb, uint32_t *w);

static void pcb_detach(struct tcp_pcb *pcb) {
    tcp_arg(pcb, NULL); tcp_recv(pcb, NULL); tcp_sent(pcb, NULL); tcp_err(pcb, NULL);
}

/* lwIP forbids closing/aborting a pcb inside its own callbacks (unless ERR_ABRT is returned):
 * callbacks only flag the connection, proxy_poll() tears it down. */
static void conn_kill(pconn_t *pc, int abort) {
    if (pc->kill < (abort ? 2 : 1)) {
        if (!pc->kill) kill_pending++;
        pc->kill = abort ? 2 : 1;
    }
}

static void chain_forget(pconn_t *pc) {
    for (int i = 0; i < CHAIN_PENDING; i++) if (chain_wait[i].pc == pc) chain_wait[i].pc = NULL;
}

static void conn_kill_now(pconn_t *pc) {
    int abort = pc->kill == 2;
    if (pc->state == S_DEAD) return;
    chain_forget(pc);
    if (pc->kill) kill_pending--;
    if (pc->nup + pc->ndown >= 65536) {
        uint32_t cyc = (uint32_t)i9_cycles() - pc->t0;
#ifdef I9_PROFILE
        { void i9_prof_freeze(void); i9_prof_freeze(); }
#endif
        printf("perf: %s %s up %lu B down %lu B in %lu kcycles (rtt %lu us, window %lu KB, send buffer %lu KB"
#if LWIP_TCP_SACK_RECOVERY
            ", losses so far: fast %lu holes %lu rto %lu tlp %lu busy %lu lost %lu; received out of order %lu dup %lu"
            ", queued at the end %lu, walks %lu steps %lu; pace %lu KB/s, lowest rtt %lu us"
#endif
            ")\n",
            pc->host[0] ? pc->host : ip4addr_ntoa(&pc->odst),
            pc->target >= 0 ? pc->gen->cfg->outbounds[pc->target].name : "DIRECT",
            (unsigned long)pc->nup, (unsigned long)pc->ndown, (unsigned long)(cyc / 1000),
            (unsigned long)(pc->rtt / (CONFIG_CLOCK_FREQUENCY / 1000000)), (unsigned long)(pc->r_wmax >> 10),
            (unsigned long)((TCP_SND_BUF + pc->s_extra) >> 10)
#if LWIP_TCP_SACK_RECOVERY
            , (unsigned long)tcp_stat_fast, (unsigned long)tcp_stat_holes, (unsigned long)tcp_stat_rto,
            (unsigned long)TLP_COUNT, (unsigned long)tcp_stat_busy, (unsigned long)tcp_stat_lost,
            (unsigned long)tcp_stat_rx_ooo, (unsigned long)tcp_stat_rx_dup, (unsigned long)tcp_stat_oo_fast,
            (unsigned long)tcp_stat_oo_walks, (unsigned long)tcp_stat_oo_steps,
            (unsigned long)(pc->r && pc->r->cc ? pc->r->cc->rate >> 10 : 0),
            (unsigned long)(pc->r && pc->r->cc ? pc->r->cc->min_rtt : 0)
#endif
            );
#ifdef I9_PROFILE
        { extern volatile int i9_stats_request; i9_stats_request = 1; }
#endif
    }
    if (!abort) { wnd_flush(pc->c, &pc->c_wnd); wnd_flush(pc->r, &pc->r_wnd); }
    if (pc->c) { pcb_detach(pc->c); if (abort || tcp_close(pc->c) != ERR_OK) tcp_abort(pc->c); pc->c = NULL; }
    if (pc->r) { pcb_detach(pc->r); if (abort || tcp_close(pc->r) != ERR_OK) tcp_abort(pc->r); pc->r = NULL; }
    q_free(&pc->c_in, &pc->c_tail, &pc->c_len);
    q_free(&pc->r_in, &pc->r_tail, &pc->r_len);
    sbuf_extra -= pc->s_extra;
    wnd_extra -= pc->r_wmax > TCP_WND ? pc->r_wmax - TCP_WND : 0;
    pc->s_extra = 0; pc->r_wmax = TCP_WND;
    if (pc->big) { pc_free(pc->big); pc->big = NULL; }
    pc->state = S_DEAD;
}

static void conn_reap(void) {
    for (pconn_t **pp = &conns; *pp;) {
        pconn_t *pc = *pp;
        if (pc->state != S_DEAD || pc->pend) { pp = &pc->next; continue; }   /* (Pending: next reap.) */
        *pp = pc->next;
        if (pc->sess) { pc_sess_fini(pc->proto, pc->sess); pc_free(pc->sess); }
        cfg_release(pc->gen);
        pc_free(pc);
        n_active--;
    }
}

/* Data pumps ----------------------------------------------------------------------------------- */

static void c_consume(pconn_t *pc, u16_t n) {
    C_DROP(pc, n);
    pc->c_wnd += n;
}

/* Consume from r_in; window credit for bytes not credited in advance. */
static void r_consume(pconn_t *pc, u16_t n) {
    u16_t pre = pc->r_credit < n ? (u16_t)pc->r_credit : n;
    pc->r_credit -= pre;
    R_DROP(pc, n);
    pc->r_wnd += (u32_t)(n - pre);
}

/* A step needs more bytes than are held: open the window for the held ones too. */
static void r_credit_all(pconn_t *pc) {
    if (!pc->r_len || !pc->r) return;
    uint32_t more = pc->r_len - pc->r_credit;
    if (more) { pc->r_wnd += more; pc->r_credit += more; }
}

/* End of a pump: the window credit of what was consumed, and the ACK of what was received (lwIP
 * delays every other one), go out once for the whole batch of segments processed. */
static void wnd_flush(struct tcp_pcb *pcb, uint32_t *w) {
    if (!pcb) { *w = 0; return; }
    while (*w) {
        u16_t k = *w > 0xffff ? 0xffff : (u16_t)*w;
        tcp_recved(pcb, k);
        *w -= k;
    }
    if (pcb->flags & TF_ACK_DELAY) { tcp_set_flags(pcb, TF_ACK_NOW); tcp_output(pcb); }
}

/* In a crypto wait: the credit only when the peer is down to less than half of the window it may
 * have (else the next ACK, lwIP's every-other-segment one or the pump's end, carries it): a window
 * update of its own for every step was about half of the frames sent to the server. */
static void wnd_flush_low(struct tcp_pcb *pcb, uint32_t *w) {
    uint32_t max = pcb ? pcb->rcv_wnd_max : 0;
    if (pcb && !(pcb->flags & TF_WND_SCALE) && max > 0xffff) max = 0xffff;
    if (!pcb || !*w || pcb->rcv_ann_wnd >= max / 2) return;
    wnd_flush(pcb, w);
}

static int write_out(struct tcp_pcb *pcb, const void *d, size_t n) {
    return tcp_write(pcb, d, (u16_t)n, TCP_WRITE_FLAG_COPY) == ERR_OK;
}

static int write_out_ref(struct tcp_pcb *pcb, struct pbuf *owner, const void *d, size_t n) {
    return tcp_write_ref(pcb, d, (u16_t)n, 0, owner) == ERR_OK;
}

/* Forward pbuf payloads unchanged (DIRECT / protocols in pass-through), zero-copy when a whole
 * pbuf fits and RX buffers are not under pressure. */
static int forward_raw(pconn_t *pc, struct tcp_pcb *to, int up) {
    struct pbuf *q = up ? pc->c_in : pc->r_in;
    size_t room = room_of(to);
    u16_t n = q->len < room ? q->len : (u16_t)room;
    if (!n) return 0;
    if (n == q->len && (!(q->flags & PBUF_FLAG_IS_CUSTOM) || !i9_rx_pressure())) {
        /* Unlink the first pbuf by hand: pbuf_dechain() frees the tail's reference, which is the
         * only one for a chain built by pbuf_cat() (the rest of the data would be lost). */
        struct pbuf *rest = q->next;
        q->next = NULL; q->tot_len = q->len;
        if (!write_out_ref(to, q, q->payload, n)) { q->next = rest; return 0; }
        pbuf_free(q);
        if (up) {
            pc->c_in = rest; if (!rest) pc->c_tail = NULL;
            C_DROP(pc, 0); pc->c_len -= n;
            pc->c_wnd += n;
            pc->nup += n; bytes_up += n;
        } else {
            u16_t pre = pc->r_credit < n ? (u16_t)pc->r_credit : n;
            pc->r_credit -= pre;
            pc->r_in = rest; if (!rest) pc->r_tail = NULL;
            R_DROP(pc, 0); pc->r_len -= n;
            pc->r_wnd += (u32_t)(n - pre);
            pc->ndown += n; bytes_down += n;
        }
        return 1;
    }
    if (!write_out(to, q->payload, n)) return 0;
    if (up) { c_consume(pc, n); pc->nup += n; bytes_up += n; }
    else    { r_consume(pc, n); pc->ndown += n; bytes_down += n; }
    return 1;
}

static inline size_t snap_size(const pc_proto_t *p) { return p->snap_size ? p->snap_size : p->sess_size; }

/* Scatter-gather: the first `n` bytes of a pbuf chain as AEAD input pieces (pc_aead_sg_begin()),
 * instead of gathering them (0: too many pieces). */
#define SG_PIECES 48
static pc_piece_t sg_pieces[SG_PIECES];
static int chain_pieces(const struct pbuf *q, size_t n) {
    int k = 0;
    for (; q && n; q = q->next) {
        if (!q->len) continue;
        if (k == SG_PIECES) return 0;
        uint32_t c = q->len < n ? q->len : (uint32_t)n;
        sg_pieces[k].p = (const uint8_t *)q->payload; sg_pieces[k].n = c; k++;
        n -= c;
    }
    return n ? 0 : k;
}

static int pump_over(pconn_t *pc);
static int pump_up(pconn_t *pc) {
    size_t ss = pc->proto ? snap_size(pc->proto) : 0;
    for (;;) {
        if (pump_over(pc)) break;
        if (!pc->proto) {
            if (!pc->c_len || !forward_raw(pc, pc->r, 1)) break;
            continue;
        }
        size_t room = room_of(pc->r), cap = room < ENC_BUF ? room : ENC_BUF;
        if (tcp_sndbuf(pc->r) < 2 * TCP_MSS && !pc->r->unsent && pc->c_len >= TCP_MSS) pc->ep_sfull = 1;
        size_t m = pc->proto->tx_max(pc->sess, cap);
        if (m == PC_PASS) {
            if (!pc->c_len || !forward_raw(pc, pc->r, 1)) break;
            continue;
        }
        if (!m || !pc->c_len) {          /* Protocol bytes of its own (request header), if any. */
            if (!cap) break;
            pc_cpu_memcpy(snap, pc->sess, ss);
            size_t o = pc->proto->tx(pc->sess, NULL, 0, enc, cap);
            if (!o) break;
            if (!write_out(pc->r, enc, o)) { pc_cpu_memcpy(pc->sess, snap, ss); n_paused++; break; }
            continue;
        }
        size_t t0 = m < pc->c_len ? m : pc->c_len;
        u16_t take = (u16_t)(t0 > ENC_BUF ? ENC_BUF : t0);
        int np = pc->proto->tx_sg && pc->proto->tx_sg(pc->sess) ? chain_pieces(pc->c_in, take) : 0;
        if (np) pc_aead_sg_begin(tmp, take, sg_pieces, np);    /* Read by the AEAD where it is. */
        else pbuf_copy_partial(pc->c_in, tmp, take, 0);
        pc_cpu_memcpy(snap, pc->sess, ss);
        /* Large chunks: encrypt into a dedicated pbuf and hand slices zero-copy to lwIP. */
        struct pbuf *tx = NULL;
        uint8_t *ebuf = enc;
        if (take >= 256) {     /* (Room for a first step's protocol header: up to ~350 + obfs 384;
                                  the protocol's own bound when larger: cap - m, Vision padding.) */
            size_t need_out = take + (m < cap && cap - m > 1024 ? cap - m : 1024);
            if (need_out > cap) need_out = cap;
            tx = pbuf_alloc(PBUF_RAW, (u16_t)(need_out + 2), PBUF_RAM);
            if (tx && tx->next == NULL) ebuf = (uint8_t *)tx->payload + 2;
            else if (tx) { pbuf_free(tx); tx = NULL; }
        }
        size_t o = pc->proto->tx(pc->sess, tmp, take, ebuf, tx ? (size_t)(tx->len - 2) : cap);
        if (np) pc_aead_sg_end();
        int ok = o && (tx ? write_out_ref(pc->r, tx, ebuf, o) : write_out(pc->r, ebuf, o));
        if (tx) pbuf_free(tx);
        if (!ok) { pc_cpu_memcpy(pc->sess, snap, ss); n_paused++; break; }
        c_consume(pc, take);
        pc->nup += take; bytes_up += take;
    }
    tcp_output(pc->r);
    if (!pc->c_len && pc->c_eof && !pc->fin_r) {
        if (pc->proto && pc->proto->tx_close) {          /* Trailer (end-of-stream chunk). */
            size_t room = room_of(pc->r);
            if (room < 64) return 0;
            size_t o = pc->proto->tx_close(pc->sess, enc, room < ENC_BUF ? room : ENC_BUF);
            if (o && !write_out(pc->r, enc, o)) return 0;
        }
        tcp_shutdown(pc->r, 0, 1); pc->fin_r = 1;
    }
    return 0;
}

/* Decode one step that was gathered at `buf` and queue its plaintext (or the part that fits).
 * When `owner` is non-NULL, `buf` lives inside `owner` (detached single pbuf) and is handed
 * zero-copy to lwIP via tcp_write_ref(). */
static int decode_step(pconn_t *pc, uint8_t *buf, size_t take, size_t room, int big, struct pbuf *owner) {
    size_t ss = snap_size(pc->proto), olen = 0;
    uint8_t *out = buf;
    pc_cpu_memcpy(snap, pc->sess, ss);
    long used = pc->proto->rx(pc->sess, buf, take, &out, &olen);
    if (used < 0) {
#ifndef PC_NO_TROJAN
        static uint32_t last_tj;                    /* (Why a Trojan handshake failed: certificate...) */
        if (pc_trojan_error && *pc_trojan_error && i9_now_ms() - last_tj > 5000) {
            last_tj = i9_now_ms();
            printf("proxy: trojan: %s\n", pc_trojan_error);
        }
        pc_trojan_error = "";
#endif
        return -1;
    }
    size_t w = olen < room ? olen : room;
    if (!big && w < olen) { pc_cpu_memcpy(pc->sess, snap, ss); return 0; }   /* Not expected: room >= take. */
    if (w) {
        int ok = owner ? write_out_ref(pc->c, owner, out, w) : write_out(pc->c, out, w);
        if (!ok) { pc_cpu_memcpy(pc->sess, snap, ss); n_paused++; return 0; }
    }
    pc->ndown += w; bytes_down += w;
    if (big) {
        if (w == olen) pc->big_off = pc->big_len = 1;          /* Done (caller frees). */
        else { pc->big_off = (uint32_t)(out + w - pc->big); pc->big_len = (uint32_t)(out + olen - pc->big); }
    }
    else r_consume(pc, (u16_t)used);
    return 1;
}

static int pump_down(pconn_t *pc) {
    for (;;) {
        if (pump_over(pc)) break;
        if (pc->big) {                         /* A large step: gathered in a buffer of its own. */
            if (pc->big_len) {                 /* Its plaintext, still to send. */
                size_t room = room_of(pc->c), n = pc->big_len - pc->big_off;
                if (n > room) n = room;
                if (!n || !write_out(pc->c, pc->big + pc->big_off, n)) break;
                pc->big_off += (uint32_t)n; pc->ndown += (uint32_t)n; bytes_down += n;
                if (pc->big_off == pc->big_len) { pc_free(pc->big); pc->big = NULL; }
                continue;
            }
            size_t need = pc->proto->rx_need(pc->sess);
            if (pc->big_have < need) {
                if (!pc->r_len) break;
                uint32_t n32 = need - pc->big_have < pc->r_len ? (uint32_t)(need - pc->big_have) : pc->r_len;
                u16_t n = (u16_t)(n32 > 0xffff ? 0xffff : n32);
                pbuf_copy_partial(pc->r_in, pc->big + pc->big_have, n, 0);
                pc->big_have += n;
                r_consume(pc, n);
                continue;
            }
            int r = decode_step(pc, pc->big, need, room_of(pc->c), 1, NULL);
            if (r < 0) return -1;
            if (!r) break;                     /* Session restored: decode again later. */
            if (pc->big_off == pc->big_len) { pc_free(pc->big); pc->big = NULL; }
            continue;
        }
        if (!pc->r_len) break;
        size_t need = pc->proto ? pc->proto->rx_need(pc->sess) : PC_PASS;
        if (need == PC_PASS) {
            if (!forward_raw(pc, pc->c, 0)) break;
            continue;
        }
        if (need > SMALL_STEP) {
            pc->big = pc_alloc(PC_RX_STEP_MAX);
            if (!pc->big) break;
            pc->big_have = pc->big_off = pc->big_len = 0;
            continue;
        }
        size_t avail = pc->r_len, room = room_of(pc->c), take;
        if (need) {
            if (avail < need) { r_credit_all(pc); break; }
            if (room < need) break;           /* Plaintext <= step: wait for queue space. */
            take = need;
        } else {
            take = avail < room ? avail : room;
            if (take > SMALL_STEP) take = SMALL_STEP;
            if (!take) break;
        }
        struct pbuf *tx = NULL;
        uint8_t *dbuf = scratch;
        if (take >= 256) {
            tx = pbuf_alloc(PBUF_RAW, (u16_t)take, PBUF_RAM);
            if (tx && tx->next == NULL) dbuf = tx->payload;
            else if (tx) { pbuf_free(tx); tx = NULL; }
        }
        int np = need && take >= 256 && pc->proto->rx_sg && pc->proto->rx_sg(pc->sess)
                 ? chain_pieces(pc->r_in, take) : 0;
        if (np) pc_aead_sg_begin(dbuf, take, sg_pieces, np);   /* Read by the AEAD where it is. */
        else pbuf_copy_partial(pc->r_in, dbuf, (u16_t)take, 0);
        int r = decode_step(pc, dbuf, take, room, 0, tx);
        if (np) pc_aead_sg_end();
        if (tx) pbuf_free(tx);
        if (r < 0) return -1;
        if (!r) break;
    }
    tcp_output(pc->c);
    if (!pc->r_len && !pc->big && pc->r_eof && !pc->fin_c) { tcp_shutdown(pc->c, 0, 1); pc->fin_c = 1; }
    return 0;
}

/* While an AEAD engine encodes / decodes a step: send what the previous steps queued on the
 * output of the direction being pumped (pumps run outside lwIP's input processing, except from
 * remote_connected(): tcp_output() then skips the pcb being processed). */
static struct tcp_pcb *busy_out;
static void pend(pconn_t *pc);
int ethdma_stage(int budget, int (*ok)(struct tcp_pcb *pcb));
__attribute__((weak)) int ethdma_stage(int budget, int (*ok)(struct tcp_pcb *pcb)) {
    (void)budget; (void)ok; return -1;
}

/* Pumps from proxy_poll() (not from lwIP callbacks or timers: lwIP is then between its own
 * operations) let lwIP process received segments in their crypto waits, those that cannot change
 * what the pump relies on: plain ACK / data segments (no SYN, FIN, RST: no pcb freed, no err
 * callback) of relaying connections, in states where an ACK does not close the pcb. Their
 * callbacks only queue data, adjust windows and pend connections. */
static int hook_input;
static err_t remote_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err);
static err_t client_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err);
static int hook_ok(struct tcp_pcb *pcb) {
    if (pcb->state != ESTABLISHED && pcb->state != FIN_WAIT_1 && pcb->state != FIN_WAIT_2 &&
        pcb->state != CLOSE_WAIT) return 0;
    if (pcb->recv != remote_recv && pcb->recv != client_recv) return 0;
    pconn_t *pc = pcb->callback_arg;
    return pc && pc->state == S_RELAY && !pc->kill;
}

static pconn_t *busy_pc;
static uint32_t busy_out_cycles;        /* (Statistics: output in crypto waits.) */
static int aead_busy(int first) {
    if (first && busy_pc) {             /* The window the previous steps freed: the peers can send */
        wnd_flush_low(busy_pc->r, &busy_pc->r_wnd); /* more while this step is decoded / encoded. */
        wnd_flush_low(busy_pc->c, &busy_pc->c_wnd);
    }
    if (first && busy_out && busy_out->unsent) {
        uint32_t t0 = (uint32_t)i9_cycles();
        tcp_output(busy_out);
        busy_out_cycles += (uint32_t)i9_cycles() - t0;
        return 1;
    }
    int in = hook_input;                /* (Not again from within.) */
    hook_input = 0;
    int r = ethdma_stage(4, in ? hook_ok : NULL);
    hook_input = in;
    return r >= 0;
}

/* A pump's time limit (input processed in its crypto waits can keep it going): the rest goes to
 * the next pass of the main loop. */
#define PUMP_CYCLES (CONFIG_CLOCK_FREQUENCY / 1000)
static uint32_t pump_t0;
static int pump_over(pconn_t *pc) {
    if ((uint32_t)i9_cycles() - pump_t0 < PUMP_CYCLES) return 0;
    pend(pc);
    return 1;
}

static int pump(pconn_t *pc) {
    if (pc->state != S_RELAY || pc->kill) return 0;
    pc->last = i9_now_ms();
    pump_t0 = (uint32_t)i9_cycles();
    busy_pc = pc;
    int rc = 0;
    busy_out = pc->r;
    if (pump_up(pc) < 0) rc = -1;
    else {
        busy_out = pc->c;
        if (pump_down(pc) < 0) rc = -1;
        else if (pc->proto && (pc->c_len || (pc->proto->tx_want && pc->proto->tx_want(pc->sess)))) {
            /* A reply may have unblocked it (or made protocol bytes to send, e.g. a TLS flight). */
            busy_out = pc->r;
            if (pump_up(pc) < 0) rc = -1;
        }
    }
    busy_out = NULL; busy_pc = NULL;
    wnd_flush(pc->c, &pc->c_wnd);
    wnd_flush(pc->r, &pc->r_wnd);
    if (rc < 0) { n_codec++; return -1; }
    if (pc->fin_r && pc->fin_c) conn_kill(pc, 0);              /* Both directions done. */
    if (i9_rx_pressure()) { compact(&pc->c_in, &pc->c_tail); compact(&pc->r_in, &pc->r_tail); }
    return 0;
}

/* New input or send room: the connection is pumped once per main-loop pass (proxy_poll), after
 * the frames of both MACs received in that pass are processed, rather than per received segment.
 * When the CPU is the bottleneck, frames queue up and one pump then encodes a batch of segments as
 * one protocol chunk: else each ~1460-byte segment became a chunk of 1460 + 34 bytes (SS), sent as
 * a full segment and a 34-byte one, doubling the frames (and the peer's ACKs) on the other side. */
static pconn_t *pend_head;
static void pend(pconn_t *pc) {
    if (!pc->pend) { pc->pend = 1; pc->pend_next = pend_head; pend_head = pc; }
}

/* Time per main-loop pass for the proxy's pumps and teardowns: when a thousand connections open or
 * close at once, the rest waits for the next pass (first in line) instead of the whole loop. */
#ifndef PROXY_PASS_US
#define PROXY_PASS_US 2000
#endif
#define PASS_CYCLES ((uint32_t)PROXY_PASS_US * (CONFIG_CLOCK_FREQUENCY / 1000000))
static uint32_t pass_t0;
static uint32_t n_pass_cut;             /* (Statistics: passes that left work for the next one.) */
static int pass_over(void) { return (uint32_t)i9_cycles() - pass_t0 > PASS_CYCLES; }

/* (Statistics: the longest of each part of a pass since the last print, in cycles.) */
enum { PP_FLUSH, PP_PUMP, PP_MISC, PP_SCAN, PP_KILL, PP_SNIFF, PP_REAP, PP_N };
static uint32_t pp_max[PP_N];
static inline void pp_note(int i, uint32_t t0) {
    uint32_t d = (uint32_t)i9_cycles() - t0;
    if (d > pp_max[i]) pp_max[i] = d;
}

static void pend_flush(void) {
    pconn_t *list = pend_head;          /* (Those pended meanwhile: next pass.) */
    pend_head = NULL;
    hook_input = 1;
    while (list) {
        if (pass_over()) {              /* The rest: next pass, before those pended meanwhile. */
            pconn_t *t = list;
            while (t->pend_next) t = t->pend_next;
            t->pend_next = pend_head; pend_head = list;
            n_pass_cut++;
            break;
        }
        pconn_t *pc = list;
        list = pc->pend_next;
        pc->pend = 0;
        uint32_t t0 = (uint32_t)i9_cycles();
        if (pc->state != S_DEAD && pump(pc) < 0) conn_kill(pc, 1);
        pp_note(PP_PUMP, t0);
    }
    hook_input = 0;
}

/* Large segments for a connection with the full Ethernet MSS (the driver cuts them at TCP_MSS);
 * cwnd in units of the new MSS (else smaller than one segment: nothing could be sent). */
static void gso_enable(struct tcp_pcb *pcb, int set_cwnd) {
#ifdef GSO_MSS
    if (pcb->mss != TCP_MSS || ip4_addr_isloopback(ip_2_ip4(&pcb->remote_ip))) return;
    pcb->mss = GSO_MSS;
    if (set_cwnd) pcb->cwnd = (tcpwnd_size_t)LWIP_MIN(4U * GSO_MSS, LWIP_MAX(2U * GSO_MSS, 4380U));
#else
    (void)pcb; (void)set_cwnd;
#endif
}

/* Window / send buffer tuning of the remote side (the long-RTT one): a fixed 64 KB window or
 * 93 KB send buffer caps a transfer at that much per RTT (10 Mbit/s at 50 ms). Every RTT (measured
 * on the handshake), when most of the receive window came in while little of it was left waiting
 * for the client side, the window (not the proxy, not the client) limits the transfer: it doubles;
 * likewise the send buffer when most of it was acknowledged in the RTT while the client had more
 * to send. Bounded per connection (WND_MAX, SBUF_MAX) and in total (.._BUDGET), only while the heap has
 * room; back to the defaults after WND_IDLE_MS idle. */
static uint32_t grow_by(uint32_t cur, uint32_t max, uint32_t extra, uint32_t budget) {
    uint32_t g = cur;
    if (cur + g > max) g = max > cur ? max - cur : 0;
    if (extra + g > budget) g = budget > extra ? budget - extra : 0;
    return g & ~0xfffu;
}

/* Received data that fits now: in the RX buffers the WAN MAC lends before it copies (netif_ethdma.c:
 * half of 1024, a frame each), and in the heap above what is kept free. */
static uint32_t rx_room(void) {
    size_t h = heap_free();
    return RX_LENT + (h > RX_OOO_RESERVE ? (uint32_t)(h - RX_OOO_RESERVE) / 10 * 9 : 0);
}

/* The receive window's limit: for the RTT measured as the connection was made. */
static uint32_t wnd_cap(const pconn_t *pc) {
    uint32_t us = pc->rtt / (CONFIG_CLOCK_FREQUENCY / 1000000);
    return us >= WND_MAX / WND_PER_US ? WND_MAX : LWIP_MAX(us * WND_PER_US, WND_LOW);
}

static err_t remote_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err);
/* (lwip-patches/0018, from tcp_receive().) */
int i9_rx_refuse(struct tcp_pcb *pcb, int out_of_order) {
    size_t h = heap_free();
    if (h >= RX_OOO_RESERVE || pcb->rcv_wnd_max <= TCP_WND) return 0;   /* (Not grown: holds little.) */
    if (out_of_order) return h < RX_RESERVE || pcb->rcv_wnd_max > WND_SMALL;
    if (h >= RX_RESERVE || pcb->recv != remote_recv) return 0;
    const pconn_t *pc = pcb->callback_arg;
    return pc && pc->r_len >= TCP_WND;
}

static void wnd_tune(pconn_t *pc, uint32_t in, uint32_t acked, uint32_t backlog) {
    if (pc->state != S_RELAY || !pc->r) return;
    pc->ep_in += in; pc->ep_acked += acked;
    uint32_t now = (uint32_t)i9_cycles();
    if (now - pc->ep_t0 < pc->rtt) return;
    /* (backlog: what waited on our side before the data just received: a GRO run is ~46 KB.) */
    if (pc->ep_in >= pc->r_wmax / 2 && backlog <= pc->r_wmax / 4 && (pc->r->flags & TF_WND_SCALE)) {
        uint32_t room = rx_room();
        uint32_t g = grow_by(pc->r_wmax, LWIP_MIN(WND_MAX_NOW(pc), room), wnd_extra, LWIP_MIN(WND_BUDGET_NOW, 2 * room));
        if (g && heap_free() >= LWIP_MIN((size_t)RX_OOO_RESERVE, ADMIT_RESERVE + 2 * (size_t)g)) {
            pc->r_wmax += g; pc->r->rcv_wnd_max += g;
            pc->r_wnd += g;                              /* Opened at the end of the pump. */
            wnd_extra += g; n_wnd_grow++;
        }
    }
    uint32_t sbuf = TCP_SND_BUF + pc->s_extra;
    if ((pc->ep_acked >= sbuf / 2 || pc->ep_sfull) && pc->c_len >= TCP_MSS) {
        uint32_t g = grow_by(sbuf, SBUF_MAX, sbuf_extra, SBUF_BUDGET);
        if (g && heap_free() >= ADMIT_RESERVE + 2 * (size_t)g) {
            pc->s_extra += g; pc->r->snd_buf += g; sbuf_extra += g; n_sbuf_grow++;
            tcp_cc_more(pc->r);
        }
    }
    pc->ep_in = pc->ep_acked = 0; pc->ep_sfull = 0; pc->ep_t0 = now;
}

/* Idle: the grown window / send buffer go back to the budget. */
static void wnd_idle(pconn_t *pc) {
    struct tcp_pcb *r = pc->r;
    /* Only the limit comes down: rcv_wnd is not cut, the right edge already announced stays (TCP
     * must not move it back: the server may send up to it, and segments queued out of order up to
     * it no longer fit once a hole is filled: lwIP's "ooseq tcplen > rcv_wnd" assertion, watchdog
     * resets on the board, 12-16). The window comes down as data arrives: tcp_recved() no longer
     * gives back more than rcv_wnd_max, nor takes away (lwip-patches/0016). */
    if (r && pc->r_wmax > TCP_WND) {
        n_wnd_back++; n_wnd_back_ooseq += r->ooseq != NULL;
        wnd_extra -= pc->r_wmax - TCP_WND;
        pc->r_wmax = TCP_WND; r->rcv_wnd_max = TCP_WND;
    }
    if (r && pc->s_extra && !r->unsent && !r->unacked && r->snd_buf >= pc->s_extra) {
        r->snd_buf -= pc->s_extra;
        sbuf_extra -= pc->s_extra; pc->s_extra = 0;
    }
}

/* Remote side ---------------------------------------------------------------------------------- */

static err_t remote_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    pconn_t *pc = arg;
    (void)err;
    if (!pc || pc->kill) { if (p) { tcp_recved(pcb, p->tot_len); pbuf_free(p); } return ERR_OK; }
    if (!p) pc->r_eof = 1;
    else {
        uint32_t n = p->tot_len, backlog = pc->r_len;
        R_ADD(pc, p);
        wnd_tune(pc, n, 0, backlog);
    }
    pend(pc);
    return ERR_OK;
}

static err_t sent_cb(void *arg, struct tcp_pcb *pcb, u16_t len) {
    pconn_t *pc = arg;
    if (!pc) return ERR_OK;
    if (pcb == pc->r) wnd_tune(pc, 0, len, pc->r_len);
    pend(pc);
    return ERR_OK;
}

static void remote_err(void *arg, err_t err) {
    pconn_t *pc = arg;
    if (!pc) return;
    pc->r = NULL;                       /* Already freed by lwIP. */
    if (pc->state == S_RELAY) n_err_r[err_class(err)]++;
    if (pc->state == S_CONNECT) {
        n_failed++;
        printf("proxy: connect %s:%u failed (%d)\n", ip4addr_ntoa(&pc->odst), pc->oport, err);
        if (pc->target >= 0) probe_kick();         /* (Its server: a url-test / fallback may switch.) */
    }
    conn_kill(pc, 1);
}

static err_t remote_connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    pconn_t *pc = arg;
    (void)pcb;
    if (!pc || pc->kill) return ERR_OK;
    if (err != ERR_OK) { conn_kill(pc, 1); return ERR_OK; }
    gso_enable(pcb, 1);                  /* (lwIP set cwnd from the MSS before this callback.) */
    uint32_t now = (uint32_t)i9_cycles();
    pc->rtt = now - pc->ep_t0 > RTT_MIN ? now - pc->ep_t0 : RTT_MIN;    /* (ep_t0: SYN sent.) */
    pc->ep_t0 = now;
    pc->r_wmax = TCP_WND;
    pc->state = S_RELAY;
    if (pump(pc) < 0) conn_kill(pc, 1);
    return ERR_OK;
}

static void start_remote(pconn_t *pc) {
    ip_addr_t to;
    u16_t port;
    /* Rules see the sniffed name, else the one the DNS relay resolved to this address (the
     * proxy is then still given the address: the client may have meant another name). */
    const char *name = pc->host[0] ? pc->host : i9_dns_name(pc->odst.addr);
    pc_config_t *cfg = pc->gen->cfg;
    int chained = 0;
    if (pc->via) pc->target = (int8_t)pc_target_outbound(cfg, pc->via - 1);
    else {
        uint32_t cip = pc->c ? ip_2_ip4(&pc->c->remote_ip)->addr : 0;
        pc_match_t mt = {name, lwip_ntohl(pc->odst.addr), lwip_ntohl(cip), pc->oport, 0,
                         cip && cfg->n_srcmac ? i9_lan_mac(cip) : NULL};
        pc->target = (int8_t)pc_route(cfg, &mt, NULL);
    }
    if (pc->target == PC_TARGET_REJECT) { n_rejected++; conn_kill(pc, 1); return; }
    if (pc->target >= 0) {
        pc_outbound_t *ob = &cfg->outbounds[pc->target];
        pc_target_t dst;
        chained = ob->dialer && !pc->via;          /* (A hop's outbound is never chained: pc_config.) */
        if (!chained && !pc->gen->ob_ok[pc->target]) { n_failed++; printf("proxy: outbound %s unresolved\n", ob->name); conn_kill(pc, 1); return; }
        memset(&dst, 0, sizeof(dst));
        if (pc->host[0]) { dst.atyp = PC_ATYP_DOMAIN; dst.alen = (uint8_t)strlen(pc->host); memcpy(dst.addr, pc->host, dst.alen); }
        else { dst.atyp = PC_ATYP_IPV4; dst.alen = 4; memcpy(dst.addr, &pc->odst.addr, 4); }
        dst.port = pc->oport;
        pc->proto = ob->proto;
        pc->sess = pc_alloc(pc->proto->sess_size);
        if (!pc->sess || pc->proto->init(pc->sess, ob, &dst) < 0) {
            static uint32_t last_msg;
            n_failed++;
            if (i9_now_ms() - last_msg > 5000) {
                last_msg = i9_now_ms();
                printf("proxy: %s: cannot start a %s session%s\n", ob->name, ob->proto->type,
                       pc->sess && !pc_time() ? " (clock not set yet: waiting for NTP)" : "");
            }
            conn_kill(pc, 1); return;
        }
        if (chained) { IP_ADDR4(&to, 127, 0, 0, 1); port = CHAIN_PORT; }
        else { to = pc->gen->ob_ip[pc->target]; port = ob->port; }
    } else {
        ip_addr_copy_from_ip4(to, pc->odst);
        port = pc->oport;
    }
    pc->r = tcp_new();
    if (!pc->r) { n_failed++; conn_kill(pc, 1); return; }
    tcp_arg(pc->r, pc);
    tcp_recv(pc->r, remote_recv);
    tcp_sent(pc->r, sent_cb);
    tcp_err(pc->r, remote_err);
    tcp_nagle_disable(pc->r);
    if (!chained) tcp_cc_set(pc->r, REMOTE_CC_NOW);          /* (Not over the loopback.) */
    pc->state = S_CONNECT;
    pc->ep_t0 = (uint32_t)i9_cycles();
    err_t ce = tcp_connect(pc->r, &to, port, remote_connected);
    if (ce != ERR_OK) { n_failed++; printf("proxy: tcp_connect error %d\n", ce); conn_kill(pc, 1); return; }
    if (chained) {                       /* The hop accepted on the loopback finds it by this port. */
        int i = 0;
        while (i < CHAIN_PENDING && chain_wait[i].pc) i++;
        if (i == CHAIN_PENDING) { n_failed++; conn_kill(pc, 1); return; }
        chain_wait[i].port = pc->r->local_port; chain_wait[i].pc = pc;
    }
}

/* Client side ---------------------------------------------------------------------------------- */

static void try_sniff(pconn_t *pc, int deadline_passed) {
    static uint8_t sb[SNIFF_MAX];
    int r = 0;
    if (pc->c_len) {
        u16_t n = pbuf_copy_partial(pc->c_in, sb, SNIFF_MAX, 0);
        r = pc_sniff_host(sb, n, pc->host, sizeof(pc->host));
        if (r == -1 && n < SNIFF_MAX && !deadline_passed && !pc->c_eof) return;
    } else if (!deadline_passed) return;
    if (r != 1) pc->host[0] = 0;
    start_remote(pc);
}

static err_t client_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    pconn_t *pc = arg;
    (void)err;
    if (!pc || pc->kill) { if (p) { tcp_recved(pcb, p->tot_len); pbuf_free(p); } return ERR_OK; }
    if (!p) pc->c_eof = 1;
    else C_ADD(pc, p);
    if (pc->state == S_SNIFF) try_sniff(pc, 0);
    else pend(pc);
    return ERR_OK;
}

static void client_err(void *arg, err_t err) {
    pconn_t *pc = arg;
    if (!pc) return;
    if (err != ERR_RST && err != ERR_CLSD && err != ERR_ABRT)
        printf("proxy: client %s:%u error %d (state %d)\n", ip4addr_ntoa(&pc->odst), pc->oport, err, pc->state);
    if (pc->state == S_RELAY) n_err_c[err_class(err)]++;
    pc->c = NULL;
    conn_kill(pc, 1);
}

/* At the limit: replace the connection idle the longest (if idle long enough). It is torn down
 * by proxy_poll() (not from inside this lwIP callback). */
static int evict_idle(void) {
    pconn_t *best = NULL;
    uint32_t now = i9_now_ms();
    for (pconn_t *pc = conns; pc; pc = pc->next)
        if (pc->state == S_RELAY && !pc->kill && (int32_t)(now - pc->last) > EVICT_IDLE_MS &&
            (!best || (int32_t)(pc->last - best->last) < 0)) best = pc;
    if (!best) return 0;
    conn_kill(best, 1);
    n_evicted++;
    return 1;
}

static err_t client_accept(void *arg, struct tcp_pcb *npcb, err_t err) {
    (void)arg;
    if (err != ERR_OK || !npcb) return ERR_VAL;
    if ((n_active - kill_pending >= MAX_CONNS || heap_free() < ADMIT_RESERVE) &&
        !evict_idle() && !udp_proxy_evict(1)) { n_rejected++; tcp_abort(npcb); return ERR_ABRT; }
    pconn_t *pc = pc_alloc(sizeof(*pc));
    if (!pc) { n_failed++; tcp_abort(npcb); return ERR_ABRT; }
    memset(pc, 0, sizeof(*pc));
    pc->c = npcb;
    pc->r_wmax = TCP_WND;
    gso_enable(npcb, 0);                 /* (lwIP sets cwnd from the MSS after this callback.) */
    ip4_addr_copy(pc->odst, *ip_2_ip4(&npcb->local_ip));    /* Original destination. */
    pc->oport = npcb->local_port;
    pc->state = S_SNIFF;
    pc->deadline = i9_now_ms() + SNIFF_MS;
    pc->last = i9_now_ms();
#ifdef I9_PROFILE
    if (!n_active) i9_prof_mark();
#endif
    pc->t0 = (uint32_t)i9_cycles();
    pc->gen = cfg_current();
    cfg_hold(pc->gen);
    pc->next = conns; conns = pc;
    n_active++; n_total++;
    if (n_active > peak_active) peak_active = n_active;
    tcp_arg(npcb, pc);
    tcp_recv(npcb, client_recv);
    tcp_sent(npcb, sent_cb);
    tcp_err(npcb, client_err);
    tcp_nagle_disable(npcb);
    return ERR_OK;
}

/* A chain hop: the connection of a chained outbound, relayed through its dialer-proxy target to
 * the chained proxy's server. (Configuration generation of the connection it carries.) */
static err_t chain_accept(void *arg, struct tcp_pcb *npcb, err_t err) {
    (void)arg;
    if (err != ERR_OK || !npcb) return ERR_VAL;
    pconn_t *in = NULL;
    for (int i = 0; i < CHAIN_PENDING; i++)
        if (chain_wait[i].pc && chain_wait[i].port == npcb->remote_port) { in = chain_wait[i].pc; chain_wait[i].pc = NULL; break; }
    pconn_t *pc = in && !in->kill && in->target >= 0 ? pc_alloc(sizeof(*pc)) : NULL;
    if (!pc) { n_failed++; tcp_abort(npcb); return ERR_ABRT; }
    const pc_outbound_t *ob = &in->gen->cfg->outbounds[in->target];
    memset(pc, 0, sizeof(*pc));
    pc->c = npcb;
    pc->r_wmax = TCP_WND;
    pc->via = ob->dialer;
    if (!ip4addr_aton(ob->server, &pc->odst)) {                    /* (A name: resolved by the proxy.) */
        strncpy(pc->host, ob->server, sizeof(pc->host) - 1);
        ip4_addr_set_zero(&pc->odst);
    }
    pc->oport = ob->port;
    pc->state = S_SNIFF;
    pc->last = i9_now_ms();
    pc->t0 = (uint32_t)i9_cycles();
    pc->gen = in->gen;
    cfg_hold(pc->gen);
    pc->next = conns; conns = pc;
    n_active++; n_total++; n_chained++;
    tcp_arg(npcb, pc);
    tcp_recv(npcb, client_recv);
    tcp_sent(npcb, sent_cb);
    tcp_err(npcb, client_err);
    tcp_nagle_disable(npcb);
    start_remote(pc);
    return ERR_OK;
}

/* Setup / polling ------------------------------------------------------------------------------ */

int proxy_start(struct netif *lan, struct netif *wan) {
    lan_if = lan; wan_if = wan;
    redir_port = cfg_current()->cfg->redir_port;
    struct tcp_pcb *l = tcp_new();
    if (!l || tcp_bind(l, IP_ADDR_ANY, redir_port) != ERR_OK) return -1;
    l = tcp_listen_with_backlog(l, 64);
    if (!l) return -1;
    tcp_accept(l, client_accept);
    pc_aead_busy_hook = aead_busy;
    catchall = (struct tcp_pcb_listen *)l;
    struct tcp_pcb *cl = tcp_new();
    ip_addr_t lo;
    IP_ADDR4(&lo, 127, 0, 0, 1);
    if (!cl || tcp_bind(cl, &lo, CHAIN_PORT) != ERR_OK || !(cl = tcp_listen_with_backlog(cl, 16))) return -1;
    tcp_accept(cl, chain_accept);
    if (udp_proxy_start(lan, wan) < 0) printf("proxy: no UDP\n");
    return 0;
}

/* Close every connection (control API: new rules for everything). */
void proxy_close_all(void) {
    for (pconn_t *pc = conns; pc; pc = pc->next) conn_kill(pc, 1);
    tcp_nat_flush();
}

/* JSON list of the connections (control API). */
size_t proxy_conns_json(char *out, size_t cap, uint64_t *up, uint64_t *down) {
    size_t n = 0;
    *up = bytes_up; *down = bytes_down;
    for (pconn_t *pc = conns; pc && n + 400 < cap; pc = pc->next) {
        if (pc->state == S_DEAD || pc->state == S_SNIFF) continue;
        char dst[16];
        strcpy(dst, ip4addr_ntoa(&pc->odst));
        n += (size_t)snprintf(out + n, cap - n,
            "%s{\"id\":\"%lx\",\"metadata\":{\"network\":\"tcp\",\"type\":\"Redir\",\"host\":\"%s\","
            "\"destinationIP\":\"%s\",\"destinationPort\":\"%u\",\"sourceIP\":\"%s\"},"
            "\"upload\":%lu,\"download\":%lu,\"chains\":[\"%s\"],\"rule\":\"\",\"start\":\"\"}",
            n ? "," : "", (unsigned long)(uintptr_t)pc, pc->host, dst, pc->oport,
            pc->c ? ip4addr_ntoa(ip_2_ip4(&pc->c->remote_ip)) : "",
            (unsigned long)pc->nup, (unsigned long)pc->ndown,
            pc->target >= 0 ? pc->gen->cfg->outbounds[pc->target].name : (pc->target == PC_TARGET_REJECT ? "REJECT" : "DIRECT"));
    }
    return n;
}

int proxy_close_one(const char *id) {
    for (pconn_t *pc = conns; pc; pc = pc->next) {
        char b[16];
        snprintf(b, sizeof(b), "%lx", (unsigned long)(uintptr_t)pc);
        if (!strcmp(b, id)) { conn_kill(pc, 1); return 0; }
    }
    return -1;
}

void proxy_poll(void) {
    static uint32_t last_resolve, last_period;
    pass_t0 = (uint32_t)i9_cycles();
    netif_poll_all();                   /* Segments on the loopback (chain hops). */
    /* First the connections with events of this pass: their pumps set pc->last, so `now` is read
     * after them (else pc->last could be later than now: an unsigned "idle for ages"). */
    pend_flush();
    pp_note(PP_FLUSH, pass_t0);
    uint32_t t1 = (uint32_t)i9_cycles();
    uint32_t now = i9_now_ms();
    int wan_ready = netif_is_up(wan_if) && !ip4_addr_isany_val(*netif_ip4_addr(wan_if));
    if (wan_ready && now - last_resolve > 5000) {
        last_resolve = now;
        cfg_resolve_servers();
    }
    probe_poll(wan_ready);
    /* Every loop: tear down flagged connections. Every PERIOD_MS: deadlines, idle timeouts and a
     * retry of connections paused with data pending (no event of their own may come). */
    udp_proxy_poll();
    tcp_nat_poll();
    pp_note(PP_MISC, t1);
    int periodic = now - last_period >= PERIOD_MS;
    if (!periodic && !kill_pending) return;
    if (periodic) last_period = now;
    /* (Teardowns past the pass's time: the next pass; pumps: pended, done within the next one's.) */
    int cut = 0;
    uint32_t t2 = (uint32_t)i9_cycles(), t;
    for (pconn_t *pc = conns; pc; pc = pc->next) {
        if (pc->kill) {
            if (!pass_over()) { t = (uint32_t)i9_cycles(); conn_kill_now(pc); pp_note(PP_KILL, t); } else cut = 1;
            continue;
        }
        if (!periodic) continue;
        if (pc->state == S_SNIFF && (int32_t)(now - pc->deadline) >= 0) {
            t = (uint32_t)i9_cycles(); try_sniff(pc, 1); pp_note(PP_SNIFF, t);
        } else if (pc->state == S_RELAY && (int32_t)(now - pc->last) > IDLE_MS) { n_idle++; conn_kill(pc, 1); }
        else if (pc->state == S_RELAY && (pc->r_wmax > TCP_WND || pc->s_extra) &&
                 (int32_t)(now - pc->last) > WND_IDLE_MS) wnd_idle(pc);
        else if (pc->state == S_RELAY && (pc->c_len || pc->r_len || pc->big || (pc->c_eof && !pc->fin_r)))
            pend(pc);
        if (pc->kill) {
            if (!pass_over()) { t = (uint32_t)i9_cycles(); conn_kill_now(pc); pp_note(PP_KILL, t); } else cut = 1;
        }
    }
    pp_note(PP_SCAN, t2);
    n_pass_cut += (uint32_t)cut;
    t = (uint32_t)i9_cycles();
    conn_reap();
    pp_note(PP_REAP, t);
}

/* For the status LED: proxied connections open, and payload bytes moved so far (wrapping). */
uint32_t proxy_activity(uint32_t *bytes) { *bytes = (uint32_t)(bytes_up + bytes_down); return n_active; }

void proxy_stats(void) {
    printf("proxy: %lu active (peak %lu), %lu total, %lu rejected, %lu evicted, %lu failed, %lu paused, "
        "up %lu KB, down %lu KB, heap %lu KB free, passes over time %lu\n",
        (unsigned long)n_active, (unsigned long)peak_active, (unsigned long)n_total,
        (unsigned long)n_rejected, (unsigned long)n_evicted, (unsigned long)n_failed,
        (unsigned long)n_paused, (unsigned long)(bytes_up >> 10), (unsigned long)(bytes_down >> 10),
        (unsigned long)(heap_free() >> 10), (unsigned long)n_pass_cut);
#define PP_US(i) (unsigned long)(pp_max[i] / (CONFIG_CLOCK_FREQUENCY / 1000000))
    printf("proxy pass, longest part: pumps %lu us (one %lu), lookups/probes/udp/nat %lu us, scan %lu us "
           "(one teardown %lu, one sniff deadline %lu), reap %lu us\n", PP_US(PP_FLUSH), PP_US(PP_PUMP),
           PP_US(PP_MISC), PP_US(PP_SCAN), PP_US(PP_KILL), PP_US(PP_SNIFF), PP_US(PP_REAP));
#undef PP_US
    memset(pp_max, 0, sizeof(pp_max));
    { extern uint32_t ethdma_stage_cycles __attribute__((weak));
      extern uint32_t ethdma_vain_empty __attribute__((weak)), ethdma_vain_held __attribute__((weak));
      printf("proxy crypto: %lu engine waits, %lu kcycles, %lu kcycles of them taking frames, "
             "%lu sending, polling in vain %lu (nothing received) + %lu (input held back)\n",
          (unsigned long)pc_aead_waits, (unsigned long)(pc_aead_wait_cycles / 1000),
          (unsigned long)(&ethdma_stage_cycles ? ethdma_stage_cycles / 1000 : 0),
          (unsigned long)(busy_out_cycles / 1000),
          (unsigned long)(&ethdma_vain_empty ? ethdma_vain_empty / 1000 : 0),
          (unsigned long)(&ethdma_vain_held ? ethdma_vain_held / 1000 : 0)); }
#ifdef CSR_AEAD_ST_BUSY_ADDR
    printf("aead engine: busy %lu kcycles; word loop waiting for input %lu, keystream %lu, output %lu; "
           "Poly1305 %lu; draining %lu\n",
        (unsigned long)(aead_st_busy_read() / 1000), (unsigned long)(aead_st_in_read() / 1000),
        (unsigned long)(aead_st_ks_read() / 1000), (unsigned long)(aead_st_out_read() / 1000),
        (unsigned long)(aead_st_mac_read() / 1000), (unsigned long)(aead_st_drain_read() / 1000));
#endif
    printf("proxy windows: %lu receive window and %lu send buffer increases, %lu + %lu KB above the defaults now; "
        "%lu windows taken back idle (%lu with segments out of order); %lu segments refused (memory)\n",
        (unsigned long)n_wnd_grow, (unsigned long)n_sbuf_grow, (unsigned long)(wnd_extra >> 10), (unsigned long)(sbuf_extra >> 10),
        (unsigned long)n_wnd_back, (unsigned long)n_wnd_back_ooseq, (unsigned long)tcp_stat_rx_refused);
    printf("proxy ends: client rst %lu abort %lu other %lu, remote rst %lu abort %lu other %lu, codec %lu, idle %lu\n",
        (unsigned long)n_err_c[0], (unsigned long)n_err_c[1], (unsigned long)n_err_c[2],
        (unsigned long)n_err_r[0], (unsigned long)n_err_r[1], (unsigned long)n_err_r[2],
        (unsigned long)n_codec, (unsigned long)n_idle);
#if LWIP_TCP_SACK_RECOVERY
    printf("tcp losses: %lu fast retransmits, %lu SACK holes resent, %lu retransmission time-outs, "
        "%lu tail loss probes, %lu put off (segment held by the driver), %lu resent pieces lost again; received %lu segments "
        "out of order, %lu duplicates, %lu outside the window; out-of-order queue: %lu segments queued at "
        "its end directly, %lu walks, %lu steps; %lu bulk senders (cc %d), %lu paced waits\n",
        (unsigned long)tcp_stat_fast, (unsigned long)tcp_stat_holes, (unsigned long)tcp_stat_rto,
        (unsigned long)TLP_COUNT, (unsigned long)tcp_stat_busy, (unsigned long)tcp_stat_lost,
        (unsigned long)tcp_stat_rx_ooo, (unsigned long)tcp_stat_rx_dup, (unsigned long)tcp_stat_rx_oow, (unsigned long)tcp_stat_oo_fast,
        (unsigned long)tcp_stat_oo_walks, (unsigned long)tcp_stat_oo_steps,
        (unsigned long)tcp_stat_cc, REMOTE_CC, (unsigned long)tcp_stat_paced);
#endif
#ifndef PC_NO_VLESS
    if (pc_vless_direct[0] | pc_vless_direct[1])
        printf("vless vision: %lu connections went direct (raw) upstream, %lu downstream\n",
            (unsigned long)pc_vless_direct[0], (unsigned long)pc_vless_direct[1]);
#endif
    udp_proxy_stats();
    tcp_nat_stats();
    probe_stats();
}
