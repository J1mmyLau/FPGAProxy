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
#include "lwip/prot/udp.h"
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

enum { S_SNIFF, S_CONNECT, S_RELAY, S_DEAD };

typedef struct pconn {
    struct pconn    *next;
    struct tcp_pcb  *c, *r;          /* Client (LAN) side, remote side. */
    const pc_proto_t *proto;
    void            *sess;
    cfg_gen_t       *gen;            /* Configuration the connection was routed with (held). */
    struct pbuf     *c_in;           /* From client, not yet forwarded. */
    struct pbuf     *r_in;           /* From remote, not yet decoded/forwarded. */
    uint8_t         *big;            /* Large protocol step being gathered / its plaintext. */
    uint32_t         big_have, big_off, big_len;
    uint32_t         r_credit;       /* Bytes at the front of r_in already given back to the window. */
    uint32_t         deadline, last;
    uint32_t         t0, nup, ndown; /* Perf: start cycle (low 32 bits), bytes per direction. */
    ip4_addr_t       odst;
    u16_t            oport;
    int8_t           target;
    uint8_t          state, c_eof, r_eof, fin_r, fin_c;
    uint8_t          kill;           /* 1: close, 2: abort (done from proxy_poll). */
    uint8_t          pend;           /* On the pending list (pump at the end of the pass). */
    struct pconn    *pend_next;
    char             host[96];
} pconn_t;

static uint16_t redir_port;
static struct netif *lan_if, *wan_if;
static struct tcp_pcb_listen *catchall;
static pconn_t *conns;
static uint32_t n_active, n_total, n_rejected, n_failed, n_evicted, n_paused, peak_active;
/* Why established connections ended abnormally: lwIP error callbacks (client / remote side: RST
 * received, aborted by lwIP: retransmissions exhausted, out of memory), codec errors, idle. */
static uint32_t n_err_c[3], n_err_r[3], n_codec, n_idle;
static inline int err_class(err_t e) { return e == ERR_RST ? 0 : e == ERR_ABRT ? 1 : 2; }
static uint32_t kill_pending;
static uint64_t bytes_up, bytes_down;

/* Shared buffers. enc sits 2 bytes past a word boundary: a protocol chunk's payload after a 2-byte
 * length (+ 16-byte tag, + 32-byte salt for the first one) is then 4-byte aligned, as the crypto
 * DMA requires (else it bounces). The scratch buffer holds one decoded step. */
static uint32_t enc_words[ENC_BUF / 4 + 64], tmp_words[ENC_BUF / 4];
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

/* Copy a chain out of the MAC's DMA buffers into one heap pbuf (when RX buffers run low). */
static struct pbuf *compact(struct pbuf *p) {
    if (!p || !(p->flags & PBUF_FLAG_IS_CUSTOM) || heap_free() < HEAP_RESERVE / 2 + p->tot_len) return p;
    struct pbuf *q = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
    if (!q) return p;
    pbuf_free(p);
    return q;
}

/* Connection teardown ------------------------------------------------------------------------- */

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

static void conn_kill_now(pconn_t *pc) {
    int abort = pc->kill == 2;
    if (pc->state == S_DEAD) return;
    if (pc->kill) kill_pending--;
    if (pc->nup + pc->ndown >= 65536) {
        uint32_t cyc = (uint32_t)i9_cycles() - pc->t0;
        printf("perf: %s %s up %lu B down %lu B in %lu kcycles\n",
            pc->host[0] ? pc->host : ip4addr_ntoa(&pc->odst),
            pc->target >= 0 ? pc->gen->cfg->outbounds[pc->target].name : "DIRECT",
            (unsigned long)pc->nup, (unsigned long)pc->ndown, (unsigned long)(cyc / 1000));
#ifdef I9_PROFILE
        { extern volatile int i9_stats_request; i9_stats_request = 1; }
#endif
    }
    if (pc->c) { pcb_detach(pc->c); if (abort || tcp_close(pc->c) != ERR_OK) tcp_abort(pc->c); pc->c = NULL; }
    if (pc->r) { pcb_detach(pc->r); if (abort || tcp_close(pc->r) != ERR_OK) tcp_abort(pc->r); pc->r = NULL; }
    if (pc->c_in) { pbuf_free(pc->c_in); pc->c_in = NULL; }
    if (pc->r_in) { pbuf_free(pc->r_in); pc->r_in = NULL; }
    if (pc->big) { pc_free(pc->big); pc->big = NULL; }
    pc->state = S_DEAD;
}

static void conn_reap(void) {
    for (pconn_t **pp = &conns; *pp;) {
        pconn_t *pc = *pp;
        if (pc->state != S_DEAD || pc->pend) { pp = &pc->next; continue; }   /* (Pending: next reap.) */
        *pp = pc->next;
        if (pc->sess) pc_free(pc->sess);
        cfg_release(pc->gen);
        pc_free(pc);
        n_active--;
    }
}

/* Data pumps ----------------------------------------------------------------------------------- */

static void c_consume(pconn_t *pc, u16_t n) {
    pc->c_in = pbuf_free_header(pc->c_in, n);
    tcp_recved(pc->c, n);
}

/* Consume from r_in; window credit for bytes not credited in advance. */
static void r_consume(pconn_t *pc, u16_t n) {
    u16_t pre = pc->r_credit < n ? (u16_t)pc->r_credit : n;
    pc->r_credit -= pre;
    pc->r_in = pbuf_free_header(pc->r_in, n);
    if (n > pre && pc->r) tcp_recved(pc->r, (u16_t)(n - pre));
}

/* A step needs more bytes than are held: open the window for the held ones too. */
static void r_credit_all(pconn_t *pc) {
    if (!pc->r_in || !pc->r) return;
    u16_t more = (u16_t)(pc->r_in->tot_len - pc->r_credit);
    if (more) { tcp_recved(pc->r, more); pc->r_credit += more; }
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
        if (!write_out_ref(to, q, q->payload, n)) {
            if (rest) pbuf_cat(q, rest);
            return 0;
        }
        pbuf_free(q);
        if (up) {
            pc->c_in = rest;
            tcp_recved(pc->c, n);
            pc->nup += n; bytes_up += n;
        } else {
            u16_t pre = pc->r_credit < n ? (u16_t)pc->r_credit : n;
            pc->r_credit -= pre;
            pc->r_in = rest;
            if (n > pre && pc->r) tcp_recved(pc->r, (u16_t)(n - pre));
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

static int pump_up(pconn_t *pc) {
    size_t ss = pc->proto ? snap_size(pc->proto) : 0;
    for (;;) {
        if (!pc->proto) {
            if (!pc->c_in || !forward_raw(pc, pc->r, 1)) break;
            continue;
        }
        size_t room = room_of(pc->r), cap = room < ENC_BUF ? room : ENC_BUF;
        size_t m = pc->proto->tx_max(pc->sess, cap);
        if (m == PC_PASS) {
            if (!pc->c_in || !forward_raw(pc, pc->r, 1)) break;
            continue;
        }
        if (!m || !pc->c_in) {           /* Protocol bytes of its own (request header), if any. */
            if (!cap) break;
            pc_cpu_memcpy(snap, pc->sess, ss);
            size_t o = pc->proto->tx(pc->sess, NULL, 0, enc, cap);
            if (!o) break;
            if (!write_out(pc->r, enc, o)) { pc_cpu_memcpy(pc->sess, snap, ss); n_paused++; break; }
            continue;
        }
        u16_t take = (u16_t)(m < pc->c_in->tot_len ? m : pc->c_in->tot_len);
        if (take > ENC_BUF) take = ENC_BUF;
        int np = pc->proto->tx_sg && pc->proto->tx_sg(pc->sess) ? chain_pieces(pc->c_in, take) : 0;
        if (np) pc_aead_sg_begin(tmp, take, sg_pieces, np);    /* Read by the AEAD where it is. */
        else pbuf_copy_partial(pc->c_in, tmp, take, 0);
        pc_cpu_memcpy(snap, pc->sess, ss);
        /* Large chunks: encrypt into a dedicated pbuf and hand slices zero-copy to lwIP. */
        struct pbuf *tx = NULL;
        uint8_t *ebuf = enc;
        if (take >= 256) {
            size_t need_out = take + 512;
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
    if (!pc->c_in && pc->c_eof && !pc->fin_r) {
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
    if (used < 0) return -1;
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
                if (!pc->r_in) break;
                u16_t n = (u16_t)(need - pc->big_have < pc->r_in->tot_len ? need - pc->big_have : pc->r_in->tot_len);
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
        if (!pc->r_in) break;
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
        size_t avail = pc->r_in->tot_len, room = room_of(pc->c), take;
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
    if (!pc->r_in && !pc->big && pc->r_eof && !pc->fin_c) { tcp_shutdown(pc->c, 0, 1); pc->fin_c = 1; }
    return 0;
}

/* While an AEAD engine encodes / decodes a step: send what the previous steps queued on the
 * output of the direction being pumped (pumps run outside lwIP's input processing, except from
 * remote_connected(): tcp_output() then skips the pcb being processed). */
static struct tcp_pcb *busy_out;
static void aead_busy(void) { if (busy_out && busy_out->unsent) tcp_output(busy_out); }

static int pump(pconn_t *pc) {
    if (pc->state != S_RELAY || pc->kill) return 0;
    pc->last = i9_now_ms();
    int rc = 0;
    busy_out = pc->r;
    if (pump_up(pc) < 0) rc = -1;
    else {
        busy_out = pc->c;
        if (pump_down(pc) < 0) rc = -1;
        else if (pc->proto && pc->c_in) {                  /* A reply may have unblocked it. */
            busy_out = pc->r;
            if (pump_up(pc) < 0) rc = -1;
        }
    }
    busy_out = NULL;
    if (rc < 0) { n_codec++; return -1; }
    if (pc->fin_r && pc->fin_c) conn_kill(pc, 0);              /* Both directions done. */
    if (i9_rx_pressure()) { pc->c_in = compact(pc->c_in); pc->r_in = compact(pc->r_in); }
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
static void pend_flush(void) {
    while (pend_head) {
        pconn_t *pc = pend_head;
        pend_head = pc->pend_next;
        pc->pend = 0;
        if (pc->state != S_DEAD && pump(pc) < 0) conn_kill(pc, 1);
    }
}

/* Remote side ---------------------------------------------------------------------------------- */

static err_t remote_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    pconn_t *pc = arg;
    (void)err;
    if (!pc || pc->kill) { if (p) { tcp_recved(pcb, p->tot_len); pbuf_free(p); } return ERR_OK; }
    if (!p) pc->r_eof = 1;
    else if (pc->r_in) pbuf_cat(pc->r_in, p); else pc->r_in = p;
    pend(pc);
    return ERR_OK;
}

static err_t sent_cb(void *arg, struct tcp_pcb *pcb, u16_t len) {
    pconn_t *pc = arg;
    (void)pcb; (void)len;
    if (pc) pend(pc);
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
    }
    conn_kill(pc, 1);
}

static err_t remote_connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    pconn_t *pc = arg;
    (void)pcb;
    if (!pc || pc->kill) return ERR_OK;
    if (err != ERR_OK) { conn_kill(pc, 1); return ERR_OK; }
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
    pc_match_t mt = {name, lwip_ntohl(pc->odst.addr), pc->c ? lwip_ntohl(ip_2_ip4(&pc->c->remote_ip)->addr) : 0,
                     pc->oport, 0};
    pc->target = (int8_t)pc_route(cfg, &mt, NULL);
    if (pc->target == PC_TARGET_REJECT) { n_rejected++; conn_kill(pc, 1); return; }
    if (pc->target >= 0) {
        pc_outbound_t *ob = &cfg->outbounds[pc->target];
        pc_target_t dst;
        if (!pc->gen->ob_ok[pc->target]) { n_failed++; printf("proxy: outbound %s unresolved\n", ob->name); conn_kill(pc, 1); return; }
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
        to = pc->gen->ob_ip[pc->target];
        port = ob->port;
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
    pc->state = S_CONNECT;
    err_t ce = tcp_connect(pc->r, &to, port, remote_connected);
    if (ce != ERR_OK) { n_failed++; printf("proxy: tcp_connect error %d\n", ce); conn_kill(pc, 1); }
}

/* Client side ---------------------------------------------------------------------------------- */

static void try_sniff(pconn_t *pc, int deadline_passed) {
    static uint8_t sb[SNIFF_MAX];
    int r = 0;
    if (pc->c_in) {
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
    else if (pc->c_in) pbuf_cat(pc->c_in, p); else pc->c_in = p;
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
    ip4_addr_copy(pc->odst, *ip_2_ip4(&npcb->local_ip));    /* Original destination. */
    pc->oport = npcb->local_port;
    pc->state = S_SNIFF;
    pc->deadline = i9_now_ms() + SNIFF_MS;
    pc->last = i9_now_ms();
    pc->t0 = (uint32_t)i9_cycles();
    pc->gen = cfg_current();
    cfg_hold(pc->gen);
    pc->next = conns; conns = pc;
#ifdef I9_PROFILE
    if (!n_active) i9_prof_mark();
#endif
    n_active++; n_total++;
    if (n_active > peak_active) peak_active = n_active;
    tcp_arg(npcb, pc);
    tcp_recv(npcb, client_recv);
    tcp_sent(npcb, sent_cb);
    tcp_err(npcb, client_err);
    tcp_nagle_disable(npcb);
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
    /* First the connections with events of this pass: their pumps set pc->last, so `now` is read
     * after them (else pc->last could be later than now: an unsigned "idle for ages"). */
    pend_flush();
    uint32_t now = i9_now_ms();
    if (netif_is_up(wan_if) && !ip4_addr_isany_val(*netif_ip4_addr(wan_if)) && now - last_resolve > 5000) {
        last_resolve = now;
        cfg_resolve_servers();
    }
    /* Every loop: tear down flagged connections. Every PERIOD_MS: deadlines, idle timeouts and a
     * retry of connections paused with data pending (no event of their own may come). */
    udp_proxy_poll();
    tcp_nat_poll();
    int periodic = now - last_period >= PERIOD_MS;
    if (!periodic && !kill_pending) return;
    if (periodic) last_period = now;
    for (pconn_t *pc = conns; pc; pc = pc->next) {
        if (pc->kill) { conn_kill_now(pc); continue; }
        if (!periodic) continue;
        if (pc->state == S_SNIFF && (int32_t)(now - pc->deadline) >= 0) try_sniff(pc, 1);
        else if (pc->state == S_RELAY && (int32_t)(now - pc->last) > IDLE_MS) { n_idle++; conn_kill(pc, 1); }
        else if (pc->state == S_RELAY && (pc->c_in || pc->r_in || pc->big || (pc->c_eof && !pc->fin_r))
                 && pump(pc) < 0) conn_kill(pc, 1);
        if (pc->kill) conn_kill_now(pc);
    }
    conn_reap();
}

void proxy_stats(void) {
    printf("proxy: %lu active (peak %lu), %lu total, %lu rejected, %lu evicted, %lu failed, %lu paused, "
        "up %lu KB, down %lu KB, heap %lu KB free\n",
        (unsigned long)n_active, (unsigned long)peak_active, (unsigned long)n_total,
        (unsigned long)n_rejected, (unsigned long)n_evicted, (unsigned long)n_failed,
        (unsigned long)n_paused, (unsigned long)(bytes_up >> 10), (unsigned long)(bytes_down >> 10),
        (unsigned long)(heap_free() >> 10));
    printf("proxy ends: client rst %lu abort %lu other %lu, remote rst %lu abort %lu other %lu, codec %lu, idle %lu\n",
        (unsigned long)n_err_c[0], (unsigned long)n_err_c[1], (unsigned long)n_err_c[2],
        (unsigned long)n_err_r[0], (unsigned long)n_err_r[1], (unsigned long)n_err_r[2],
        (unsigned long)n_codec, (unsigned long)n_idle);
    udp_proxy_stats();
    tcp_nat_stats();
}
