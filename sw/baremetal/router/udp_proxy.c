/*
 * UDP for LAN hosts (lwIP raw API). Datagrams to other hosts reach a catch-all pcb, are routed by
 * the rules (domain rules use the name the router's DNS relay resolved for that address) and go:
 *   DIRECT  : NAT, one WAN socket per LAN socket; replies from any address are passed back
 *             (full cone), as if the LAN host talked to the Internet itself;
 *   datagram protocols (ss, with udp: true): one socket to the server per LAN socket, each
 *             datagram wrapped with its destination;
 *   stream protocols (vmess, with udp: true): one TCP stream per LAN socket and destination,
 *             one chunk per datagram.
 * Replies reach the LAN host from the address it sent to. Flows expire after a minute idle; at
 * the limit the least recently used one is replaced.
 */
#include <string.h>
#include <stdio.h>
#include "lwip/udp.h"
#include "lwip/tcp.h"
#include "lwip/ip.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/udp.h"
#include "lwip/priv/tcp_cc.h"
#include "router.h"
#include "pc_config.h"
#include "pc_proto.h"

#define MAX_UFLOWS    4096             /* Bookkeeping bound; memory is the real limit: */
#define ADMIT_RESERVE (768 * 1024)     /* new flows need this much free (else the LRU one goes) */
#define UFLOW_IDLE_MS (60 * 1000)
#define NBUCKET       128
#define UPEND_MAX     8
#define UBUF          (8192 + PC_UDP_OVERHEAD)

enum { U_DIRECT, U_PACKET, U_STREAM };

typedef struct uflow {
    struct uflow   *next, *hnext;
    ip4_addr_t      src, dst;        /* LAN socket; destination (stream flows only). */
    u16_t           sport, dport;
    int8_t          target;
    uint8_t         kind, ready, dead;
    cfg_gen_t      *gen;             /* Configuration the flow was routed with (held). */
    struct udp_pcb *pcb;             /* DIRECT / datagram protocols. */
    struct tcp_pcb *tcp;             /* Stream protocols. */
    void           *sess;
    struct pbuf    *pend[UPEND_MAX]; /* Datagrams waiting for the stream to connect. */
    uint8_t         npend;
    struct pbuf    *r_in;            /* Stream bytes not decoded yet. */
    uint32_t        last;
} uflow_t;

static struct netif *lan_if, *wan_if;
static struct udp_pcb *catchall, *reply_pcb;
static uflow_t *flows, *bucket[NBUCKET];
static uint32_t n_flows, n_dgram_out, n_dgram_in, n_dropped, n_noudp;
static uint32_t n_linklocal;
static uint32_t ubuf_words[UBUF / 4 + 1];
#define ubuf ((uint8_t *)ubuf_words)
static uint32_t enc_words[(PC_UDP_STREAM_MAX + PC_UDP_OVERHEAD + 600) / 4];
static uint32_t scratch_words[(PC_UDP_STREAM_MAX + 64) / 4];

struct udp_pcb *i9_udp_catchall(struct netif *inp);
struct udp_pcb *i9_udp_catchall(struct netif *inp) { return inp == lan_if ? catchall : NULL; }
int i9_udp_enabled(void) { return catchall != NULL; }

static unsigned hash(const ip4_addr_t *src, u16_t sport, int target, const ip4_addr_t *dst, u16_t dport) {
    uint32_t h = src->addr ^ ((uint32_t)sport << 16) ^ (uint32_t)(target + 3) * 0x9e3779b1u ^ dst->addr ^ dport;
    h ^= h >> 15; h *= 0x2c1b3c6du; h ^= h >> 12;
    return h % NBUCKET;
}

/* To the LAN host, from the address it talked to. */
static void to_lan(const uflow_t *f, const ip4_addr_t *from, u16_t fport, const uint8_t *d, size_t len) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (!p) { n_dropped++; return; }
    pbuf_take(p, d, (u16_t)len);
    ip_addr_t src, dst;
    ip_addr_copy_from_ip4(src, *from);
    ip_addr_copy_from_ip4(dst, f->src);
    reply_pcb->local_port = fport;                 /* Not bound: only used to send. */
    udp_sendto_if_src(reply_pcb, p, &dst, f->sport, lan_if, &src);
    pbuf_free(p);
    n_dgram_in++;
}

/* DIRECT replies: the datagram as received, any size. */
static void to_lan_pbuf(const uflow_t *f, const ip4_addr_t *from, u16_t fport, struct pbuf *p) {
    struct pbuf *q = pbuf_alloc(PBUF_TRANSPORT, p->tot_len, PBUF_RAM);
    if (!q || pbuf_copy(q, p) != ERR_OK) { if (q) pbuf_free(q); n_dropped++; return; }
    ip_addr_t src, dst;
    ip_addr_copy_from_ip4(src, *from);
    ip_addr_copy_from_ip4(dst, f->src);
    reply_pcb->local_port = fport;
    udp_sendto_if_src(reply_pcb, q, &dst, f->sport, lan_if, &src);
    pbuf_free(q);
    n_dgram_in++;
}

static void flow_free(uflow_t *f) {
    if (f->pcb) { udp_remove(f->pcb); f->pcb = NULL; }
    if (f->tcp) {
        tcp_arg(f->tcp, NULL); tcp_recv(f->tcp, NULL); tcp_err(f->tcp, NULL);
        if (tcp_close(f->tcp) != ERR_OK) tcp_abort(f->tcp);
        f->tcp = NULL;
    }
    for (int i = 0; i < f->npend; i++) pbuf_free(f->pend[i]);
    f->npend = 0;
    if (f->r_in) { pbuf_free(f->r_in); f->r_in = NULL; }
    f->dead = 1;
}

static void flow_unlink(uflow_t *f) {
    unsigned h = hash(&f->src, f->sport, f->target, &f->dst, f->dport);
    for (uflow_t **pp = &bucket[h]; *pp; pp = &(*pp)->hnext)
        if (*pp == f) { *pp = f->hnext; break; }
    for (uflow_t **pp = &flows; *pp; pp = &(*pp)->next)
        if (*pp == f) { *pp = f->next; break; }
    if (f->sess) {
        if (f->kind == U_STREAM) pc_sess_fini(f->gen->cfg->outbounds[f->target].proto, f->sess);
        pc_free(f->sess);
    }
    cfg_release(f->gen);
    pc_free(f);
    n_flows--;
}

/* Replies -------------------------------------------------------------------------------------- */

static void from_wan(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    uflow_t *f = arg;
    (void)pcb;
    if (!f || f->dead) { pbuf_free(p); return; }
    f->last = i9_now_ms();
    if (f->kind == U_DIRECT) { to_lan_pbuf(f, ip_2_ip4(addr), port, p); pbuf_free(p); return; }
    if (p->tot_len > UBUF) { pbuf_free(p); n_dropped++; return; }
    u16_t n = pbuf_copy_partial(p, ubuf, p->tot_len, 0);
    pbuf_free(p);
    const pc_proto_t *pr = f->gen->cfg->outbounds[f->target].proto;
    pc_target_t src;
    uint8_t *pl;
    long pn = pr->udp_decode(f->sess, ubuf, n, &src, &pl);
    if (pn < 0 || src.atyp != PC_ATYP_IPV4) { n_dropped++; return; }
    ip4_addr_t from;
    memcpy(&from.addr, src.addr, 4);
    to_lan(f, &from, src.port, pl, (size_t)pn);
}

/* Stream flows (UDP over a TCP stream) ---------------------------------------------------------- */

static void stream_send(uflow_t *f, struct pbuf *p) {
    const pc_proto_t *pr = f->gen->cfg->outbounds[f->target].proto;
    uint8_t *enc = (uint8_t *)enc_words + 2, *in = (uint8_t *)scratch_words;
    u16_t n = pbuf_copy_partial(p, in, p->tot_len, 0);
    size_t room = tcp_sndbuf(f->tcp), cap = sizeof(enc_words) - 4;
    if (room < cap) cap = room;
    if (pr->tx_max(f->sess, cap) < n) { n_dropped++; return; }    /* Queue full: UDP may drop. */
    size_t o = pr->tx(f->sess, in, n, enc, cap);
    if (!o || tcp_write(f->tcp, enc, (u16_t)o, TCP_WRITE_FLAG_COPY) != ERR_OK) { n_dropped++; return; }
    tcp_output(f->tcp);
    n_dgram_out++;
}

static err_t stream_recv(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err) {
    uflow_t *f = arg;
    (void)err;
    if (!f || f->dead) { if (p) { tcp_recved(tpcb, p->tot_len); pbuf_free(p); } return ERR_OK; }
    if (!p) { f->dead = 1; return ERR_OK; }              /* Closed: freed by the next poll. */
    if (f->r_in) pbuf_cat(f->r_in, p); else f->r_in = p;
    f->last = i9_now_ms();
    const pc_proto_t *pr = f->gen->cfg->outbounds[f->target].proto;
    uint8_t *buf = (uint8_t *)scratch_words;
    while (f->r_in) {
        size_t need = pr->rx_need(f->sess);
        if (need == PC_PASS || need > sizeof(scratch_words)) { f->dead = 1; break; }
        u16_t take = (u16_t)(need ? need : f->r_in->tot_len);
        if (take > sizeof(scratch_words)) take = sizeof(scratch_words);
        if (f->r_in->tot_len < take) break;
        pbuf_copy_partial(f->r_in, buf, take, 0);
        uint8_t *out = buf; size_t olen = 0;
        long used = pr->rx(f->sess, buf, take, &out, &olen);
        if (used < 0) { f->dead = 1; n_dropped++; break; }
        f->r_in = pbuf_free_header(f->r_in, (u16_t)used);
        tcp_recved(tpcb, (u16_t)used);
        if (olen) to_lan(f, &f->dst, f->dport, out, olen);
    }
    return ERR_OK;
}

static void stream_err(void *arg, err_t err) {
    uflow_t *f = arg;
    (void)err;
    if (!f) return;
    f->tcp = NULL;                                       /* Freed by lwIP. */
    f->dead = 1;
}

static err_t stream_connected(void *arg, struct tcp_pcb *tpcb, err_t err) {
    uflow_t *f = arg;
    (void)tpcb;
    if (!f || err != ERR_OK) return ERR_OK;
    f->ready = 1;
    for (int i = 0; i < f->npend; i++) { stream_send(f, f->pend[i]); pbuf_free(f->pend[i]); }
    f->npend = 0;
    return ERR_OK;
}

/* Flows ---------------------------------------------------------------------------------------- */

static uflow_t *flow_get(cfg_gen_t *gen, const ip4_addr_t *src, u16_t sport, int target, int kind,
                         const ip4_addr_t *dst, u16_t dport) {
    ip4_addr_t zero = {0};
    if (kind != U_STREAM) { dst = &zero; dport = 0; }
    unsigned h = hash(src, sport, target, dst, dport);
    for (uflow_t *f = bucket[h]; f; f = f->hnext)
        if (!f->dead && f->gen == gen && f->src.addr == src->addr && f->sport == sport && f->target == target &&
            f->dst.addr == dst->addr && f->dport == dport) return f;
    size_t pc_heap_free(void);
    if (n_flows >= MAX_UFLOWS || pc_heap_free() < ADMIT_RESERVE) {   /* Replace the least recently used. */
        uflow_t *old = NULL;
        uint32_t now = i9_now_ms();
        for (uflow_t *f = flows; f; f = f->next)
            if (!old || now - f->last > now - old->last) old = f;
        if (!old) return NULL;
        flow_free(old); flow_unlink(old);
    }
    uflow_t *f = pc_alloc(sizeof(*f));
    if (!f) return NULL;
    memset(f, 0, sizeof(*f));
    f->src = *src; f->sport = sport; f->target = (int8_t)target; f->kind = (uint8_t)kind;
    f->gen = gen; cfg_hold(gen);
    f->dst = *dst; f->dport = dport;
    f->last = i9_now_ms();
    f->next = flows; flows = f;
    f->hnext = bucket[h]; bucket[h] = f;
    n_flows++;
    const pc_outbound_t *ob = target >= 0 ? &gen->cfg->outbounds[target] : NULL;
    if (kind == U_STREAM) {
        pc_target_t t = {.atyp = PC_ATYP_IPV4, .alen = 4, .port = dport};
        memcpy(t.addr, &dst->addr, 4);
        f->sess = pc_alloc(ob->proto->sess_size);
        f->tcp = tcp_new();
        if (!f->sess || !f->tcp || ob->proto->init_udp(f->sess, ob, &t) < 0) { flow_free(f); return f; }
        tcp_arg(f->tcp, f);
        tcp_recv(f->tcp, stream_recv);
        tcp_err(f->tcp, stream_err);
        tcp_nagle_disable(f->tcp);
        tcp_cc_set(f->tcp, TCP_CC_BBR);
        if (tcp_connect(f->tcp, &gen->ob_ip[target], ob->port, stream_connected) != ERR_OK) flow_free(f);
        return f;
    }
    if (kind == U_PACKET) {
        f->sess = pc_alloc(ob->proto->udp_sess_size);
        if (!f->sess || ob->proto->udp_init(f->sess, ob) < 0) { flow_free(f); return f; }
    }
    f->pcb = udp_new();
    if (!f->pcb) { flow_free(f); return f; }
    udp_bind_netif(f->pcb, wan_if);                    /* LAN datagrams never match it. */
    udp_bind(f->pcb, IP_ADDR_ANY, 0);
    udp_recv(f->pcb, from_wan, f);
    return f;
}

static void from_lan(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)pcb;
    const struct ip_hdr *ih = ip4_current_header();
    const struct udp_hdr *uh = (const struct udp_hdr *)((const u8_t *)ih + IPH_HL_BYTES(ih));
    ip4_addr_t dst = *ip4_current_dest_addr();
    u16_t dport = lwip_ntohs(uh->dest);
    if (ip4_addr_eq(&dst, netif_ip4_addr(lan_if))) { pbuf_free(p); return; }   /* The router itself. */
    /* Link-local by nature (mDNS, SSDP, LLMNR, NetBIOS, ...): not forwarded to the WAN. */
    if (ip4_addr_ismulticast(&dst) || ip4_addr_isbroadcast(&dst, lan_if)) { n_linklocal++; pbuf_free(p); return; }
    cfg_gen_t *gen = cfg_current();
    pc_config_t *cfg = gen->cfg;
    pc_match_t mt = {i9_dns_name(dst.addr), lwip_ntohl(dst.addr), lwip_ntohl(ip_2_ip4(addr)->addr), dport, 1,
                     cfg->n_srcmac ? i9_lan_mac(ip_2_ip4(addr)->addr) : NULL};
    int t = pc_route(cfg, &mt, NULL);
    if (t == PC_TARGET_REJECT) { n_dropped++; pbuf_free(p); return; }
    int kind = U_DIRECT;
    if (t >= 0) {
        const pc_outbound_t *ob = &cfg->outbounds[t];
        if (!ob->udp || ob->dialer || !gen->ob_ok[t] || (!ob->proto->udp_encode && !ob->proto->init_udp) ||
            (ob->proto->init_udp && !ob->proto->udp_encode && p->tot_len > PC_UDP_STREAM_MAX)) {
            n_noudp++; pbuf_free(p); return;
        }
        kind = ob->proto->udp_encode ? U_PACKET : U_STREAM;
    }
    uflow_t *f = flow_get(gen, ip_2_ip4(addr), port, t, kind, &dst, dport);
    if (!f || f->dead) { n_dropped++; pbuf_free(p); return; }
    f->last = i9_now_ms();
    ip_addr_t to;
    if (kind == U_DIRECT) {
        ip_addr_copy_from_ip4(to, dst);
        if (udp_sendto(f->pcb, p, &to, dport) == ERR_OK) n_dgram_out++; else n_dropped++;
    } else if (kind == U_PACKET) {
        const pc_outbound_t *ob = &cfg->outbounds[t];
        pc_target_t d = {.atyp = PC_ATYP_IPV4, .alen = 4, .port = dport};
        memcpy(d.addr, &dst.addr, 4);
        uint8_t *in = (uint8_t *)scratch_words;
        u16_t n = p->tot_len <= sizeof(scratch_words) ? pbuf_copy_partial(p, in, p->tot_len, 0) : 0;
        size_t o = n ? ob->proto->udp_encode(f->sess, &d, in, n, ubuf, UBUF) : 0;
        struct pbuf *q = o ? pbuf_alloc(PBUF_TRANSPORT, (u16_t)o, PBUF_RAM) : NULL;
        if (q) {
            pbuf_take(q, ubuf, (u16_t)o);
            if (udp_sendto(f->pcb, q, &gen->ob_ip[t], ob->port) == ERR_OK) n_dgram_out++; else n_dropped++;
            pbuf_free(q);
        } else n_dropped++;
    } else if (f->ready) {
        stream_send(f, p);
    } else if (f->npend < UPEND_MAX) {
        struct pbuf *q = pbuf_clone(PBUF_RAW, PBUF_RAM, p);      /* Out of the MAC's buffer. */
        if (q) f->pend[f->npend++] = q; else n_dropped++;
    } else n_dropped++;
    pbuf_free(p);
}

/* Setup / polling ------------------------------------------------------------------------------ */

int udp_proxy_start(struct netif *lan, struct netif *wan) {
    lan_if = lan; wan_if = wan;
    reply_pcb = udp_new();
    catchall = udp_new();
    if (!reply_pcb || !catchall) return -1;
    udp_recv(catchall, from_lan, NULL);              /* Not bound: reached through the hook only. */
    return 0;
}

/* Memory for a new TCP connection: drop the least recently used flow (idle at least 10 s). */
int udp_proxy_evict(int n) {
    int done = 0;
    uint32_t now = i9_now_ms();
    while (done < n) {
        uflow_t *old = NULL;
        for (uflow_t *f = flows; f; f = f->next)
            if (!f->dead && now - f->last > 10000 && (!old || now - f->last > now - old->last)) old = f;
        if (!old) break;
        flow_free(old); flow_unlink(old);
        done++;
    }
    return done;
}

void udp_proxy_poll(void) {
    static uint32_t last_poll;
    uint32_t now = i9_now_ms();
    if (now - last_poll < 1000) return;
    last_poll = now;
    for (uflow_t *f = flows, *nx; f; f = nx) {
        nx = f->next;
        if (f->dead || now - f->last > UFLOW_IDLE_MS || (f->kind == U_STREAM && !f->tcp)) {
            flow_free(f); flow_unlink(f);
        }
    }
}

void udp_proxy_stats(void) {
    if (n_linklocal) printf("udp: %lu LAN broadcast / multicast datagrams not forwarded\n", (unsigned long)n_linklocal);
    uint32_t pq, pr, go, gi;
    icmp_nat_stats(&pq, &pr, &go, &gi);
    printf("udp: %lu flows, %lu out, %lu in, %lu dropped, %lu without UDP outbound | ping NAT %lu/%lu"
        " | other IP out %lu in %lu\n",
        (unsigned long)n_flows, (unsigned long)n_dgram_out, (unsigned long)n_dgram_in,
        (unsigned long)n_dropped, (unsigned long)n_noudp, (unsigned long)pr, (unsigned long)pq,
        (unsigned long)go, (unsigned long)gi);
}
