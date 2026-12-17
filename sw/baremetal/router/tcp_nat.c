/*
 * DIRECT TCP by NAT: a LAN connection whose route is DIRECT is forwarded at the IP level instead
 * of being terminated by lwIP and re-originated (proxy_lwip.c: two TCP stacks, a copy per byte).
 *
 * Decided on the client's SYN, from what is known before any data:
 *   - the name the DNS relay resolved to the destination (unless other names resolved to that
 *     address too: shared hosting / CDN, the client may mean another one), routed with it, as
 *     mihomo does from its DNS mapping;
 *   - no name: only when the matching rule comes before every rule that looks at a name (else
 *     the connection is intercepted and its TLS SNI / HTTP Host sniffed, as before).
 * A connection is mapped to a WAN port of its own (16384..49151; lwIP's connections use 49152..),
 * the addresses / ports / TTL are rewritten in the received buffer and the frame goes straight to
 * the other MAC (zero copy: the DMA MAC computes the TCP checksum, the IP one is redone here).
 * Mappings expire when idle (30 s before the reply, 30 min established, 10 s after FIN both ways
 * or RST); a packet of an expired mapping goes to lwIP, which resets it. ICMP errors about a
 * mapped connection (path MTU, TTL) are mapped back to its client.
 *
 * NAT fast path (hw/natfast.py, when the SoC has it): once a connection is established (its reply
 * seen, then a client packet without SYN / FIN / RST), its two mappings are written to the
 * hardware table and its packets go from one MAC to the other without the CPU (except SYN / FIN /
 * RST: they still come here). The table's byte counters tell its activity. Entries are removed when
 * the connection closes (FIN both ways, RST), expires or is flushed. A table slot (512, by hash)
 * held by a connection the hardware forwarded nothing for in HW_IDLE_MS goes to the new one (the
 * old one goes on in software); one held by an active connection leaves the new one in software.
 */
#include <string.h>
#include <stdio.h>
#include <limits.h>
#include "lwip/ip.h"
#include "lwip/etharp.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"
#include "lwip/prot/ethernet.h"
#include "netif/ethernet.h"
#include "router.h"
#include "pc_config.h"
#include <generated/csr.h>

#define TN_BUCKETS   4096
#define TN_PORT_LO   16384
#define TN_PORT_HI   49152
#define TN_MAX       16384
#define TN_RESERVE   (768 * 1024)      /* Heap left to the proxy (and lwIP) before mapping more. */
#define SYN_MS       30000
#define EST_MS       (1800 * 1000)
#define CLOSE_MS     10000
#define SWEEP_MS     100               /* Every SWEEP_MS, SWEEP_N buckets are checked for expiry. */
#define SWEEP_N      128

enum { F_REPLY = 1, F_FIN_L = 2, F_FIN_W = 4, F_RST = 8, F_DONE = 16 };

typedef struct tnat {
    struct tnat *lnext, *wnext;      /* Chains: by LAN 4-tuple, by WAN port. */
    uint32_t cip, dip;               /* Client, destination (network order). */
    uint16_t cport, dport, wport;    /* Network order. */
    uint8_t  cmac[6];                /* Client MAC (from its SYN). */
    uint8_t  flags;
    uint32_t last, t0;               /* ms of the last packet; cycles (low 32 bits) at the SYN. */
    uint32_t up, down;               /* Payload bytes. */
#ifdef CSR_NATFAST_BASE
    int16_t  h0, h1;                 /* Hardware table entries (LAN->WAN, WAN->LAN), -1: none. */
    uint32_t c0, c1;                 /* Their byte counters when last read. */
#endif
} tnat_t;

static struct netif *lan_if, *wan_if;
static tnat_t *by_lan[TN_BUCKETS], *by_wan[TN_BUCKETS];
static uint32_t n_flows, peak_flows, n_total, n_fallback, n_arp_miss, n_icmp;
static uint64_t bytes_up, bytes_down;
static uint16_t next_port = TN_PORT_LO;
static uint32_t last_sweep, sweep_pos;

void *pc_alloc(size_t size);
void pc_free(void *p);
size_t pc_heap_free(void);

static inline unsigned lan_hash(uint32_t cip, uint16_t cport, uint32_t dip, uint16_t dport) {
    uint32_t h = (cip * 0x9e3779b1u) ^ dip ^ (((uint32_t)cport << 16 | dport) * 0x85ebca6bu);
    h ^= h >> 15; h *= 0x2c1b3c6du; h ^= h >> 13;
    return h & (TN_BUCKETS - 1);
}
static inline unsigned wan_hash(uint16_t wport) { return lwip_ntohs(wport) & (TN_BUCKETS - 1); }

static tnat_t *find_lan(uint32_t cip, uint16_t cport, uint32_t dip, uint16_t dport) {
    for (tnat_t *e = by_lan[lan_hash(cip, cport, dip, dport)]; e; e = e->lnext)
        if (e->cip == cip && e->cport == cport && e->dip == dip && e->dport == dport) return e;
    return NULL;
}

static tnat_t *find_wan(uint16_t wport) {
    for (tnat_t *e = by_wan[wan_hash(wport)]; e; e = e->wnext)
        if (e->wport == wport) return e;
    return NULL;
}

/* NAT fast path table ----------------------------------------------------------------------- */
#ifdef CSR_NATFAST_BASE
#define HW_N 512
static tnat_t  *hw_owner[HW_N];
#define HW_IDLE_MS 2000
static uint32_t hw_flows, hw_total, hw_busy, hw_evicted, hw_wan_ip, hw_nowan, hw_flushes;

static inline unsigned hw_index(uint32_t x) { return (x ^ x >> 9 ^ x >> 18 ^ x >> 27) & (HW_N - 1); }
/* One's complement delta (RFC 1624: sum of ~m + m') of a 32-bit field, memory-order halfwords. */
static uint32_t delta32(uint32_t old, uint32_t new) {
    return (uint32_t)(uint16_t)~old + (uint16_t)new + (uint16_t)~(old >> 16) + (new >> 16);
}
static uint32_t delta16(uint16_t old, uint16_t new) { return (uint32_t)(uint16_t)~old + new; }
static uint16_t fold(uint32_t s) { s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16); return (uint16_t)s; }
#define TTL_DELTA 0xfffe       /* Halfword (TTL, protocol) in memory order, decremented by one. */

static void hw_write(unsigned idx, const uint32_t w[7]) {
    natfast_tbl_data0_write(w[0]); natfast_tbl_data1_write(w[1]); natfast_tbl_data2_write(w[2]);
    natfast_tbl_data3_write(w[3]); natfast_tbl_data4_write(w[4]); natfast_tbl_data5_write(w[5]);
    natfast_tbl_data6_write(w[6]);
    natfast_tbl_addr_write(idx);
    natfast_tbl_we_write(1);
}
static uint32_t hw_count(unsigned port, unsigned idx) {
    natfast_cnt_sel_write(port << 9 | idx);
    return natfast_cnt_read();
}
static uint32_t mac_lo(const uint8_t *m) { return m[0] | m[1] << 8 | m[2] << 16 | (uint32_t)m[3] << 24; }

/* Bytes the hardware forwarded since the last call: into the flow's counts and activity. */
static void hw_fold(tnat_t *e) {
    if (e->h0 < 0) return;
    uint32_t c0 = hw_count(0, (unsigned)e->h0), c1 = hw_count(1, (unsigned)e->h1);
    uint32_t d0 = c0 - e->c0, d1 = c1 - e->c1;
    e->c0 = c0; e->c1 = c1;
    if (d0 | d1) {
        e->up += d0; e->down += d1; bytes_up += d0; bytes_down += d1;
        e->last = i9_now_ms();
    }
}

static void hw_remove(tnat_t *e) {
    static const uint32_t zero[7];
    if (e->h0 < 0) return;
    hw_fold(e);
    hw_write((unsigned)e->h0, zero); hw_write((unsigned)e->h1, zero);
    hw_owner[e->h0] = hw_owner[e->h1] = NULL;
    e->h0 = e->h1 = -1;
    hw_flows--;
}

/* Whether slot `h` is free or held by a connection idle for HW_IDLE_MS (whose activity is updated). */
static int hw_slot_idle(unsigned h, uint32_t now) {
    tnat_t *o = hw_owner[h];
    if (!o) return 1;
    hw_fold(o);
    return (int32_t)(now - o->last) >= HW_IDLE_MS;
}

static void hw_install(tnat_t *e, const struct eth_addr *wan_dmac) {
    uint32_t wip = netif_ip4_addr(wan_if)->addr;
    unsigned h0 = hw_index(e->cip ^ e->dip ^ (e->cport | (uint32_t)e->dport << 16));
    unsigned h1 = hw_index(e->dip ^ (e->dport | (uint32_t)e->wport << 16));
    if (wip != hw_wan_ip) { hw_nowan++; return; }       /* (Until tcp_nat_poll gives the hardware the address.) */
    if (h0 == h1) { hw_busy++; return; }
    if (hw_owner[h0] || hw_owner[h1]) {                 /* Idle holders go back to software. */
        uint32_t now = i9_now_ms();
        if (!hw_slot_idle(h0, now) || !hw_slot_idle(h1, now)) { hw_busy++; return; }
        if (hw_owner[h0]) { hw_remove(hw_owner[h0]); hw_evicted++; }
        if (hw_owner[h1]) { hw_remove(hw_owner[h1]); hw_evicted++; }
    }
    const uint8_t *gm = wan_dmac->addr;
    uint32_t w[7];
    /* LAN -> WAN: (cip, dip, cport, dport) -> source (wan, wport), to the WAN next hop. */
    w[0] = e->cip; w[1] = e->dip; w[2] = e->cport | (uint32_t)e->dport << 16;
    w[3] = e->wport | (uint32_t)gm[0] << 16 | (uint32_t)gm[1] << 24; w[4] = mac_lo(gm + 2);
    w[5] = fold(delta32(e->cip, wip) + TTL_DELTA) |
           (uint32_t)fold(delta32(e->cip, wip) + delta16(e->cport, e->wport)) << 16;
    w[6] = 0 | 1u << 1;
    hw_write(h0, w);
    /* WAN -> LAN: (dip, dport, wport) to the WAN address -> destination (cip, cport), to the client. */
    w[0] = e->dip; w[1] = e->cip; w[2] = e->dport | (uint32_t)e->wport << 16;
    w[3] = e->cport | (uint32_t)e->cmac[0] << 16 | (uint32_t)e->cmac[1] << 24; w[4] = mac_lo(e->cmac + 2);
    w[5] = fold(delta32(wip, e->cip) + TTL_DELTA) |
           (uint32_t)fold(delta32(wip, e->cip) + delta16(e->wport, e->cport)) << 16;
    w[6] = 1 | 1u << 1;
    hw_write(h1, w);
    e->h0 = (int16_t)h0; e->h1 = (int16_t)h1;
    e->c0 = hw_count(0, h0); e->c1 = hw_count(1, h1);
    hw_owner[h0] = hw_owner[h1] = e;
    hw_flows++; hw_total++;
}

static void hw_start(void) {
    const uint8_t *l = lan_if->hwaddr, *w = wan_if->hwaddr;
    static const uint32_t zero[7];
    for (unsigned i = 0; i < HW_N; i++) hw_write(i, zero);
    natfast_mac0_lo_write(mac_lo(l)); natfast_mac0_hi_write(l[4] | l[5] << 8);
    natfast_mac1_lo_write(mac_lo(w)); natfast_mac1_hi_write(w[4] | w[5] << 8);
    natfast_wan_ip_write(0);
    natfast_ctrl_write(1);
}
#else
static inline void hw_fold(tnat_t *e) { (void)e; }
static inline void hw_remove(tnat_t *e) { (void)e; }
#endif

static void report(tnat_t *e) {
    if (e->flags & F_DONE) return;
    e->flags |= F_DONE;
    hw_remove(e);                                    /* (Counts what it forwarded.) */
    if (e->up + e->down < 65536) return;
    uint32_t cyc = (uint32_t)i9_cycles() - e->t0;
#ifdef I9_PROFILE
    { void i9_prof_freeze(void); i9_prof_freeze(); }
#endif
    const char *name = i9_dns_name(e->dip);
    ip4_addr_t a; a.addr = e->dip;
    printf("perf: %s DIRECT-NAT up %lu B down %lu B in %lu kcycles\n", name ? name : ip4addr_ntoa(&a),
        (unsigned long)e->up, (unsigned long)e->down, (unsigned long)(cyc / 1000));
#ifdef I9_PROFILE
    { extern volatile int i9_stats_request; i9_stats_request = 1; }
#endif
}

static void unlink_free(tnat_t *e) {
    tnat_t **pp;
    hw_remove(e);
    for (pp = &by_lan[lan_hash(e->cip, e->cport, e->dip, e->dport)]; *pp && *pp != e; pp = &(*pp)->lnext);
    if (*pp) *pp = e->lnext;
    for (pp = &by_wan[wan_hash(e->wport)]; *pp && *pp != e; pp = &(*pp)->wnext);
    if (*pp) *pp = e->wnext;
    pc_free(e);
    n_flows--;
}

/* Route of a new connection, from what is known at its SYN (cmac: the client's MAC): 1 when
 * DIRECT whatever its name. (An address several names resolved to is as one without a name: by
 * NAT when a rule before the domain rules decides, e.g. SRC-MAC / SRC-IP-CIDR of a device.) */
static int direct_by_nat(uint32_t cip, uint32_t dip, uint16_t dport, const uint8_t *cmac) {
    cfg_gen_t *g = cfg_current();
    const pc_config_t *cfg = g->cfg;
    if (!cfg->fast_direct) return 0;
    int seen, rule;
    const char *name = i9_dns_name_sole(dip, &seen);
    (void)seen;
    pc_match_t mt = {name, lwip_ntohl(dip), lwip_ntohl(cip), lwip_ntohs(dport), 0, cmac};
    if (pc_route(cfg, &mt, &rule) != PC_TARGET_DIRECT) return 0;
    if (name || cfg->mode_direct) return 1;
    /* No name: a domain rule before the matching one could still take it once sniffed. */
    return (rule >= 0 ? rule : INT_MAX - 1) < cfg->first_domain_rule || cfg->first_domain_rule == INT_MAX;
}

static tnat_t *create(uint32_t cip, uint16_t cport, uint32_t dip, uint16_t dport, const uint8_t *cmac) {
    if (n_flows >= TN_MAX || pc_heap_free() < TN_RESERVE) return NULL;
    uint16_t wport = 0;
    for (uint32_t n = 0; n < TN_PORT_HI - TN_PORT_LO; n++) {
        uint16_t p = lwip_htons(next_port);
        if (++next_port == TN_PORT_HI) next_port = TN_PORT_LO;
        if (!find_wan(p)) { wport = p; break; }
    }
    if (!wport) return NULL;
    tnat_t *e = pc_alloc(sizeof(*e));
    if (!e) return NULL;
    memset(e, 0, sizeof(*e));
#ifdef CSR_NATFAST_BASE
    e->h0 = e->h1 = -1;
#endif
    e->cip = cip; e->cport = cport; e->dip = dip; e->dport = dport; e->wport = wport;
    memcpy(e->cmac, cmac, 6);
#ifdef I9_PROFILE
    if (!n_flows) i9_prof_mark();
#endif
    e->t0 = (uint32_t)i9_cycles();
    unsigned hl = lan_hash(cip, cport, dip, dport), hw = wan_hash(wport);
    e->lnext = by_lan[hl]; by_lan[hl] = e;
    e->wnext = by_wan[hw]; by_wan[hw] = e;
    n_total++;
    if (++n_flows > peak_flows) peak_flows = n_flows;
    return e;
}

/* One's complement adjustment of a checksum (memory order) for a 16-bit word changing old -> new. */
static inline uint16_t csum_adj(uint16_t sum, uint16_t old, uint16_t new) {
    uint32_t s = (uint16_t)~sum + (uint32_t)(uint16_t)~old + new;
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}
static inline uint16_t csum_adj32(uint16_t sum, uint32_t old, uint32_t new) {
    sum = csum_adj(sum, (uint16_t)old, (uint16_t)new);
    return csum_adj(sum, (uint16_t)(old >> 16), (uint16_t)(new >> 16));
}

/* Next hop's MAC on the WAN (last answer cached for 1 s), NULL if not in the ARP table yet. */
static const struct eth_addr *wan_mac(const ip4_addr_t *nexthop) {
    static ip4_addr_t ip;
    static struct eth_addr mac;
    static uint32_t at;
    uint32_t now = i9_now_ms();
    if (at && ip.addr == nexthop->addr && now - at < 1000) return &mac;
    struct eth_addr *ea;
    const ip4_addr_t *ia;
    if (etharp_find_addr(wan_if, nexthop, &ea, &ia) < 0) return NULL;
    ip = *nexthop; mac = *ea; at = now ? now : 1;
    return &mac;
}

/* Send a rewritten IP packet (in its received buffer) to `dmac` on `out`; consumes p. */
static void send(struct pbuf *p, u16_t tot, struct netif *out, const struct eth_addr *dmac,
                 const ip4_addr_t *nexthop) {
    pbuf_realloc(p, tot);                                   /* Without the Ethernet padding. */
    if (!dmac) {                                            /* ARP first: lwIP queues a copy. */
        struct pbuf *q = pbuf_clone(PBUF_LINK, PBUF_RAM, p);
        if (q) { etharp_output(out, q, nexthop); pbuf_free(q); }
        n_arp_miss++;
        pbuf_free(p);
        return;
    }
    if (pbuf_add_header_force(p, SIZEOF_ETH_HDR)) { pbuf_free(p); return; }
    struct eth_hdr *eh = (struct eth_hdr *)p->payload;      /* Pad included, as in ethernet_output(). */
    SMEMCPY(&eh->dest, dmac, ETH_HWADDR_LEN);
    SMEMCPY(&eh->src, out->hwaddr, ETH_HWADDR_LEN);
    eh->type = PP_HTONS(ETHTYPE_IP);
    out->linkoutput(out, p);
    pbuf_free(p);
}

int tcp_nat_input(struct pbuf *p, struct netif *inp) {
    if (!lan_if || p->next) return 0;
    struct ip_hdr *ih = p->payload;
    u16_t hl = IPH_HL_BYTES(ih), tot = lwip_ntohs(IPH_LEN(ih));
    if (hl < IP_HLEN || p->len < hl + TCP_HLEN || tot < hl + TCP_HLEN || tot > p->tot_len) return 0;
    if (IPH_OFFSET(ih) & PP_HTONS(IP_OFFMASK | IP_MF)) return 0;          /* Fragments: lwIP. */
    struct tcp_hdr *th = (struct tcp_hdr *)((u8_t *)ih + hl);
    u8_t fl = TCPH_FLAGS(th);
    u32_t paylen = tot - hl - TCPH_HDRLEN_BYTES(th);
    const ip4_addr_t *wan_ip = netif_ip4_addr(wan_if);
    struct netif *out;
    const struct eth_addr *dmac;
    ip4_addr_t nexthop;
    tnat_t *e;

    if (inp == lan_if) {
        e = find_lan(ih->src.addr, th->src, ih->dest.addr, th->dest);
        if (!e) {
            if ((fl & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) != TCP_SYN) return 0;
            ip4_addr_t dst; ip4_addr_copy(dst, ih->dest);
            if (ip4_addr_isany_val(*wan_ip) || ip4_addr_eq(&dst, netif_ip4_addr(lan_if)) ||
                ip4_addr_eq(&dst, wan_ip) || ip4_addr_ismulticast(&dst) || ip4_addr_isbroadcast(&dst, lan_if) ||
                ip4_addr_net_eq(&dst, netif_ip4_addr(lan_if), netif_ip4_netmask(lan_if))) return 0;
            /* The Ethernet header is still in front (struct eth_hdr starts with the ETH_PAD_SIZE pad). */
            const struct eth_hdr *eh = (const struct eth_hdr *)((const u8_t *)p->payload - SIZEOF_ETH_HDR);
            if (!direct_by_nat(ih->src.addr, ih->dest.addr, th->dest, eh->src.addr)) return 0;
            e = create(ih->src.addr, th->src, ih->dest.addr, th->dest, eh->src.addr);
            if (!e) { n_fallback++; return 0; }                 /* Full: the proxy takes it. */
        }
        if (fl & TCP_RST) e->flags |= F_RST;
        if (fl & TCP_FIN) e->flags |= F_FIN_L;
        e->up += paylen; bytes_up += paylen;
        out = wan_if;
        ip4_addr_copy(nexthop, ih->dest);
        if (!ip4_addr_net_eq(&nexthop, wan_ip, netif_ip4_netmask(wan_if))) nexthop = *netif_ip4_gw(wan_if);
        dmac = wan_mac(&nexthop);
        if (IPH_TTL(ih) <= 1) { pbuf_free(p); return 1; }
#ifdef CSR_NATFAST_BASE
        /* Established (reply seen, client packet without SYN / FIN / RST): the next ones in hardware. */
        if (e->h0 < 0 && dmac && (e->flags & (F_REPLY | F_FIN_L | F_FIN_W | F_RST)) == F_REPLY &&
            !(fl & (TCP_SYN | TCP_FIN | TCP_RST))) hw_install(e, dmac);
#endif
        th->chksum = csum_adj32(th->chksum, ih->src.addr, wan_ip->addr);
        th->chksum = csum_adj(th->chksum, th->src, e->wport);
        IPH_CHKSUM_SET(ih, csum_adj32(IPH_CHKSUM(ih), ih->src.addr, wan_ip->addr));
        ih->src.addr = wan_ip->addr;
        th->src = e->wport;
    } else if (inp == wan_if) {
        if (ih->dest.addr != wan_ip->addr) return 0;
        u16_t port = lwip_ntohs(th->dest);
        if (port < TN_PORT_LO || port >= TN_PORT_HI) return 0;
        e = find_wan(th->dest);
        if (!e || e->dip != ih->src.addr || e->dport != th->src) return 0;
        e->flags |= F_REPLY;
        if (fl & TCP_RST) e->flags |= F_RST;
        if (fl & TCP_FIN) e->flags |= F_FIN_W;
        e->down += paylen; bytes_down += paylen;
        out = lan_if;
        nexthop.addr = e->cip;
        dmac = (const struct eth_addr *)e->cmac;
        if (IPH_TTL(ih) <= 1) { pbuf_free(p); return 1; }
        th->chksum = csum_adj32(th->chksum, ih->dest.addr, e->cip);
        th->chksum = csum_adj(th->chksum, th->dest, e->cport);
        IPH_CHKSUM_SET(ih, csum_adj32(IPH_CHKSUM(ih), ih->dest.addr, e->cip));
        ih->dest.addr = e->cip;
        th->dest = e->cport;
    } else return 0;

    e->last = i9_now_ms();
    if ((e->flags & (F_FIN_L | F_FIN_W)) == (F_FIN_L | F_FIN_W) || (e->flags & F_RST)) report(e);
    /* TTL - 1. Checksums are adjusted, not recomputed: a corrupted header stays detectable. */
    u16_t w_old = ((u16_t *)ih)[4];
    IPH_TTL_SET(ih, IPH_TTL(ih) - 1);
    IPH_CHKSUM_SET(ih, csum_adj(IPH_CHKSUM(ih), w_old, ((u16_t *)ih)[4]));
    send(p, tot, out, dmac, &nexthop);
    return 1;
}

/* ICMP errors (destination unreachable, e.g. "fragmentation needed" when the path's MTU is
 * smaller, and time exceeded) about a mapped connection, for its client: else its packets with
 * DF set would vanish. The quoted header is mapped back too. */
int tcp_nat_icmp(struct pbuf *p, struct netif *inp) {
    if (!lan_if || inp != wan_if || p->next) return 0;
    struct ip_hdr *ih = p->payload;
    u16_t hl = IPH_HL_BYTES(ih), tot = lwip_ntohs(IPH_LEN(ih));
    if (hl < IP_HLEN || tot > p->tot_len || tot > p->len || tot < hl + 8 + IP_HLEN + 8) return 0;
    if (IPH_OFFSET(ih) & PP_HTONS(IP_OFFMASK | IP_MF)) return 0;
    u8_t *ic = (u8_t *)ih + hl;
    if (ic[0] != 3 && ic[0] != 11) return 0;
    const ip4_addr_t *wan_ip = netif_ip4_addr(wan_if);
    struct ip_hdr *qh = (struct ip_hdr *)(ic + 8);           /* Quoted: our packet to the remote. */
    u16_t qhl = IPH_HL_BYTES(qh);
    if (ih->dest.addr != wan_ip->addr || IPH_PROTO(qh) != IP_PROTO_TCP || qhl < IP_HLEN ||
        tot < hl + 8 + qhl + 8 || qh->src.addr != wan_ip->addr) return 0;
    u16_t *qports = (u16_t *)((u8_t *)qh + qhl);
    tnat_t *e = find_wan(qports[0]);
    if (!e || e->dip != qh->dest.addr || e->dport != qports[1]) return 0;
    if (IPH_TTL(ih) <= 1) { pbuf_free(p); return 1; }
    if (tot >= hl + 8 + qhl + 18) {                          /* Quoted TCP checksum, when there. */
        u16_t *qsum = &qports[8];
        *qsum = csum_adj32(*qsum, qh->src.addr, e->cip);
        *qsum = csum_adj(*qsum, qports[0], e->cport);
    }
    IPH_CHKSUM_SET(qh, csum_adj32(IPH_CHKSUM(qh), qh->src.addr, e->cip));
    qh->src.addr = e->cip;
    qports[0] = e->cport;
    ic[2] = ic[3] = 0;                                       /* ICMP checksum: over all of it. */
    u16_t c = inet_chksum(ic, (u16_t)(tot - hl));
    memcpy(ic + 2, &c, 2);
    IPH_CHKSUM_SET(ih, csum_adj32(IPH_CHKSUM(ih), ih->dest.addr, e->cip));
    ih->dest.addr = e->cip;
    u16_t w_old = ((u16_t *)ih)[4];
    IPH_TTL_SET(ih, IPH_TTL(ih) - 1);
    IPH_CHKSUM_SET(ih, csum_adj(IPH_CHKSUM(ih), w_old, ((u16_t *)ih)[4]));
    ip4_addr_t nexthop; nexthop.addr = e->cip;
    n_icmp++;
    send(p, tot, lan_if, (const struct eth_addr *)e->cmac, &nexthop);
    return 1;
}

void tcp_nat_poll(void) {
#ifdef CSR_NATFAST_BASE
    /* Every pass (the address comes from DHCP at any time): the fast path's WAN address. A changed
     * address voids the mappings (their peers know the old one); a first one does not: the mappings
     * made since it came (in software until now) are good, and were cut when this ran 100 ms later
     * (a NAT upload right after the DHCP lease stalled). */
    if (wan_if && netif_ip4_addr(wan_if)->addr != hw_wan_ip) {
        if (hw_wan_ip) { tcp_nat_flush(); hw_flushes++; }
        hw_wan_ip = netif_ip4_addr(wan_if)->addr;
        natfast_wan_ip_write(hw_wan_ip);
    }
#endif
    uint32_t now = i9_now_ms();
    if (now - last_sweep < SWEEP_MS) return;
    last_sweep = now;
    for (int k = 0; k < SWEEP_N; k++, sweep_pos = (sweep_pos + 1) & (TN_BUCKETS - 1)) {
        for (tnat_t *e = by_wan[sweep_pos], *n; e; e = n) {
            n = e->wnext;
            hw_fold(e);                       /* (May set e->last later than now: signed.) */
            int32_t idle = (int32_t)(now - e->last), lim;
            if ((e->flags & F_RST) || (e->flags & (F_FIN_L | F_FIN_W)) == (F_FIN_L | F_FIN_W)) lim = CLOSE_MS;
            else if (!(e->flags & F_REPLY)) lim = SYN_MS;
            else lim = EST_MS;
            if (idle > lim) { report(e); unlink_free(e); }
        }
    }
}

/* Forget every mapping (control API "close all connections"): their next packets are reset. */
void tcp_nat_flush(void) {
    for (int b = 0; b < TN_BUCKETS; b++)
        while (by_wan[b]) unlink_free(by_wan[b]);
}

void tcp_nat_stats(void) {
    printf("tcp nat: %lu flows (peak %lu), %lu total, %lu to the proxy (full), %lu ARP misses, %lu ICMP errors, "
        "up %lu KB, down %lu KB\n",
        (unsigned long)n_flows, (unsigned long)peak_flows, (unsigned long)n_total, (unsigned long)n_fallback,
        (unsigned long)n_arp_miss, (unsigned long)n_icmp, (unsigned long)(bytes_up >> 10), (unsigned long)(bytes_down >> 10));
#ifdef CSR_NATFAST_BASE
    char wa[16] = "-", ha[16];
    ip4_addr_t h; h.addr = hw_wan_ip;
    if (wan_if) ip4addr_ntoa_r(netif_ip4_addr(wan_if), wa, sizeof(wa));
    ip4addr_ntoa_r(&h, ha, sizeof(ha));
    printf("nat fast path: %lu flows in hardware, %lu total, %lu idle ones moved back to software, "
        "%lu packets left in software (slot taken), frames forwarded %lu up, %lu down | WAN %s (hardware %s), "
        "%lu packets before the hardware had it, %lu address changes\n",
        (unsigned long)hw_flows, (unsigned long)hw_total, (unsigned long)hw_evicted, (unsigned long)hw_busy,
        (unsigned long)natfast_fwd0_read(), (unsigned long)natfast_fwd1_read(),
        wa, ha, (unsigned long)hw_nowan, (unsigned long)hw_flushes);
#endif
}

void tcp_nat_start(struct netif *lan, struct netif *wan) {
    lan_if = lan; wan_if = wan;
#ifdef CSR_NATFAST_BASE
    hw_start();
#endif
}
