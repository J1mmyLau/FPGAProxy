/*
 * NAT for what the proxy does not terminate (TCP and UDP are terminated by proxy_lwip.c and
 * udp_proxy.c), so that every LAN connection gets through (DIRECT; proxy protocols carry none
 * of these):
 *   ICMP echo: LAN hosts can ping the Internet. Requests leave from the WAN address with a mapped
 *     identifier, replies are mapped back.
 *   Other IP protocols (GRE, ESP, SCTP...: "VPN passthrough"): the source address is rewritten;
 *     one LAN host at a time per (protocol, remote address).
 * Runs from lwIP's IP input hook, before routing; other ICMP is left to lwIP.
 */
#include <string.h>
#include "lwip/ip.h"
#include "lwip/icmp.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/icmp.h"
#include "router.h"
#include "i9_hooks.h"

#define NPING   64
#define PING_MS 30000

typedef struct { ip4_addr_t lan, dst; u16_t id, nid; uint32_t ts; } ping_t;
static ping_t pmap[NPING];
static u16_t next_nid = 0x4000;
static struct netif *lan_if, *wan_if;
static uint32_t n_pings, n_replies;

#define NGEN   32
#define GEN_MS 120000
typedef struct { ip4_addr_t lan, remote; u8_t proto; uint32_t ts; } gen_t;
static gen_t gmap[NGEN];
static uint32_t n_gen_out, n_gen_in, n_gen_busy;

void icmp_nat_start(struct netif *lan, struct netif *wan) { lan_if = lan; wan_if = wan; }
void icmp_nat_stats(uint32_t *req, uint32_t *rep, uint32_t *gen_out, uint32_t *gen_in) {
    *req = n_pings; *rep = n_replies; *gen_out = n_gen_out; *gen_in = n_gen_in;
}

/* Rewrite a copy of the packet (received pbufs may be the MAC's buffers) and send it on `out`. */
/* echo_id < 0: rewrite the IP header only. */
static void forward(struct pbuf *p, struct netif *out, const ip4_addr_t *src, const ip4_addr_t *dst,
                    int echo_id, const ip4_addr_t *nexthop) {
    struct pbuf *q = pbuf_clone(PBUF_LINK, PBUF_RAM, p);
    if (!q) return;
    struct ip_hdr *ih = q->payload;
    u16_t hl = IPH_HL_BYTES(ih), len = lwip_ntohs(IPH_LEN(ih));
    struct icmp_echo_hdr *ic = (struct icmp_echo_hdr *)((u8_t *)ih + hl);
    if (len > q->tot_len || IPH_TTL(ih) <= 1) { pbuf_free(q); return; }
    pbuf_realloc(q, len);                          /* Drop Ethernet padding. */
    ip4_addr_copy(ih->src, *src);
    ip4_addr_copy(ih->dest, *dst);
    IPH_TTL_SET(ih, IPH_TTL(ih) - 1);
    IPH_CHKSUM_SET(ih, 0);
    IPH_CHKSUM_SET(ih, inet_chksum(ih, hl));
    if (echo_id >= 0) {
        ic->id = (u16_t)echo_id;
        ic->chksum = 0;
        ic->chksum = inet_chksum(ic, (u16_t)(len - hl));
    }
    out->output(out, q, nexthop);
    pbuf_free(q);
}

static const ip4_addr_t *wan_nexthop(const ip4_addr_t *dst) {
    return ip4_addr_net_eq(dst, netif_ip4_addr(wan_if), netif_ip4_netmask(wan_if)) ? dst : netif_ip4_gw(wan_if);
}

static int not_routed(const ip4_addr_t *dst) {
    return ip4_addr_eq(dst, netif_ip4_addr(lan_if)) || ip4_addr_eq(dst, netif_ip4_addr(wan_if)) ||
           ip4_addr_ismulticast(dst) || ip4_addr_isbroadcast(dst, lan_if) ||
           ip4_addr_isany_val(*netif_ip4_addr(wan_if));
}

static int generic(struct pbuf *p, struct netif *inp, const struct ip_hdr *ih) {
    ip4_addr_t src, dst;
    ip4_addr_copy(src, ih->src); ip4_addr_copy(dst, ih->dest);
    u8_t proto = IPH_PROTO(ih);
    uint32_t now = i9_now_ms();
    if (IPH_HL_BYTES(ih) < IP_HLEN || p->len < IPH_HL_BYTES(ih)) return 0;
    if (inp == lan_if) {
        if (not_routed(&dst)) return 0;
        gen_t *e = NULL;
        for (int i = 0; i < NGEN; i++) {
            gen_t *g = &gmap[i];
            if (g->ts && g->proto == proto && ip4_addr_eq(&g->remote, &dst)) { e = g; break; }
            if (!e || !g->ts || (e->ts && (int32_t)(g->ts - e->ts) < 0)) e = g;
        }
        if (e->ts && e->proto == proto && ip4_addr_eq(&e->remote, &dst) && !ip4_addr_eq(&e->lan, &src) &&
            now - e->ts < GEN_MS) { n_gen_busy++; pbuf_free(p); return 1; }   /* Another host has it. */
        e->lan = src; e->remote = dst; e->proto = proto; e->ts = now ? now : 1;
        forward(p, wan_if, netif_ip4_addr(wan_if), &dst, -1, wan_nexthop(&dst));
        n_gen_out++;
        pbuf_free(p);
        return 1;
    }
    if (inp == wan_if && ip4_addr_eq(&dst, netif_ip4_addr(wan_if))) {
        for (int i = 0; i < NGEN; i++) {
            gen_t *g = &gmap[i];
            if (g->ts && g->proto == proto && ip4_addr_eq(&g->remote, &src) && now - g->ts < GEN_MS) {
                g->ts = now ? now : 1;
                forward(p, lan_if, &src, &g->lan, -1, &g->lan);
                n_gen_in++;
                pbuf_free(p);
                return 1;
            }
        }
    }
    return 0;
}

int i9_ip4_input(struct pbuf *p, struct netif *inp) {
    if (!lan_if || p->len < IP_HLEN) return 0;
    const struct ip_hdr *ih = p->payload;
    if (IPH_V(ih) != 4) return 0;
    u8_t proto = IPH_PROTO(ih);
    if (proto == IP_PROTO_TCP) return tcp_nat_input(p, inp);            /* DIRECT TCP fast path. */
    if (proto == IP_PROTO_UDP || proto == IP_PROTO_IGMP) return 0;
    if (proto != IP_PROTO_ICMP) return generic(p, inp, ih);
    if (tcp_nat_icmp(p, inp)) return 1;                                  /* About a NAT TCP flow. */
    if (p->len < IP_HLEN + 8) return 0;
    u16_t hl = IPH_HL_BYTES(ih);
    if (hl < IP_HLEN || p->len < hl + 8 || (IPH_OFFSET(ih) & PP_HTONS(IP_OFFMASK | IP_MF))) return 0;
    const struct icmp_echo_hdr *ic = (const struct icmp_echo_hdr *)((const u8_t *)ih + hl);
    ip4_addr_t src, dst;
    ip4_addr_copy(src, ih->src); ip4_addr_copy(dst, ih->dest);
    uint32_t now = i9_now_ms();

    if (inp == lan_if && ICMPH_TYPE(ic) == ICMP_ECHO) {
        if (not_routed(&dst)) return 0;                 /* For the router (lwIP answers). */
        ping_t *e = NULL;
        for (int i = 0; i < NPING; i++) {               /* Same host/id/destination, else LRU. */
            ping_t *s = &pmap[i];
            if (s->ts && ip4_addr_eq(&s->lan, &src) && s->id == ic->id && ip4_addr_eq(&s->dst, &dst)) { e = s; break; }
            if (!e || !s->ts || (e->ts && (int32_t)(s->ts - e->ts) < 0)) e = s;
        }
        if (!e->ts || !ip4_addr_eq(&e->lan, &src) || e->id != ic->id) {
            e->lan = src; e->dst = dst; e->id = ic->id; e->nid = lwip_htons(next_nid++);
        }
        e->ts = now ? now : 1;
        forward(p, wan_if, netif_ip4_addr(wan_if), &dst, e->nid, wan_nexthop(&dst));
        n_pings++;
        pbuf_free(p);
        return 1;
    }
    if (inp == wan_if && ICMPH_TYPE(ic) == ICMP_ER && ip4_addr_eq(&dst, netif_ip4_addr(wan_if))) {
        for (int i = 0; i < NPING; i++) {
            ping_t *s = &pmap[i];
            if (s->ts && s->nid == ic->id && ip4_addr_eq(&s->dst, &src) && now - s->ts < PING_MS) {
                forward(p, lan_if, &src, &s->lan, s->id, &s->lan);
                n_replies++;
                pbuf_free(p);
                return 1;
            }
        }
    }
    return 0;
}
