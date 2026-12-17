/* DHCP server for the LAN port (DISCOVER / OFFER, REQUEST / ACK / NAK, DECLINE, RELEASE): one lease
 * per MAC from a pool of addresses, ending after the lease time (an offer is held 60 s).
 * The leases live in RAM only. After a reboot, clients still use the addresses they had (the
 * board may also serve a whole home through an access point), so:
 *   - a client keeps the address it asks for when that address is free (REQUEST of a renewing or
 *     rebooting client, option 50 of a DISCOVER);
 *   - a new MAC gets the slot a hash of the MAC picks (else the next free one): mostly the address
 *     it had before;
 *   - a client that finds its address taken (ARP probe) declines it: that address is then blocked
 *     for a lease time.
 * Host names (option 12) are kept: GET /dhcp lists the leases, to find a device's MAC (SRC-MAC rules). */
#include <string.h>
#include <stdio.h>
#include <generated/soc.h>
#include "lwip/udp.h"
#include "lwip/netif.h"
#include "lwip/ip4_addr.h"
#include "lwip/etharp.h"
#include "router.h"

#define POOL_MAX     128
#define OFFER_HOLD_S 60
#define NAME_LEN     32

enum { L_FREE, L_OFFERED, L_BOUND, L_DECLINED };
typedef struct {
    uint8_t  mac[6];
    uint8_t  state;
    char     name[NAME_LEN];        /* Host name (option 12): letters, digits, '-', '_', '.'. */
    uint32_t until;                 /* Uptime (s) the lease / offer / block ends. */
} lease_t;

static struct udp_pcb *pcb;
static struct netif *lan;
static lease_t leases[POOL_MAX];
static uint32_t pool_start, pool_size, lease_secs;
static ip4_addr_t dns_server;
static uint32_t n_req, n_bad, n_offer, n_ack, n_nak, n_held, n_decline, n_release, n_full;

static uint32_t now_s(void) { return (uint32_t)(i9_cycles() / CONFIG_CLOCK_FREQUENCY); }

static int live(const lease_t *l, uint32_t now) { return l->state != L_FREE && (int32_t)(l->until - now) > 0; }

/* A slot for mac: the address it asks for (want, host order, 0: none) when free or its own, else
 * the one it has, else the hash's (or the next free one); -1 when the pool is full. */
static int lease_find(const uint8_t *mac, uint32_t want, uint32_t now) {
    int mine = -1;
    for (uint32_t i = 0; i < pool_size; i++)
        if ((leases[i].state == L_OFFERED || leases[i].state == L_BOUND) && !memcmp(leases[i].mac, mac, 6)) {
            mine = (int)i; break;
        }
    int idx = -1;
    uint32_t w = want - pool_start;
    if (want && w < pool_size && (!live(&leases[w], now) || (int)w == mine)) idx = (int)w;
    else if (mine >= 0) idx = mine;
    else {
        uint32_t h = 2166136261u;                       /* FNV-1a of the MAC. */
        for (int k = 0; k < 6; k++) h = (h ^ mac[k]) * 16777619u;
        for (uint32_t k = 0; k < pool_size && idx < 0; k++)
            if (!live(&leases[(h + k) % pool_size], now)) idx = (int)((h + k) % pool_size);
        if (idx < 0) return -1;
    }
    if (mine >= 0 && mine != idx) leases[mine].state = L_FREE;      /* (Moved to what it asked for.) */
    lease_t *l = &leases[idx];
    if (memcmp(l->mac, mac, 6)) { memcpy(l->mac, mac, 6); l->name[0] = 0; }
    if (l->state != L_BOUND || !live(l, now)) { l->state = L_OFFERED; l->until = now + OFFER_HOLD_S; }
    return idx;
}

static uint8_t *opt_find(uint8_t *o, uint8_t *end, uint8_t code) {
    while (o < end && *o != 255) {
        if (*o == 0) { o++; continue; }
        if (o + 2 > end || o + 2 + o[1] > end) return NULL;
        if (*o == code) return o;
        o += 2 + o[1];
    }
    return NULL;
}

static uint32_t opt_ip(uint8_t *o) { return o && o[1] == 4 ? (uint32_t)o[2] << 24 | o[3] << 16 | o[4] << 8 | o[5] : 0; }

static void set_name(lease_t *l, const uint8_t *o) {
    if (!o) return;
    size_t n = 0;
    for (int i = 0; i < o[1] && n < NAME_LEN - 1; i++) {
        char c = (char)o[2 + i];
        l->name[n++] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                       c == '-' || c == '_' || c == '.' ? c : '_';
    }
    l->name[n] = 0;
}

static void recv_cb(void *arg, struct udp_pcb *upcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    static uint8_t m[576];
    (void)arg; (void)upcb; (void)addr; (void)port;
    uint16_t len = pbuf_copy_partial(p, m, sizeof(m), 0);
    pbuf_free(p);
    n_req++;
    if (len < 240 || m[0] != 1 || m[1] != 1 || m[2] != 6) { n_bad++; return; }
    if (m[236] != 99 || m[237] != 130 || m[238] != 83 || m[239] != 99) { n_bad++; return; }
    uint8_t *end = m + len, *t = opt_find(m + 240, end, 53);
    if (!t || t[1] != 1) { n_bad++; return; }
    uint8_t type = t[2], reply;
    if (!portdet_lan_ok()) { n_held++; return; }        /* (Roles not known yet: maybe the upstream.) */
    uint32_t now = now_s(), me = lwip_ntohl(netif_ip4_addr(lan)->addr);
    uint32_t ciaddr = (uint32_t)m[12] << 24 | m[13] << 16 | m[14] << 8 | m[15];
    uint32_t want = opt_ip(opt_find(m + 240, end, 50));
    uint32_t sid = opt_ip(opt_find(m + 240, end, 54));
    const uint8_t *mac = m + 28;
    if (type == 4 || type == 7) {                       /* DECLINE (taken: blocked), RELEASE. */
        uint32_t a = type == 4 ? want : ciaddr, i = a - pool_start;
        if (i >= pool_size || (sid && sid != me)) return;
        lease_t *l = &leases[i];
        if (type == 4) {
            memset(l, 0, sizeof(*l)); l->state = L_DECLINED; l->until = now + lease_secs; n_decline++;
            printf("dhcpd: %lu.%lu.%lu.%lu declined (in use by another host): blocked\n", (unsigned long)(a >> 24),
                   (unsigned long)(a >> 16 & 255), (unsigned long)(a >> 8 & 255), (unsigned long)(a & 255));
        } else if (!memcmp(l->mac, mac, 6)) { l->state = L_FREE; n_release++; }
        return;
    }
    if (type == 3 && sid && sid != me) {                /* Another server's offer taken: ours goes. */
        for (uint32_t i = 0; i < pool_size; i++)
            if (leases[i].state == L_OFFERED && !memcmp(leases[i].mac, mac, 6)) leases[i].state = L_FREE;
        return;
    }
    if (type != 1 && type != 3) return;                 /* (INFORM: ignored.) */
    if (type == 3 && !want) want = ciaddr;              /* (Renewing / rebinding: ciaddr.) */
    int idx = lease_find(mac, want, now);
    if (idx < 0) { if (!n_full++) printf("dhcpd: pool full (no reply; counted from now on)\n"); return; }
    lease_t *l = &leases[idx];
    uint32_t yi = pool_start + (uint32_t)idx;           /* Host order. */
    set_name(l, opt_find(m + 240, end, 12));
    if (type == 1) reply = 2;                           /* DISCOVER -> OFFER */
    else {                                              /* REQUEST -> ACK / NAK */
        reply = (want == yi) ? 5 : 6;
        if (reply == 5) { l->state = L_BOUND; l->until = now + lease_secs; }
    }

    struct pbuf *q = pbuf_alloc(PBUF_TRANSPORT, 300, PBUF_RAM);
    if (!q) return;
    uint8_t *r = q->payload;
    memset(r, 0, 300);
    r[0] = 2; r[1] = 1; r[2] = 6;
    memcpy(r + 4, m + 4, 4);                            /* xid */
    memcpy(r + 10, m + 10, 2);                          /* flags */
    if (reply != 6) { r[16] = yi >> 24; r[17] = yi >> 16; r[18] = yi >> 8; r[19] = yi; }
    memcpy(r + 20, &netif_ip4_addr(lan)->addr, 4);      /* siaddr */
    memcpy(r + 28, m + 28, 16);                         /* chaddr */
    r[236] = 99; r[237] = 130; r[238] = 83; r[239] = 99;
    uint8_t *o = r + 240;
    *o++ = 53; *o++ = 1; *o++ = reply;
    *o++ = 54; *o++ = 4; memcpy(o, &netif_ip4_addr(lan)->addr, 4); o += 4;
    if (reply != 6) {
        *o++ = 51; *o++ = 4; *o++ = lease_secs >> 24; *o++ = lease_secs >> 16; *o++ = lease_secs >> 8; *o++ = lease_secs;
        *o++ = 1;  *o++ = 4; memcpy(o, &netif_ip4_netmask(lan)->addr, 4); o += 4;
        *o++ = 3;  *o++ = 4; memcpy(o, &netif_ip4_addr(lan)->addr, 4); o += 4;
        *o++ = 6;  *o++ = 4; memcpy(o, &dns_server.addr, 4); o += 4;
    }
    *o++ = 255;
    err_t e = udp_sendto_if(pcb, q, IP4_ADDR_BROADCAST, 68, lan);
    pbuf_free(q);
    if (e != ERR_OK) printf("dhcpd: send error %d\n", e);
    if (reply == 2) n_offer++; else if (reply == 5) n_ack++; else n_nak++;
    if (reply == 5) printf("dhcpd: %02x:%02x:%02x:%02x:%02x:%02x -> %lu.%lu.%lu.%lu%s%s\n",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        (unsigned long)(yi >> 24), (unsigned long)(yi >> 16 & 255), (unsigned long)(yi >> 8 & 255),
        (unsigned long)(yi & 255), l->name[0] ? " " : "", l->name);
}

void dhcpd_stats(void) {
    uint32_t now = now_s(), bound = 0;
    for (uint32_t i = 0; i < pool_size; i++) bound += leases[i].state == L_BOUND && live(&leases[i], now);
    printf("dhcpd: %lu requests (%lu malformed, %lu before the port roles were known), %lu offers, %lu acks, "
           "%lu naks, %lu declines, %lu releases, %lu with the pool full; %lu of %lu addresses leased\n",
           (unsigned long)n_req, (unsigned long)n_bad, (unsigned long)n_held, (unsigned long)n_offer,
           (unsigned long)n_ack, (unsigned long)n_nak, (unsigned long)n_decline, (unsigned long)n_release,
           (unsigned long)n_full, (unsigned long)bound, (unsigned long)pool_size);
}

size_t dhcpd_json(char *out, size_t cap) {
    uint32_t now = now_s();
    size_t n = (size_t)snprintf(out, cap, "{\"leases\":[");
    int first = 1;
    for (uint32_t i = 0; i < pool_size && n + 160 < cap; i++) {
        const lease_t *l = &leases[i];
        if (!live(l, now) || l->state == L_OFFERED) continue;
        uint32_t a = pool_start + i;
        const uint8_t *k = l->mac;
        n += (size_t)snprintf(out + n, cap - n,
            "%s{\"ip\":\"%lu.%lu.%lu.%lu\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"name\":\"%s\","
            "\"state\":\"%s\",\"expiresS\":%lu}", first ? "" : ",",
            (unsigned long)(a >> 24), (unsigned long)(a >> 16 & 255), (unsigned long)(a >> 8 & 255),
            (unsigned long)(a & 255), k[0], k[1], k[2], k[3], k[4], k[5], l->name,
            l->state == L_BOUND ? "bound" : "declined", (unsigned long)(l->until - now));
        first = 0;
    }
    if (n + 4 < cap) n += (size_t)snprintf(out + n, cap - n, "]}");
    return n < cap ? n : cap - 1;
}

const uint8_t *i9_lan_mac(uint32_t ip) {
    struct eth_addr *ea;
    const ip4_addr_t *ia;
    ip4_addr_t a;
    a.addr = ip;
    if (lan && etharp_find_addr(lan, &a, &ea, &ia) >= 0) return ea->addr;
    uint32_t i = lwip_ntohl(ip) - pool_start;
    if (i < pool_size && leases[i].state == L_BOUND && live(&leases[i], now_s())) return leases[i].mac;
    return NULL;
}

void dhcpd_start(struct netif *netif, uint32_t first, uint32_t count, uint32_t lease) {
    lan = netif;
    pool_start = first;
    pool_size = count > POOL_MAX ? POOL_MAX : count;
    lease_secs = lease;
    dns_server = *netif_ip4_addr(netif);                /* Our DNS relay. */
    pcb = udp_new();
    err_t e = pcb ? udp_bind(pcb, IP4_ADDR_ANY, 67) : ERR_MEM;
    if (e != ERR_OK) { printf("dhcpd: cannot bind port 67 (%d)\n", e); return; }
    udp_bind_netif(pcb, netif);
    udp_recv(pcb, recv_cb, NULL);
}
