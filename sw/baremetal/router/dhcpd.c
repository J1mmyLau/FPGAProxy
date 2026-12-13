/* Minimal DHCP server for the LAN port (DISCOVER/OFFER, REQUEST/ACK/NAK, per-MAC leases). */
#include <string.h>
#include <stdio.h>
#include "lwip/udp.h"
#include "lwip/netif.h"
#include "lwip/ip4_addr.h"
#include "router.h"

#define POOL_MAX 128

typedef struct { uint8_t mac[6]; uint8_t used; } lease_t;

static struct udp_pcb *pcb;
static struct netif *lan;
static lease_t leases[POOL_MAX];
static uint32_t pool_start, pool_size, lease_secs;
static ip4_addr_t dns_server;
static uint32_t n_req, n_bad, n_offer, n_ack, n_nak, n_held;

static int lease_find(const uint8_t *mac) {
    int free_idx = -1;
    for (uint32_t i = 0; i < pool_size; i++) {
        if (leases[i].used && !memcmp(leases[i].mac, mac, 6)) return (int)i;
        if (!leases[i].used && free_idx < 0) free_idx = (int)i;
    }
    if (free_idx >= 0) { leases[free_idx].used = 1; memcpy(leases[free_idx].mac, mac, 6); }
    return free_idx;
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

static void recv_cb(void *arg, struct udp_pcb *upcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    static uint8_t m[576];
    (void)arg; (void)upcb; (void)addr; (void)port;
    uint16_t len = pbuf_copy_partial(p, m, sizeof(m), 0);
    pbuf_free(p);
    n_req++;
    if (len < 240 || m[0] != 1 || m[1] != 1 || m[2] != 6) { n_bad++; return; }
    if (m[236] != 99 || m[237] != 130 || m[238] != 83 || m[239] != 99) { n_bad++; return; }
    uint8_t *t = opt_find(m + 240, m + len, 53);
    if (!t || t[1] != 1) { n_bad++; return; }
    uint8_t type = t[2], reply;
    if (!portdet_lan_ok()) { n_held++; return; }        /* (Roles not known yet: maybe the upstream.) */
    int idx = lease_find(m + 28);
    if (idx < 0) return;
    uint32_t yi = pool_start + (uint32_t)idx;           /* Host order. */
    if (type == 1) reply = 2;                           /* DISCOVER -> OFFER */
    else if (type == 3) {                               /* REQUEST -> ACK / NAK */
        uint8_t *rq = opt_find(m + 240, m + len, 50);
        uint32_t want = rq && rq[1] == 4 ? ((uint32_t)rq[2] << 24 | rq[3] << 16 | rq[4] << 8 | rq[5])
                                         : ((uint32_t)m[12] << 24 | m[13] << 16 | m[14] << 8 | m[15]);
        reply = (want == yi) ? 5 : 6;
    } else return;                                      /* RELEASE/INFORM/DECLINE: ignored. */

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
    if (reply == 5) printf("dhcpd: %02x:%02x:%02x:%02x:%02x:%02x -> %lu.%lu.%lu.%lu\n",
        m[28], m[29], m[30], m[31], m[32], m[33],
        (unsigned long)(yi >> 24), (unsigned long)(yi >> 16 & 255), (unsigned long)(yi >> 8 & 255),
        (unsigned long)(yi & 255));
}

void dhcpd_stats(void) {
    printf("dhcpd: %lu requests (%lu malformed, %lu before the port roles were known), %lu offers, %lu acks, %lu naks\n",
           (unsigned long)n_req, (unsigned long)n_bad, (unsigned long)n_held, (unsigned long)n_offer,
           (unsigned long)n_ack, (unsigned long)n_nak);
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
