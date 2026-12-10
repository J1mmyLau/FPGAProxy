/* DNS relay: LAN queries (to the router or hijacked to any address) -> upstream resolver.
 * The A records of the answers are remembered (address -> queried name), so that domain rules
 * also apply to connections that carry no name of their own (UDP, non-TLS/HTTP TCP). */
#include <string.h>
#include "lwip/udp.h"
#include "lwip/ip.h"
#include "lwip/dns.h"
#include "router.h"

#define NMAP 64

typedef struct {
    uint8_t   used;
    uint16_t  orig_id, new_id, cport;
    ip_addr_t client, local;
    uint32_t  ts;
} dmap_t;

static struct udp_pcb *lan_pcb, *wan_pcb;
static struct netif *lan;
static dmap_t map[NMAP];
static uint16_t next_id = 0x1000;
static ip_addr_t fallback;
uint32_t dns_queries, dns_answers;

/* Address -> name cache (open addressing, short probe window, oldest entry replaced). */
#define NCACHE 1024
#define PROBE  8
typedef struct { uint32_t ip, ts; uint8_t multi; char name[63]; } dname_t;   /* multi: several names. */
static dname_t cache[NCACHE];

static unsigned slot_of(uint32_t ip) { ip *= 0x9e3779b1u; return ip >> 22; }   /* 10 bits */

static dname_t *find(uint32_t ip) {
    for (unsigned i = 0, h = slot_of(ip); i < PROBE; i++) {
        dname_t *e = &cache[(h + i) % NCACHE];
        if (e->ip == ip && e->name[0]) return e;
    }
    return NULL;
}

const char *i9_dns_name(uint32_t ip) {
    dname_t *e = find(ip);
    return e ? e->name : NULL;
}

/* The name, unless the address was also given for other names (shared hosting / CDN: the client
 * may mean any of them). *seen: the address is known at all. */
const char *i9_dns_name_sole(uint32_t ip, int *seen) {
    dname_t *e = find(ip);
    *seen = e != NULL;
    return e && !e->multi ? e->name : NULL;
}

static void learn(uint32_t ip, const char *name) {
    dname_t *best = NULL;
    for (unsigned i = 0, h = slot_of(ip); i < PROBE; i++) {
        dname_t *e = &cache[(h + i) % NCACHE];
        if (e->ip == ip || !e->name[0]) { best = e; break; }
        if (!best || (int32_t)(e->ts - best->ts) < 0) best = e;
    }
    if (best->ip != ip || !best->name[0]) best->multi = 0;
    else if (strncmp(best->name, name, sizeof(best->name) - 1)) best->multi = 1;
    best->ip = ip; best->ts = i9_now_ms();
    strncpy(best->name, name, sizeof(best->name) - 1);
    best->name[sizeof(best->name) - 1] = 0;
}

static size_t skip_name(const uint8_t *m, size_t len, size_t off) {
    while (off < len) {
        uint8_t l = m[off];
        if ((l & 0xc0) == 0xc0) return off + 2;
        if (l == 0) return off + 1;
        off += 1u + l;
    }
    return len + 1;
}

static void parse_answer(const uint8_t *m, size_t len) {
    char q[64];
    size_t off = 12, k = 0;
    if (len < 12 || (m[4] << 8 | m[5]) != 1) return;
    unsigned an = (unsigned)(m[6] << 8 | m[7]);
    while (off < len && m[off]) {                            /* Question name. */
        unsigned l = m[off];
        if ((l & 0xc0) || off + 1 + l > len || k + l + 2 > sizeof(q)) return;
        if (k) q[k++] = '.';
        for (unsigned i = 0; i < l; i++) {
            char ch = (char)m[off + 1 + i];
            q[k++] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
        }
        off += 1 + l;
    }
    q[k] = 0;
    off += 1 + 4;
    for (unsigned i = 0; i < an && off < len; i++) {
        off = skip_name(m, len, off);
        if (off + 10 > len) return;
        unsigned type = (unsigned)(m[off] << 8 | m[off + 1]), rdlen = (unsigned)(m[off + 8] << 8 | m[off + 9]);
        off += 10;
        if (off + rdlen > len) return;
        if (type == 1 && rdlen == 4 && k) { uint32_t ip; memcpy(&ip, m + off, 4); learn(ip, q); }
        off += rdlen;
    }
}

static void from_upstream(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)pcb; (void)addr; (void)port;
    static uint8_t msg[1500];
    uint16_t id;
    if (p->len < 12) { pbuf_free(p); return; }
    parse_answer(msg, pbuf_copy_partial(p, msg, sizeof(msg), 0));
    memcpy(&id, p->payload, 2);
    for (int i = 0; i < NMAP; i++) {
        if (map[i].used && map[i].new_id == id) {
            memcpy(p->payload, &map[i].orig_id, 2);
            udp_sendto_if_src(lan_pcb, p, &map[i].client, map[i].cport, lan, &map[i].local);
            map[i].used = 0;
            dns_answers++;
            break;
        }
    }
    pbuf_free(p);
}

static void from_lan(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
    (void)arg; (void)pcb;
    if (p->len < 12) { pbuf_free(p); return; }
    int slot = -1;
    uint32_t now = i9_now_ms();
    for (int i = 0; i < NMAP; i++)
        if (!map[i].used || now - map[i].ts > 5000) { slot = i; break; }
    if (slot < 0) { pbuf_free(p); return; }
    dmap_t *e = &map[slot];
    e->used = 1; e->ts = now;
    memcpy(&e->orig_id, p->payload, 2);
    e->new_id = next_id++;
    e->client = *addr; e->cport = port;
    ip_addr_copy(e->local, *ip_current_dest_addr());   /* Answer from the address the client asked. */
    memcpy(p->payload, &e->new_id, 2);
    const ip_addr_t *up = dns_getserver(0);
    if (!up || ip_addr_isany(up)) up = &fallback;
    udp_sendto(wan_pcb, p, up, 53);
    dns_queries++;
    pbuf_free(p);
}

void dnsrelay_start(struct netif *lan_netif, const char *fallback_dns) {
    lan = lan_netif;
    ipaddr_aton(fallback_dns, &fallback);
    lan_pcb = udp_new();
    udp_bind(lan_pcb, IP_ADDR_ANY, 53);
    udp_bind_netif(lan_pcb, lan_netif);
    udp_recv(lan_pcb, from_lan, NULL);
    wan_pcb = udp_new();
    if (netif_default) udp_bind_netif(wan_pcb, netif_default);    /* WAN: LAN datagrams never match. */
    udp_bind(wan_pcb, IP_ADDR_ANY, 0);
    udp_recv(wan_pcb, from_upstream, NULL);
}
