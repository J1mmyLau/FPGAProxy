/* Host test of the LAN DHCP server (dhcpd.c) against stubs of the lwIP calls it makes.
 * On the build host (patched lwIP from a firmware build, e.g. build/sim-e2e-vexii/lwip):
 *   mkdir -p /tmp/t/generated && echo '#define CONFIG_CLOCK_FREQUENCY 100000000' > /tmp/t/generated/soc.h
 *   gcc -Wall -I/tmp/t -I. -I../../proxy/core -I<build>/lwip/src/include test_dhcpd.c dhcpd.c -o /tmp/t/dhcpd
 *   /tmp/t/dhcpd && /tmp/t/dhcpd after-reboot */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/udp.h"
#include "lwip/etharp.h"
#include "router.h"

/* Stubs ---------------------------------------------------------------------------------------- */
const ip_addr_t ip_addr_any = IPADDR4_INIT(IPADDR_ANY);
const ip_addr_t ip_addr_broadcast = IPADDR4_INIT(IPADDR_BROADCAST);
static uint64_t cycles;
uint64_t i9_cycles(void) { return cycles; }
int portdet_lan_ok(void) { return 1; }
void i9_assert_fail(const char *m, const char *f, int l) { printf("assert %s %s:%d\n", m, f, l); exit(1); }
static struct udp_pcb the_pcb;
static udp_recv_fn recv_fn;
struct udp_pcb *udp_new(void) { return &the_pcb; }
err_t udp_bind(struct udp_pcb *p, const ip_addr_t *a, u16_t port) { (void)p; (void)a; (void)port; return ERR_OK; }
void udp_bind_netif(struct udp_pcb *p, const struct netif *n) { (void)p; (void)n; }
void udp_recv(struct udp_pcb *p, udp_recv_fn fn, void *arg) { (void)p; (void)arg; recv_fn = fn; }
struct pbuf *pbuf_alloc(pbuf_layer l, u16_t len, pbuf_type t) {
    (void)l; (void)t;
    struct pbuf *p = calloc(1, sizeof(*p) + len);
    p->payload = p + 1; p->len = p->tot_len = len;
    return p;
}
u8_t pbuf_free(struct pbuf *p) { free(p); return 1; }
u16_t pbuf_copy_partial(const struct pbuf *p, void *d, u16_t n, u16_t off) {
    u16_t k = p->len - off < n ? p->len - off : n;
    memcpy(d, (const u8_t *)p->payload + off, k);
    return k;
}
static uint8_t reply[300]; static int replied;
err_t udp_sendto_if(struct udp_pcb *p, struct pbuf *q, const ip_addr_t *a, u16_t port, struct netif *n) {
    (void)p; (void)a; (void)port; (void)n;
    memcpy(reply, q->payload, 300); replied = 1;
    return ERR_OK;
}
ssize_t etharp_find_addr(struct netif *n, const ip4_addr_t *a, struct eth_addr **e, const ip4_addr_t **i) {
    (void)n; (void)a; (void)e; (void)i; return -1;
}

/* Driver --------------------------------------------------------------------------------------- */
static struct netif lan;
static int fails;
#define CHECK(c, ...) do { int _ok = (c); printf("%s ", _ok ? "PASS" : "FAIL"); printf(__VA_ARGS__); \
    printf("\n"); if (!_ok) fails++; } while (0)
#define IP(d) (0xc0a80a00u | (d))          /* 192.168.10.d */
#define ROUTER IP(1)

/* One request (type 1 DISCOVER, 3 REQUEST, 4 DECLINE, 7 RELEASE) from MAC ..:..:m; returns the
 * reply's type (2 OFFER, 5 ACK, 6 NAK; 0: none) and its address in *yi. */
static int req(int type, uint8_t m, uint32_t want, uint32_t ciaddr, uint32_t sid, const char *name, uint32_t *yi) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, 300, PBUF_RAM);
    uint8_t *b = p->payload, *o = b + 240;
    memset(b, 0, 300);
    b[0] = 1; b[1] = 1; b[2] = 6; b[4] = m;
    b[12] = ciaddr >> 24; b[13] = ciaddr >> 16; b[14] = ciaddr >> 8; b[15] = ciaddr;
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, m};
    memcpy(b + 28, mac, 6);
    b[236] = 99; b[237] = 130; b[238] = 83; b[239] = 99;
    *o++ = 53; *o++ = 1; *o++ = (uint8_t)type;
    if (want) { *o++ = 50; *o++ = 4; *o++ = want >> 24; *o++ = want >> 16; *o++ = want >> 8; *o++ = want; }
    if (sid)  { *o++ = 54; *o++ = 4; *o++ = sid >> 24;  *o++ = sid >> 16;  *o++ = sid >> 8;  *o++ = sid; }
    if (name) { size_t l = strlen(name); *o++ = 12; *o++ = (uint8_t)l; memcpy(o, name, l); o += l; }
    *o++ = 255;
    replied = 0;
    recv_fn(NULL, &the_pcb, p, NULL, 68);
    if (!replied) return 0;
    if (yi) *yi = (uint32_t)reply[16] << 24 | reply[17] << 16 | reply[18] << 8 | reply[19];
    return reply[242];
}

/* DISCOVER + REQUEST of what was offered: the address bound (0: none). */
static uint32_t lease(uint8_t m, uint32_t want, const char *name) {
    uint32_t yi = 0, y2 = 0;
    if (req(1, m, want, 0, 0, name, &yi) != 2) return 0;
    return req(3, m, yi, 0, ROUTER, name, &y2) == 5 && y2 == yi ? yi : 0;
}

/* The slot a MAC hashes to (FNV-1a): where it lands in an empty pool, after every reboot. */
static uint32_t hash_ip(uint8_t m) {
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, m};
    uint32_t h = 2166136261u;
    for (int k = 0; k < 6; k++) h = (h ^ mac[k]) * 16777619u;
    return IP(100 + h % 100);
}

int main(int argc, char **argv) {
    ip4_addr_t a, mask, gw;
    IP4_ADDR(&a, 192, 168, 10, 1); IP4_ADDR(&mask, 255, 255, 255, 0); IP4_ADDR(&gw, 0, 0, 0, 0);
    lan.ip_addr.addr = a.addr; lan.netmask.addr = mask.addr; lan.gw.addr = gw.addr;
    dhcpd_start(&lan, IP(100), 100, 43200);
    cycles = 1000ull * 100000000;           /* (Uptime 1000 s.) */
    if (argc > 1 && !strcmp(argv[1], "after-reboot")) {
        /* After a reboot (the leases live in RAM: run again): the old addresses, asked for or by hash. */
        uint32_t y = 0;
        CHECK(lease(0xa, 0, NULL) == hash_ip(0xa), "DISCOVER with nothing asked: the MAC's hash slot again");
        CHECK(req(3, 0x10, IP(150), 0, 0, NULL, &y) == 5 && y == IP(150), "INIT-REBOOT: keeps 192.168.10.150");
        CHECK(req(3, 0x11, 0, IP(151), 0, NULL, &y) == 5 && y == IP(151), "renewing (ciaddr): keeps 192.168.10.151");
        CHECK(req(3, 0x12, IP(150), 0, 0, NULL, &y) == 6, "another MAC asking for a leased address: NAK");
        printf("RESULT: %s\n", fails ? "FAIL" : "ALL PASS");
        return fails ? 1 : 0;
    }
    uint32_t xa = lease(0xa, 0, "phone"), xb = lease(0xb, 0, "tv box");
    CHECK(xa == hash_ip(0xa) && xb >= IP(100) && xb < IP(200) && xa != xb, "two leases (%u: the hash slot, %u)",
          (unsigned)(xa & 255), (unsigned)(xb & 255));
    CHECK(lease(0xa, 0, NULL) == xa, "the same MAC: the same address");
    uint32_t y = 0;
    CHECK(req(3, 0xc, xa, 0, ROUTER, NULL, &y) == 6, "requesting another MAC's address: NAK");
    CHECK(lease(0xc, xa, NULL) != xa, "DISCOVER asking for a leased address: another one");
    CHECK(lease(0xd, IP(160), NULL) == IP(160), "DISCOVER asking for a free address: that one");
    const uint8_t *k = i9_lan_mac(lwip_htonl(IP(160)));
    CHECK(k && k[5] == 0xd, "i9_lan_mac: the MAC from the lease (no ARP entry)");
    CHECK(i9_lan_mac(lwip_htonl(IP(199))) == NULL, "i9_lan_mac: unknown address: NULL");
    CHECK(req(3, 0xe, 0, IP(161), 0, NULL, &y) == 5 && y == IP(161), "renewing a free address after a reboot: ACK");
    CHECK(req(3, 0xe, IP(162), 0, IP(9), NULL, &y) == 0, "another server chosen: no reply");
    char json[16384];
    dhcpd_json(json, sizeof(json));
    CHECK(strstr(json, "\"name\":\"phone\"") && strstr(json, "\"name\":\"tv_box\""), "host names kept (sanitized)");
    /* DECLINE: the address is in use by someone else: blocked, not offered again. */
    uint32_t xf = 0;
    CHECK(req(1, 0xf, 0, 0, 0, NULL, &xf) == 2, "offer to f (%u)", (unsigned)(xf & 255));
    CHECK(req(4, 0xf, xf, 0, ROUTER, NULL, NULL) == 0, "DECLINE: no reply");
    uint32_t xf2 = lease(0xf, 0, NULL);
    CHECK(xf2 && xf2 != xf, "after DECLINE: another address (%u)", (unsigned)(xf2 & 255));
    dhcpd_json(json, sizeof(json));
    CHECK(strstr(json, "\"state\":\"declined\"") != NULL, "declined address listed");
    CHECK(lease(0x20, xf, NULL) != xf, "declined address not given while blocked");
    /* RELEASE frees it for another MAC. */
    CHECK(req(7, 0xa, 0, xa, ROUTER, NULL, NULL) == 0 && lease(0x21, xa, NULL) == xa, "RELEASE: the address free again");
    /* Expiry: a lease not renewed in its time goes; an offer not taken goes after 60 s. */
    CHECK(req(1, 0x22, IP(170), 0, 0, NULL, &y) == 2 && y == IP(170), "offer 170 to 0x22");
    CHECK(lease(0x23, IP(170), NULL) != IP(170), "offered address held");
    cycles += 61ull * 100000000;
    CHECK(lease(0x24, IP(170), NULL) == IP(170), "offer not taken in 60 s: free");
    cycles += 43201ull * 100000000;
    CHECK(lease(0x25, xb, NULL) == xb, "lease not renewed: free after its time");
    /* A full pool: no offer. */
    int n = 0;
    for (int m = 0x30; m < 0x30 + 120; m++) n += lease((uint8_t)m, 0, NULL) != 0;
    CHECK(n < 120 && req(1, 0xff, 0, 0, 0, NULL, &y) == 0, "pool full: %d leases more, then no offer", n);
    printf("RESULT: %s\n", fails ? "FAIL" : "ALL PASS");
    return fails ? 1 : 0;
}
