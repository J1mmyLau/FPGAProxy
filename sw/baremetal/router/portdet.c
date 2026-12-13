/* Port roles: either port can take the upstream.
 *
 * ethdma0 is the LAN (static 192.168.10.1, DHCP server), ethdma1 the WAN; the crossbar in front of
 * the DMA engines (CSR "ethswap", hw/ethdma.py PortSwap) puts PHY 0 or PHY 1 behind each, so the
 * buffers, FIFOs and NAT fast path directions sized for each role follow the cables.
 *
 * At boot, and when a link comes up again, the LAN side is probed for an upstream: a DHCP DISCOVER
 * (with a static WAN: an ARP probe for the gateway) every PROBE_MS. An answer there means the cables
 * are the other way round: the PHYs are swapped and the WAN starts over. The roles are known once
 * the WAN is bound (DHCP lease / the gateway answers ARP), or after HOLD_MS without an upstream
 * answer on either side (no upstream: the LAN is served, the LAN side is still probed, slower).
 * Until then the LAN's DHCP server stays silent: an upstream network must never get our leases.
 * A DHCP reply from some other server seen on the LAN side starts a new round. */
#include <string.h>
#include <stdio.h>
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "lwip/etharp.h"
#include "lwip/dhcp.h"
#include "lwip/prot/dhcp.h"
#include "lwip/inet_chksum.h"
#include "netif/ethernet.h"
#include "router.h"
#include <generated/csr.h>

#define PROBE_MS      2000      /* LAN-side probes while the roles are not known. */
#define IDLE_PROBE_MS 30000     /* ...once known without a WAN (an upstream may come up later). */
#define HOLD_MS       60000     /* No upstream answer anywhere: serve the LAN after this. */
#define TICK_MS       50
#define MAX_SWAPS     3         /* Per round (upstreams on both ports: settle on one). */

enum { PD_PROBING, PD_KNOWN };
static struct netif *lan, *wan;
static ip4_addr_t gw;                   /* Static WAN's gateway (0: DHCP WAN). */
static int state = PD_PROBING, swapped, swaps, upstream_seen, foreign_seen, manual;
static uint32_t t_round, t_probe, xid, n_swaps_total, n_rounds;
static netif_input_fn lan_input_next;

int portdet_lan_ok(void) { return state == PD_KNOWN; }
int portdet_swapped(void) { return swapped; }
int portdet_known(void)   { return state == PD_KNOWN; }

static int wan_ok(void) {
    if (gw.addr) {
        struct eth_addr *e; const ip4_addr_t *a;
        return etharp_find_addr(wan, &gw, &e, &a) >= 0;
    }
    /* An offer is enough: the upstream is on this port (BOUND comes seconds later, after the address
     * conflict check, and the LAN's DHCP server waits for the roles). */
    struct dhcp *d = netif_dhcp_data(wan);
    if (!d) return 0;
    switch (d->state) {
    case DHCP_STATE_REQUESTING: case DHCP_STATE_CHECKING: case DHCP_STATE_BOUND:
    case DHCP_STATE_RENEWING: case DHCP_STATE_REBINDING: return 1;
    default: return 0;
    }
}

/* DHCP DISCOVER from the LAN MAC (broadcast reply asked), or an ARP probe (sender 0.0.0.0) for the
 * static WAN's gateway, out of the LAN side. */
static void send_probe(void) {
    t_probe = i9_now_ms();
    if (gw.addr) {
        struct pbuf *p = pbuf_alloc(PBUF_LINK, 28, PBUF_RAM);
        if (!p) return;
        uint8_t *a = p->payload;
        memset(a, 0, 28);
        a[1] = 1; a[2] = 8; a[4] = 6; a[5] = 4; a[7] = 1;               /* Ethernet / IPv4, request */
        memcpy(a + 8, lan->hwaddr, 6);
        memcpy(a + 24, &gw.addr, 4);
        ethernet_output(lan, p, (const struct eth_addr *)lan->hwaddr, &ethbroadcast, ETHTYPE_ARP);
        pbuf_free(p);
        etharp_request(wan, &gw);                                       /* (wan_ok() looks for it.) */
        return;
    }
    enum { BOOTP = 300, LEN = 20 + 8 + BOOTP };
    struct pbuf *p = pbuf_alloc(PBUF_IP, LEN, PBUF_RAM);
    if (!p) return;
    uint8_t *ip = p->payload, *u = ip + 20, *b = u + 8;
    memset(ip, 0, LEN);
    ip[0] = 0x45; ip[2] = LEN >> 8; ip[3] = LEN & 255; ip[8] = 64; ip[9] = 17;
    memset(ip + 16, 255, 4);                                            /* 0.0.0.0 -> 255.255.255.255 */
    uint16_t c = inet_chksum(ip, 20);
    memcpy(ip + 10, &c, 2);
    u[1] = 68; u[3] = 67; u[4] = (8 + BOOTP) >> 8; u[5] = (8 + BOOTP) & 255;
    xid = i9_rand32();
    b[0] = 1; b[1] = 1; b[2] = 6; memcpy(b + 4, &xid, 4); b[10] = 0x80;  /* Broadcast reply. */
    memcpy(b + 28, lan->hwaddr, 6);
    b[236] = 99; b[237] = 130; b[238] = 83; b[239] = 99;
    uint8_t *o = b + 240;
    *o++ = 53; *o++ = 1; *o++ = 1;                                      /* DISCOVER */
    *o++ = 55; *o++ = 2; *o++ = 1; *o++ = 3;
    *o++ = 255;
    ethernet_output(lan, p, (const struct eth_addr *)lan->hwaddr, &ethbroadcast, ETHTYPE_IP);
    pbuf_free(p);
}

static void new_round(const char *why) {
    if (state == PD_KNOWN) printf("ports: %s: checking where the upstream is\n", why);
    state = PD_PROBING;
    t_round = i9_now_ms();
    swaps = upstream_seen = foreign_seen = 0;
    n_rounds++;
    send_probe();
}

static void swap_ports(void) {
    swapped ^= 1;
#ifdef CSR_ETHSWAP_BASE
    ethswap_swap_write((uint32_t)swapped);
#endif
    swaps++; n_swaps_total++;
    printf("ports: upstream answered on the LAN side: swapped (WAN on PHY %d, LAN on PHY %d)\n",
        swapped ? 0 : 1, swapped ? 1 : 0);
    etharp_cleanup_netif(lan);
    etharp_cleanup_netif(wan);
    proxy_close_all();
    if (!gw.addr) { dhcp_release_and_stop(wan); dhcp_start(wan); }
    upstream_seen = 0;
    t_round = i9_now_ms();
    send_probe();
}

static void known(const char *how) {
    i9_sntp_kick();                     /* (The first query may have gone out of the other port.) */
    state = PD_KNOWN;
    printf("ports: %s: WAN on PHY %d, LAN on PHY %d%s\n", how, swapped ? 0 : 1, swapped ? 1 : 0,
        swapped ? " (swapped)" : "");
}

static void tick(void *arg) {
    (void)arg;
    uint32_t now = i9_now_ms();
    if (state == PD_PROBING) {
        if (wan_ok()) known(gw.addr ? "WAN gateway answers" : "WAN DHCP offer");
        else if (upstream_seen && swaps < MAX_SWAPS) swap_ports();
        else if (now - t_round >= HOLD_MS) known("no upstream answer, LAN served");
        else if (now - t_probe >= PROBE_MS) send_probe();
    } else if (manual) {
        upstream_seen = foreign_seen = 0;               /* (Swapped by hand: left alone.) */
    } else {
        if (foreign_seen) new_round("another DHCP server on the LAN side");
        else if (upstream_seen && !wan_ok()) new_round("upstream answered on the LAN side");
        else if (!wan_ok() && now - t_probe >= IDLE_PROBE_MS) send_probe();
        upstream_seen = foreign_seen = 0;
    }
    sys_timeout(TICK_MS, tick, NULL);
}

/* LAN input: answers to the probes, and DHCP replies of other servers (before ethernet_input). */
static err_t lan_input(struct pbuf *p, struct netif *n) {
    const uint8_t *f = (const uint8_t *)p->payload + ETH_PAD_SIZE;
    uint16_t len = p->len >= ETH_PAD_SIZE ? (uint16_t)(p->len - ETH_PAD_SIZE) : 0;
    if (len >= 42 && f[12] == 0x08) {
        if (f[13] == 0x06) {                                            /* ARP reply from the gateway */
            if (gw.addr && f[21] == 2 && !memcmp(f + 28, &gw.addr, 4) && !memcmp(f + 32, lan->hwaddr, 6))
                upstream_seen = 1;
        } else if (f[13] == 0x00 && f[23] == 17 && len >= 14 + 20 + 8 + 240 && (f[14] & 15) == 5 &&
                   f[34] == 0 && f[35] == 67 && f[36] == 0 && f[37] == 68 && f[42] == 2) {
            const uint8_t *b = f + 42;                                  /* BOOTP reply */
            if (!gw.addr && !memcmp(b + 4, &xid, 4) && !memcmp(b + 28, lan->hwaddr, 6)) upstream_seen = 1;
            else if (memcmp(f + 6, lan->hwaddr, 6)) foreign_seen = 1;
        }
    }
    return lan_input_next(p, n);
}

/* A PHY's link came back (main.c phy_poll): the cables may have moved. */
void portdet_relink(void) {
    if (state != PD_KNOWN) return;
    manual = 0;
    if (!gw.addr) { netif_set_link_down(wan); netif_set_link_up(wan); }   /* DHCP: confirm the lease. */
    new_round("a link came up");
}

/* Keys (keys.c): SW2 short, find the roles again; SW2 long, swap by hand. */
void portdet_recheck(void) {
#ifdef CSR_ETHSWAP_BASE
    manual = 0;
    new_round("key SW2");
#endif
}
void portdet_force_swap(void) {
#ifdef CSR_ETHSWAP_BASE
    swap_ports();
    manual = 1;
    known("swapped by hand");
#endif
}

void portdet_start(struct netif *lan_if, struct netif *wan_if, const ip4_addr_t *static_gw) {
    lan = lan_if; wan = wan_if;
    gw.addr = static_gw ? static_gw->addr : 0;
#ifdef CSR_ETHSWAP_BASE
    ethswap_swap_write(0);
#else
    state = PD_KNOWN;                   /* (No crossbar: the roles are fixed.) */
    printf("ports: fixed (WAN on PHY 1)\n");
    return;
#endif
    lan_input_next = lan->input;
    lan->input = lan_input;
    new_round("boot");
    sys_timeout(TICK_MS, tick, NULL);
}

void portdet_stats(void) {
    printf("ports: %s, WAN on PHY %d, %lu rounds, %lu swaps\n", state == PD_KNOWN ? "known" : "probing",
        swapped ? 0 : 1, (unsigned long)n_rounds, (unsigned long)n_swaps_total);
}
