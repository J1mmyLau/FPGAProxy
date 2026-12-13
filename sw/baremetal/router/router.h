/* i9plus bare-metal router firmware: shared declarations. */
#ifndef ROUTER_H
#define ROUTER_H

#include <stdint.h>
#include "lwip/netif.h"
#include "pc_config.h"

uint32_t i9_now_ms(void);
uint64_t i9_cycles(void);
void     i9_sleep_until(uint64_t cycles);   /* WFI until mtime reaches it (thermal throttling). */
uint32_t i9_rand32(void);
void     i9_prof_mark(void);      /* PROFILE builds: start of a transfer's profile window. */

void dhcpd_start(struct netif *lan, uint32_t first_ip_host, uint32_t count, uint32_t lease_secs);
void dhcpd_stats(void);

/* Port roles (portdet.c): the upstream on either port (hw PortSwap crossbar). */
void portdet_start(struct netif *lan, struct netif *wan, const ip4_addr_t *static_gw);
void portdet_relink(void);              /* A PHY's link came back. */
void portdet_stats(void);
int  portdet_lan_ok(void);              /* Roles known: the LAN's DHCP server may answer. */
int  portdet_swapped(void);
int  portdet_known(void);
void portdet_recheck(void);             /* Find the roles again (key SW2). */
void portdet_force_swap(void);          /* Swap by hand; no automatic check until a link comes back. */
/* Keys of the carrier (keys.c). */
void   keys_start(void);
int    keys_safe_mode(void);            /* SW3 held while booting. */
int    keys_set_sim(int mask);          /* Simulation: press keys (control API); <0 on the board. */
size_t keys_json(char *out, size_t cap);
void   i9_led_ack(void);                /* main.c: flash the blue LEDs once (an action done). */
void i9_sntp_kick(void);                /* main.c: ask the NTP server now if the time is not set yet. */
void dnsrelay_start(struct netif *lan, const char *fallback_dns);
extern uint32_t dns_queries, dns_answers;

/* Configuration generations (control.c): connections hold the one they were routed with. */
typedef struct cfg_gen {
    pc_config_t *cfg;
    ip_addr_t    ob_ip[PC_MAX_OUTBOUNDS];     /* Proxy server addresses (resolved). */
    uint8_t      ob_ok[PC_MAX_OUTBOUNDS];
    uint16_t     ob_delay[PC_MAX_OUTBOUNDS];  /* Health checks (probe.c): ms, PC_DELAY_*. */
    uint32_t     refs, id;
} cfg_gen_t;
cfg_gen_t *cfg_current(void);
int  cfg_mode_direct(void);            /* Mode "direct" (PATCH /configs, key SW0). */
void cfg_hold(cfg_gen_t *g);
void cfg_release(cfg_gen_t *g);
int  cfg_install(pc_config_t *cfg, const char **err);   /* Becomes the current generation. */
void cfg_resolve_servers(void);
int  control_start(struct netif *lan);                    /* HTTP API, port 9090. */
void control_stats(void);

/* SPI flash (flash.c). */
int  flash_save_config(const char *text, size_t len);   /* 0: written and verified. */
int  flash_writable(void);
const char *flash_config_text(void);                     /* Stored configuration, NULL if none. */

/* Health checks of url-test / fallback groups (probe.c). */
void probe_poll(int wan_ready);
void probe_kick(void);                  /* A proxy connection failed: check soon. */
void probe_stats(void);

int  proxy_start(struct netif *lan, struct netif *wan);
void proxy_poll(void);
void proxy_stats(void);
uint32_t proxy_activity(uint32_t *bytes);   /* Connections open; *bytes: payload moved. */
void proxy_close_all(void);
int  proxy_close_one(const char *id);
size_t proxy_conns_json(char *out, size_t cap, uint64_t *up, uint64_t *down);
void *pc_alloc(size_t size);
void pc_free(void *p);
int  i9_rx_pressure(void);        /* MAC RX buffers running low (netif_ethdma.c). */

/* UDP (udp_proxy.c). */
int  udp_proxy_start(struct netif *lan, struct netif *wan);
void udp_proxy_poll(void);
void udp_proxy_stats(void);
int  udp_proxy_evict(int n);           /* Free up to n idle flows (memory for TCP); returns how many. */
int  i9_udp_enabled(void);
/* ICMP echo NAT (nat_icmp.c). */
void icmp_nat_start(struct netif *lan, struct netif *wan);
void icmp_nat_stats(uint32_t *ping_req, uint32_t *ping_rep, uint32_t *ip_out, uint32_t *ip_in);

/* Name the DNS relay last resolved to this address (network order), NULL if none. */
const char *i9_dns_name(uint32_t ip);
/* Same, NULL also when other names resolved to it too; *seen: known at all. */
const char *i9_dns_name_sole(uint32_t ip, int *seen);

/* DIRECT TCP by NAT (tcp_nat.c). */
void tcp_nat_start(struct netif *lan, struct netif *wan);
int  tcp_nat_input(struct pbuf *p, struct netif *inp);   /* 1: taken (forwarded or dropped). */
int  tcp_nat_icmp(struct pbuf *p, struct netif *inp);    /* ICMP error about a NAT flow: 1 taken. */
void tcp_nat_poll(void);
void tcp_nat_stats(void);
void tcp_nat_flush(void);

/* X25519 engine (x25519_hw.c): boot self-test, then pc_x25519() uses it. Microseconds per scalar
 * multiplication measured at boot (0: no engine). */
void x25519_hw_init(int against_sw);   /* against_sw: also time / compare the software ladder. */
extern int x25519_hw_us, x25519_sw_us;
void sha256_hw_init(void);               /* SHA-256 engine: self-test against the software, then used. */
extern int sha256_hw_cycles, sha256_sw_cycles;   /* Per block (boot measurement; 0: no engine). */

#endif
