/* i9plus bare-metal router firmware: shared declarations. */
#ifndef ROUTER_H
#define ROUTER_H

#include <stddef.h>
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
size_t dhcpd_json(char *out, size_t cap);             /* GET /dhcp: the leases. */
/* The MAC of a LAN address (network order): the ARP table's, else its lease's; NULL if unknown. */
const uint8_t *i9_lan_mac(uint32_t ip);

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
/* RSA engine (rsa_hw.c): boot self-test against the software (full: 2048 and 4096 bits, else 1024),
 * then the RSA verifications (pc_rsa_hw) use it. Boot measurement (0: no engine), operations run. */
void rsa_hw_init(int full);
extern int rsa_hw_us, rsa_sw_us, rsa_hw_bits;
extern uint32_t rsa_hw_ops, rsa_r2_hits;   /* Operations on the engine; of them with R^2 cached. */
extern int sha256_hw_cycles, sha256_sw_cycles;   /* Per block (boot measurement; 0: no engine). */

/* main.c: watchdog. The last reset it (or a trap) made, kind 0: none since power-up. */
/* I9_RESET_ASSERT (lwIP, arch/cc.h): cause = the file name, ra = the message (pointers into the
 * firmware's .rodata, the same image after the reboot), tval = the line, epc = the caller.
 * I9_RESET_HW: a reset nobody recorded (the hardware watchdog: the CPU stuck on the bus, where no
 * interrupt is taken), up_s = the uptime then (within a second). */
enum { I9_RESET_NONE, I9_RESET_TRAP, I9_RESET_HANG, I9_RESET_ASSERT, I9_RESET_HW };
const char *i9_reset_str(uint32_t p);       /* A string of the record (cause/ra of an assert), or NULL. */
const char *i9_reset_file(uint32_t p);      /* i9_reset_str without the directories (a file name). */
void i9_log_parts(const char **p, uint32_t *n, int *gap);   /* GET /debug/console (main.c). */
const char *i9_reset_kind(uint32_t kind);   /* "trap", "hang", "assert", "hardware". */
typedef struct { uint32_t kind, cause, epc, tval, ra, up_s, heap_kb, conns; } i9_reset_info_t;
extern i9_reset_info_t i9_last_reset;
extern uint32_t i9_auto_resets;             /* Resets by the watchdog / traps since power-up. */
extern uint32_t i9_partial_total;           /* soc_rst that reached the CPU only (main.c soc_reset). */
uint32_t i9_uptime_s(void);
void     i9_wdog_kick(void);                /* Long operations in the main loop (flash erase). */
int      i9_wdog_hw(void);                  /* 1: the hardware watchdog is on as well. */
enum { I9_RESTART = 1, I9_RESTART_TRAP, I9_RESTART_HANG, I9_RESTART_ASSERT, I9_RESTART_HWHANG };
void     i9_restart_request(int what);      /* Control API: reset (or a fault test) shortly. */

#endif
