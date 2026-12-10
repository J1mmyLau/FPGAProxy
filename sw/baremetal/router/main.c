/*
 * i9plus bare-metal proxy router: lwIP + proxy-core + FPGA AEAD engine.
 *
 *   LAN (eth0, PHY0): 192.168.10.1/24, DHCP server, DNS relay (+ hijack), transparent TCP proxy
 *   WAN (eth1, PHY1): DHCP client, default route
 *
 * Configuration (mihomo-style YAML subset, see pc_config.h): SPI flash at FLASH_CONFIG_OFFSET when
 * it starts with "#i9cfg", else the built-in one (config.yaml at build time).
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <generated/csr.h>
#include <generated/soc.h>
#include <generated/mem.h>

#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "lwip/sys.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/netif.h"
#include "lwip/apps/sntp.h"
#include "netif_liteeth.h"
#include "router.h"
#include "pc_aead.h"
#include "pc_hw_regs.h"
#include "pc_ruledb.h"

uint64_t pc_cycles64(void);
extern const char i9_builtin_config[];
size_t pc_heap_used(void);

static struct netif lan_if, wan_if;
static pc_config_t *cfgp;
#define cfg (*cfgp)

uint64_t i9_cycles(void) { return pc_cycles64(); }    /* CLINT mtime (sys_clk cycles). */
/* Milliseconds, accumulated from the 32-bit cycle counter: no 64-bit division (a software call on
 * RV32, it was the top entry of the profile since lwIP and the proxy read the time every loop).
 * Called at least once per counter wrap (43 s at 100 MHz) by the main loop. */
uint32_t pc_cycles(void);
volatile int i9_stats_request;   /* Print the statistics (and profile) at the next loop. */

/* Console: every character goes through here (link option --wrap=uart_write), not through LiteX's
 * ring (which, its interrupt being off, keeps the last characters until it fills). At boot and on a
 * trap it waits for the UART; in the main loop it only queues, and con_drain() feeds the UART as it
 * takes them: a slow console (JTAG) no longer holds the loop (and the RX rings) while printing. */
#define CON_N 32768
static char con_buf[CON_N];
static uint32_t con_head, con_tail, con_lost;
static int con_queued;
void __wrap_uart_write(char c);
void __wrap_uart_write(char c) {
    if (!con_queued) { while (uart_txfull_read()) {} uart_rxtx_write(c); return; }
    if (con_head - con_tail >= CON_N) { con_lost++; return; }
    con_buf[con_head++ % CON_N] = c;
}
static inline void con_drain(void) {
    while (con_tail != con_head && !uart_txfull_read()) uart_rxtx_write(con_buf[con_tail++ % CON_N]);
}
static void con_sync(void) {                            /* Back to waiting (trap): queue out first. */
    con_queued = 0;
    while (con_tail != con_head) { while (uart_txfull_read()) {} uart_rxtx_write(con_buf[con_tail++ % CON_N]); }
}

#ifdef CSR_ETHPHY_MDIO_W_ADDR
#include <libliteeth/mdio.h>
/* PHY link state through MDIO (both B50612D share the bus): the PHYs are found at boot by scanning
 * the addresses; their link is read every 10 s (an MDIO read blocks ~0.6 ms), printed when it
 * changes and with the statistics. Speed/duplex: Broadcom auxiliary status (0x19) bits 10:8. */
/* Clause 22 read, libliteeth's sequence at ~1 MHz MDC (its mdio_read() takes ~0.8 ms: it would
 * hold the main loop long enough for the RX rings to overflow at line rate). */
static void mdio_wait(void) {
    uint64_t t = i9_cycles() + CONFIG_CLOCK_FREQUENCY / 2000000;
    while (i9_cycles() < t) {}
}
static void mdio_out(uint32_t v, int n) {
    for (v <<= 32 - n; n > 0; n--, v <<= 1) {
        int d = (v & 0x80000000u) ? MDIO_DO : 0;
        ethphy_mdio_w_write(d | MDIO_OE); mdio_wait();
        ethphy_mdio_w_write(MDIO_CLK | d | MDIO_OE); mdio_wait();
        ethphy_mdio_w_write(d | MDIO_OE);
    }
}
static void mdio_turn(void) {
    mdio_wait();
    for (int i = 0; i < 2; i++) { ethphy_mdio_w_write(MDIO_CLK); mdio_wait(); ethphy_mdio_w_write(0); if (!i) mdio_wait(); }
}
static int phy_rd(int phy, int reg) {
    ethphy_mdio_w_write(MDIO_OE);
    mdio_out(MDIO_PREAMBLE, 32); mdio_out(MDIO_START, 2); mdio_out(MDIO_READ, 2);
    mdio_out((uint32_t)phy, 5); mdio_out((uint32_t)reg, 5);
    mdio_turn();
    int v = 0;
    for (int i = 0; i < 16; i++) {
        v = v << 1 | (ethphy_mdio_r_read() & MDIO_DI);
        ethphy_mdio_w_write(MDIO_CLK); mdio_wait();
        ethphy_mdio_w_write(0); mdio_wait();
    }
    mdio_turn();
    return v;
}
static int phy_addr[4], phy_state[4], n_phy;
static uint32_t phy_poll_us;                            /* Time the last link check took. */
static const char *const phy_hcd[9] = {"link?", "10/half", "10/full", "100/half", "100-T4", "100/full",
                                       "1000/half", "1000/full", "down"};
static void phy_scan(void) {
    for (int a = 0; a < 32 && n_phy < 4; a++) {
        int id1 = phy_rd(a, 2), id2 = phy_rd(a, 3);
        if (id1 == 0xffff || id1 == 0) continue;
        printf("phy: MDIO address %d, id %04x:%04x, advertises 1000BASE-T %s\n", a, id1, id2,
               (phy_rd(a, 9) & 0x0300) ? "yes" : "NO");
        phy_addr[n_phy] = a; phy_state[n_phy] = -1; n_phy++;
    }
    if (!n_phy) printf("phy: none answers on MDIO\n");
}
static void phy_print(void) {
    printf("phy:");
    for (int i = 0; i < n_phy; i++) printf(" %d %s", phy_addr[i], phy_state[i] < 0 ? "?" : phy_hcd[phy_state[i]]);
    printf(" (MDIO check %lu us)\n", (unsigned long)phy_poll_us);
}
static void phy_poll(void) {
    static uint32_t last;
    if (!n_phy || (i9_now_ms() - last < 10000 && phy_state[0] >= 0)) return;
    last = i9_now_ms();
    uint64_t t0 = i9_cycles();
    int changed = 0;
    for (int i = 0; i < n_phy; i++) {
        phy_rd(phy_addr[i], 1);                          /* Link status latches low: read twice. */
        int st = (phy_rd(phy_addr[i], 1) & 4) ? (phy_rd(phy_addr[i], 0x19) >> 8) & 7 : 8;
        if (st != phy_state[i]) { phy_state[i] = st; changed = 1; }
    }
    phy_poll_us = (uint32_t)((i9_cycles() - t0) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    if (changed) phy_print();
}
#endif

uint32_t i9_now_ms(void) {
    static uint32_t last, ms;            /* last: cycle count at the start of millisecond ms. */
    enum { CYC_MS = CONFIG_CLOCK_FREQUENCY / 1000 };
    uint32_t d = pc_cycles() - last;
    if (d >= CYC_MS) {                   /* Most calls come less than 1 ms apart: no division. */
        uint32_t q = d / CYC_MS;
        ms   += q;
        last += q * CYC_MS;
    }
    return ms;
}
u32_t sys_now(void) { return i9_now_ms(); }

/* Wall clock from SNTP (UNIX seconds), 0 until the first answer. */
static uint32_t time_base, time_ms_at;
void i9_set_time(uint32_t unix_sec) {
    if (!time_base) printf("time: synchronised (unix %lu)\n", (unsigned long)unix_sec);
    time_base = unix_sec; time_ms_at = i9_now_ms();
}
int64_t pc_time(void) {
    return time_base ? (int64_t)time_base + (int64_t)((i9_now_ms() - time_ms_at) / 1000) : 0;
}

uint32_t i9_rand32(void) { uint32_t r; pc_random((uint8_t *)&r, 4); return r; }

static void wan_status(struct netif *n) {
    if (!ip4_addr_isany_val(*netif_ip4_addr(n))) {
        printf("wan: %s", ip4addr_ntoa(netif_ip4_addr(n)));
        printf(" gw %s", ip4addr_ntoa(netif_ip4_gw(n)));
        printf(" dns %s\n", ipaddr_ntoa(dns_getserver(0)));
    }
}

/* Traps: interrupts are only used by the sampling profiler (CLINT timer, PROFILE=1 builds);
 * exceptions are fatal and reported (LiteX's default handler would silently re-execute the
 * faulting instruction forever). */
void trap_dispatch(uint32_t cause, uint32_t epc, uint32_t tval, uint32_t ra);

#ifdef I9_PROFILE
#define PROF_PERIOD  20000                       /* Cycles between samples. */
#define PROF_SHIFT   6                           /* 64-byte code buckets. */
#define PROF_BUCKETS 4096
static uint32_t prof_hist[PROF_BUCKETS], prof_total;
#define MTIMECMP_LO (*(volatile uint32_t *)(CLINT_BASE + 0x4000))
#define MTIMECMP_HI (*(volatile uint32_t *)(CLINT_BASE + 0x4004))
static void prof_arm(void) {
    uint64_t t = pc_cycles64() + PROF_PERIOD;
    MTIMECMP_HI = 0xffffffff; MTIMECMP_LO = (uint32_t)t; MTIMECMP_HI = (uint32_t)(t >> 32);
}
static void prof_start(void) {
    prof_arm();
    __asm__ volatile("csrs mie, %0" :: "r"(1 << 7));        /* MTIE */
    __asm__ volatile("csrs mstatus, %0" :: "r"(1 << 3));    /* MIE  */
}
/* Samples since the last mark: a transfer's profile when the dump follows its "perf:" line and
 * the mark was set as it started (i9_prof_mark: first connection / flow opened while none is). */
static uint32_t prof_base[PROF_BUCKETS], prof_base_total;
void i9_prof_mark(void) {
    memcpy(prof_base, prof_hist, sizeof(prof_base));
    prof_base_total = prof_total;
}
static void prof_dump(void) {
    /* Top 24 buckets in one pass (insertion into a sorted list; ties: lower address first). It
     * runs right after a transfer, often while the next one starts: it must stay cheap (24 passes
     * over the 2 x 16 KB of counters cost a few million cycles, counted in that next transfer). */
    enum { TOP = 24 };
    uint32_t top_n[TOP], top_i[TOP];
    int k = 0;
    for (uint32_t i = 0; i < PROF_BUCKETS; i++) {
        uint32_t d = prof_hist[i] - prof_base[i];
        if (!d || (k == TOP && d <= top_n[TOP - 1])) continue;
        int j = k < TOP ? k++ : TOP - 1;
        for (; j > 0 && top_n[j - 1] < d; j--) { top_n[j] = top_n[j - 1]; top_i[j] = top_i[j - 1]; }
        top_n[j] = d; top_i[j] = i;
    }
    printf("prof: %lu samples\n", (unsigned long)(prof_total - prof_base_total));
    for (int n = 0; n < k; n++)
        printf("prof: 0x%08lx %lu\n", (unsigned long)(MAIN_RAM_BASE + (top_i[n] << PROF_SHIFT)),
               (unsigned long)top_n[n]);
    i9_prof_mark();
}
#endif

void trap_dispatch(uint32_t cause, uint32_t epc, uint32_t tval, uint32_t ra) {
#ifdef I9_PROFILE
    if (cause == 0x80000007) {                                  /* Machine timer interrupt. */
        uint32_t b = (epc - MAIN_RAM_BASE) >> PROF_SHIFT;
        if (b < PROF_BUCKETS) prof_hist[b]++;
        prof_total++;
        prof_arm();
        return;
    }
#endif
    con_sync();
    printf("\nTRAP mcause=0x%08lx mepc=0x%08lx mtval=0x%08lx ra=0x%08lx\n",
        (unsigned long)cause, (unsigned long)epc, (unsigned long)tval, (unsigned long)ra);
    for (;;) ;
}

__attribute__((naked, aligned(4))) static void trap_entry(void) {
    __asm__ volatile(
        "addi sp, sp, -64\n"
        "sw ra, 0(sp)\n  sw t0, 4(sp)\n  sw t1, 8(sp)\n  sw t2, 12(sp)\n"
        "sw a0, 16(sp)\n sw a1, 20(sp)\n sw a2, 24(sp)\n sw a3, 28(sp)\n"
        "sw a4, 32(sp)\n sw a5, 36(sp)\n sw a6, 40(sp)\n sw a7, 44(sp)\n"
        "sw t3, 48(sp)\n sw t4, 52(sp)\n sw t5, 56(sp)\n sw t6, 60(sp)\n"
        "csrr a0, mcause\n"
        "csrr a1, mepc\n"
        "csrr a2, mtval\n"
        "mv   a3, ra\n"
        "call trap_dispatch\n"
        "lw ra, 0(sp)\n  lw t0, 4(sp)\n  lw t1, 8(sp)\n  lw t2, 12(sp)\n"
        "lw a0, 16(sp)\n lw a1, 20(sp)\n lw a2, 24(sp)\n lw a3, 28(sp)\n"
        "lw a4, 32(sp)\n lw a5, 36(sp)\n lw a6, 40(sp)\n lw a7, 44(sp)\n"
        "lw t3, 48(sp)\n lw t4, 52(sp)\n lw t5, 56(sp)\n lw t6, 60(sp)\n"
        "addi sp, sp, 64\n"
        "mret\n");
}

/* Configuration: the one stored in SPI flash (control API / board.sh config), else the built-in
 * one; a stored configuration that does not load falls back to the built-in one. */
static pc_config_t *load_config(void) {
    const char *err; int line;
    const char *f = flash_config_text();
    if (f) {
        pc_config_t *c = pc_config_load(f, &err, &line);
        if (c) { printf("config: SPI flash\n"); return c; }
        printf("config: SPI flash: line %d: %s (using the built-in one)\n", line, err);
    }
    pc_config_t *c = pc_config_load(i9_builtin_config, &err, &line);
    if (!c) { printf("config error line %d: %s\n", line, err); for (;;) ; }
    printf("config: built-in\n");
    return c;
}

/* Rule database (GEOIP / GEOSITE / RULE-SET), read in place from SPI flash. */
static void attach_ruledb(void) {
#if defined(SPIFLASH_BASE) && defined(FLASH_RULEDB_OFFSET)
    const void *db = (const void *)(SPIFLASH_BASE + FLASH_RULEDB_OFFSET);
    if (pc_ruledb_attach(db, FLASH_RULEDB_SIZE) == 0 && pc_ruledb_sections()) {
        printf("ruledb: %d sections in SPI flash:", pc_ruledb_sections());
        for (int i = 0; i < pc_ruledb_sections() && i < 8; i++) {
            uint32_t type, count;
            printf(" %s(%lu)", pc_ruledb_name(i, &type, &count), (unsigned long)count);
        }
        printf("\n");
    }
#endif
}

int main(void) {
    static const uint8_t mac_lan[6] = {0x02, 0x69, 0x39, 0x00, 0x00, 0x01};
    static const uint8_t mac_wan[6] = {0x02, 0x69, 0x39, 0x00, 0x00, 0x02};
    ip4_addr_t ip, mask, gw;

    __asm__ volatile("csrw mtvec, %0" :: "r"(trap_entry));
    printf("\n== i9plus bare-metal proxy router (lwIP %s, proxy-core) ==\n", LWIP_VERSION_STRING);
    if (pc_hw_aead_attach((volatile uint32_t *)PC_AEAD_CSR_BASE, (volatile uint32_t *)PC_AEAD_BUF_BASE,
                          PC_AEAD_BUF_SIZE) == 0)
        printf("crypto: ChaCha20-Poly1305 FPGA engine\n");
#ifdef PC_AESGCM_CSR_BASE
    if (pc_hw_aesgcm_attach((volatile uint32_t *)PC_AESGCM_CSR_BASE) == 0)
        printf("crypto: AES-GCM FPGA engine\n");
#endif

    const char *err;
    attach_ruledb();
    cfgp = load_config();
    if (cfg_install(cfgp, &err) < 0) { printf("config: %s\n", err); for (;;) ; }
    for (int i = 0; i < cfg.n_outbounds; i++)
        printf("outbound %s: %s %s:%u (%s)\n", cfg.outbounds[i].name, cfg.outbounds[i].proto->type,
            cfg.outbounds[i].server, cfg.outbounds[i].port, pc_hw_aead_present() ? "hw" : "sw");
    printf("rules: %d (%d skipped), groups: %d\n", cfg.n_rules, cfg.n_skipped, cfg.n_groups);

    printf("boot: lwip_init\n");
    lwip_init();
    printf("boot: netifs\n");
    IP4_ADDR(&ip, 192, 168, 10, 1); IP4_ADDR(&mask, 255, 255, 255, 0); IP4_ADDR(&gw, 0, 0, 0, 0);
    liteeth_add(&lan_if, 0, mac_lan, &ip, &mask, &gw);
    ip4_addr_set_zero(&ip); ip4_addr_set_zero(&mask);
    if (liteeth_add(&wan_if, 1, mac_wan, &ip, &mask, &gw) != ERR_OK) { printf("no WAN MAC\n"); for (;;) ; }
    printf("boot: netifs added\n");
    netif_set_hostname(&wan_if, "i9router");
    netif_set_status_callback(&wan_if, wan_status);
    netif_set_default(&wan_if);
    netif_set_up(&lan_if); netif_set_link_up(&lan_if);
    printf("boot: lan up\n");
    netif_set_up(&wan_if); netif_set_link_up(&wan_if);
    if (cfg.wan_ip[0]) {                                     /* Static WAN. */
        char a[20]; strncpy(a, cfg.wan_ip, sizeof(a) - 1); a[sizeof(a) - 1] = 0;
        char *slash = strchr(a, '/');
        int plen = slash ? atoi(slash + 1) : 24;
        if (slash) *slash = 0;
        ip4addr_aton(a, &ip);
        mask.addr = lwip_htonl(plen ? 0xffffffffu << (32 - plen) : 0);
        ip4addr_aton(cfg.wan_gateway, &gw);
        netif_set_addr(&wan_if, &ip, &mask, &gw);
        if (cfg.wan_dns[0]) { ip_addr_t d; ipaddr_aton(cfg.wan_dns, &d); dns_setserver(0, &d); }
        wan_status(&wan_if);
    } else {
        dhcp_start(&wan_if);
    }

    printf("boot: services\n");
    dhcpd_start(&lan_if, (192u << 24) | (168u << 16) | (10u << 8) | 100u, 100, 43200);
    dnsrelay_start(&lan_if, "223.5.5.5");
    if (proxy_start(&lan_if, &wan_if) < 0) printf("proxy: start failed\n");
    if (control_start(&lan_if) < 0) printf("control: start failed\n");
    icmp_nat_start(&lan_if, &wan_if);
    tcp_nat_start(&lan_if, &wan_if);
    sntp_setoperatingmode(SNTP_OPMODE_POLL);
    static char ntp[64];
    strcpy(ntp, cfg.ntp_server[0] ? cfg.ntp_server : "pool.ntp.org");    /* sntp keeps the pointer. */
    sntp_setservername(0, ntp);
    sntp_init();
    printf("lan: 192.168.10.1/24 (dhcp .100-.199), proxy on, heap %lu KB\n",
        (unsigned long)(pc_heap_used() >> 10));
#ifdef CSR_ETHPHY_MDIO_W_ADDR
    phy_scan();
    phy_poll();
#endif
    printf("ROUTER READY\n");
#ifdef I9_PROFILE
    prof_start();
#endif

    uint32_t last_stat = i9_now_ms(), stat_ms = 0;      /* (stat_ms: the last statistics' print time.) */
    con_queued = 1;
    for (;;) {
        con_drain();
        liteeth_poll(&lan_if, 16);
        liteeth_poll(&wan_if, 16);
        sys_check_timeouts();
        proxy_poll();
#ifdef CSR_ETHPHY_MDIO_W_ADDR
        phy_poll();
#endif
        if (i9_now_ms() - last_stat > 2000 || i9_stats_request) {
            uint32_t rx0, tx0, d0, rx1, tx1, d1;
            int requested = i9_stats_request;
            last_stat = i9_now_ms();
            i9_stats_request = 0;
            liteeth_stats(&lan_if, &rx0, &tx0, &d0);
            liteeth_stats(&wan_if, &rx1, &tx1, &d1);
            printf("stat: lan rx %lu tx %lu drop %lu | wan rx %lu tx %lu drop %lu | dns %lu/%lu | heap %lu KB"
                " | print %lu ms, console lost %lu\n",
                (unsigned long)rx0, (unsigned long)tx0, (unsigned long)d0, (unsigned long)rx1,
                (unsigned long)tx1, (unsigned long)d1, (unsigned long)dns_queries,
                (unsigned long)dns_answers, (unsigned long)(pc_heap_used() >> 10), (unsigned long)stat_ms,
                (unsigned long)con_lost);
#ifdef CSR_ETHPHY_MDIO_W_ADDR
            if (n_phy) phy_print();
#endif
            proxy_stats();
            dhcpd_stats();
            control_stats();
#ifdef CSR_ETHDMA0_BASE
            { void ethdma_print_stats(void); ethdma_print_stats(); }
#endif
#ifdef I9_PROFILE
            if (requested) prof_dump();                 /* After a transfer ("perf:" line). */
#endif
#ifdef CSR_MEMGUARD_BASE
            printf("memguard: %lu write beats, %lu partial", (unsigned long)memguard_writes_read(),
                (unsigned long)memguard_partial_read());
#ifdef CSR_MEMMON_BASE
            printf(", %lu reaching the SDRAM (RMW)", (unsigned long)memmon_unsafe_read());
#endif
            printf("\n");
#endif
            stat_ms = i9_now_ms() - last_stat;
        }
    }
    return 0;
}
