/*
 * i9plus bare-metal proxy router: lwIP + proxy-core + FPGA AEAD engine.
 *
 *   LAN (eth0, PHY0): 192.168.10.1/24, DHCP server, DNS relay (+ hijack), transparent TCP proxy
 *   WAN (eth1, PHY1): DHCP client, default route
 *
 * Configuration (mihomo-style YAML subset, see pc_config.h): SPI flash at FLASH_CONFIG_OFFSET when
 * it starts with "#i9cfg", else the built-in one (config.yaml at build time).
 */
#include <stddef.h>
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
#include "lwip/tcp.h"
#include "lwip/priv/tcp_cc.h"
#include "netif_liteeth.h"
#include "router.h"
#include "thermal.h"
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

/* Time for the timers per main loop pass: TCP timer passes over thousands of pcbs stop there and
 * go on in the next passes (lwip-patches/0015). The clock is read every 8th pcb. */
#ifndef TMR_TIME_US
#define TMR_TIME_US 1000
#endif
static uint32_t tmr_t0;
int i9_tmr_over(void) {
    static uint8_t n;
    if (++n & 7) return 0;
    return (uint32_t)i9_cycles() - tmr_t0 > TMR_TIME_US * (CONFIG_CLOCK_FREQUENCY / 1000000);
}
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
static int con_dead;                    /* A waiting write gave up (a JTAG UART nobody reads). */
/* The console's output is also kept in memory for GET /debug/console (the XI050B4 has no UART
 * pins), each line stamped with the time since the SoC reset: the first LOG_BOOT bytes after boot
 * stay, then the last LOG_N bytes. */
#ifndef I9_LOG_KB
#define I9_LOG_KB 192                   /* (+ LOG_BOOT: the reply buffer doubles up to 256 KB.) */
#endif
#define LOG_N    (I9_LOG_KB * 1024)
#define LOG_BOOT 32768
static char log_ring[LOG_N], log_boot[LOG_BOOT];
static uint32_t log_head, log_boot_len;
static int log_mid;                                     /* Inside a line (stamped). */
static void log_put(char c) {
    if (log_boot_len < LOG_BOOT) log_boot[log_boot_len++] = c;
    else log_ring[log_head++ % LOG_N] = c;
}
static void log_char(char c) {
    if (!log_mid) {                                     /* "[s.mmm] " */
        uint32_t ms = (uint32_t)(pc_cycles64() / (CONFIG_CLOCK_FREQUENCY / 1000));
        char t[16];
        int n = sizeof(t);
        t[--n] = ' '; t[--n] = ']';
        for (int i = 0; i < 3; i++) { t[--n] = (char)('0' + ms % 10); ms /= 10; }
        t[--n] = '.';
        do { t[--n] = (char)('0' + ms % 10); ms /= 10; } while (ms);
        t[--n] = '[';
        for (; n < (int)sizeof(t); n++) log_put(t[n]);
    }
    log_put(c);
    log_mid = c != '\n';
}
/* The log in order: boot part, then the ring's older and newer parts (gap: bytes lost between). */
void i9_log_parts(const char **p, uint32_t *n, int *gap) {
    p[0] = log_boot; n[0] = log_boot_len;
    if (log_head <= LOG_N) { p[1] = log_ring; n[1] = log_head; p[2] = log_ring; n[2] = 0; *gap = 0; return; }
    uint32_t h = log_head % LOG_N;
    p[1] = log_ring + h; n[1] = LOG_N - h; p[2] = log_ring; n[2] = h; *gap = 1;
}

void __wrap_uart_write(char c);
void __wrap_uart_write(char c) {
    log_char(c);
    if (!con_queued) {
        if (con_dead) return;
        uint64_t end = pc_cycles64() + CONFIG_CLOCK_FREQUENCY / 2;
        while (uart_txfull_read()) if ((int64_t)(pc_cycles64() - end) > 0) { con_dead = 1; return; }
        uart_rxtx_write(c);
        return;
    }
    if (con_head - con_tail >= CON_N) { con_lost++; return; }
    con_buf[con_head++ % CON_N] = c;
}
static inline void con_drain(void) {
    while (con_tail != con_head && !uart_txfull_read()) uart_rxtx_write(con_buf[con_tail++ % CON_N]);
}
static void con_sync(void) {                            /* Back to waiting (trap): queue out first. */
    con_queued = 0;
    if (con_dead) { con_tail = con_head; return; }
    uint64_t end = pc_cycles64() + 2ull * CONFIG_CLOCK_FREQUENCY;   /* (A JTAG UART nobody reads.) */
    while (con_tail != con_head) {
        while (uart_txfull_read()) if ((int64_t)(pc_cycles64() - end) > 0) { con_tail = con_head; con_dead = 1; return; }
        uart_rxtx_write(con_buf[con_tail++ % CON_N]);
    }
}

/* SoC reset (the watchdogs, POST /restart, key SW3).
 *
 * soc_rst (CSR ctrl_reset) resets the CPU at once (LiteX: cpu.reset = soc_rst | cpu_rst), the rest
 * of the SoC only when the MMCM reset takes it (hw/i9plus_router.py _CRG). Bitstreams before
 * 2026-12-15 pass the one-cycle pulse straight on, and LiteX samples it with the 25 MHz board clock:
 * caught ~1 time in 4. Otherwise only the CPU starts over: the BIOS reloads this image while the DMA
 * engines keep the RX buffers they were given before. The firmware takes the buffers back in the
 * order it gives them (netif_ethdma.c rx_poll), so each frame was read from another buffer (crt0's
 * zeros): nothing was answered until each ring had gone round once (128 LAN, 512 WAN frames), the
 * port roles waited their 60 s, and frames written while the BIOS tested the memory sometimes
 * stopped it there for good (on the board, 2026-12-16: 9 of 11 soft resets back after 1.5-2.5 min or
 * never, 2 in 10 s).
 *
 * So: the PHYs held in reset (no frames: the engines stay idle), ctrl_scratch marked, the record out
 * of the caches, soc_rst. A full reset puts the scratch register back (0x12345678); still marked at
 * the start of main() (full_reset_check), the reset reached the CPU only: again, until one takes
 * (~5 s each, the BIOS). The PHYs come out of reset with the full one (~2.4 us pulse, LiteEth). */
#define SCRATCH_PARTIAL 0x50525431u                     /* "PRT1": a soc_rst on its way. */
#ifdef CSR_ETHPHY_CRG_RESET_ADDR
static void phy_reset_write(uint32_t v) {               /* (ethphy's CRG drives the shared pin.) */
    ethphy_crg_reset_write(v);
#ifdef CSR_ETHPHY1_CRG_RESET_ADDR
    ethphy1_crg_reset_write(v);
#endif
}
#endif

/* Push the write-back caches out (no cache flush instruction here: reading 4 MiB of other addresses
 * evicts every line of the L1 and the 64 KiB L2). */
static void flush_caches(void) {
    volatile uint32_t sink = 0;
    for (uint32_t a = 0; a < (4u << 20); a += 32) sink += *(volatile uint32_t *)(MAIN_RAM_BASE + a);
    (void)sink;
}

static void __attribute__((noreturn)) soc_reset(void) {
    __asm__ volatile("csrc mstatus, %0" :: "r"(1 << 3));    /* (No watchdog tick from here on.) */
#ifdef CSR_ETHPHY_CRG_RESET_ADDR
    phy_reset_write(1);
#endif
    ctrl_scratch_write(SCRATCH_PARTIAL);
    flush_caches();                                         /* (Also: the frames in flight land.) */
    /* (The CPU is reset with the first write; the loop only if it is not, at another phase each time.) */
    for (;;) {
        ctrl_reset_write(1 << CSR_CTRL_RESET_SOC_RST_OFFSET);
        uint64_t t = i9_cycles() + CONFIG_CLOCK_FREQUENCY / 300000 + (i9_cycles() & 31);
        while ((int64_t)(i9_cycles() - t) < 0) ;
    }
}

/* Resets that reached the CPU only, before this boot and in all (their own record, after the
 * watchdog's in the reserved RAM at _reset_rec: a SoC reset keeps the SDRAM). */
typedef struct { uint32_t magic, n, total, sum; } partial_rec_t;
extern uint8_t _reset_rec[];
#define PREC ((volatile partial_rec_t *)(void *)(_reset_rec + 128))
uint32_t i9_partial_resets, i9_partial_total;
static uint32_t prec_sum(volatile partial_rec_t *p) { return (p->magic ^ p->n ^ p->total) * 0x01000193u + 1; }

static void full_reset_check(void) {
    volatile partial_rec_t *p = PREC;
    if (p->magic != SCRATCH_PARTIAL || p->sum != prec_sum(p)) { p->n = p->total = 0; }
    p->magic = SCRATCH_PARTIAL;
    if (ctrl_scratch_read() == SCRATCH_PARTIAL) {
        p->n++; p->total++; p->sum = prec_sum(p);
        soc_reset();
    }
    i9_partial_resets = p->n; i9_partial_total = p->total;
    p->n = 0; p->sum = prec_sum(p);
}

#ifdef CSR_ETHPHY_MDIO_W_ADDR
#include <libliteeth/mdio.h>
/* PHY link state through MDIO (both B50612D share the bus): the PHYs are found at boot by scanning
 * the addresses; then one PHY's status is read per second, in turn (an MDIO read blocks ~0.6 ms;
 * the link bit latches low, so one read sees a drop since the last), printed when it changes and
 * with the statistics. A link coming back makes portdet.c check where the upstream is (the cables
 * may have moved). Speed/duplex: Broadcom auxiliary status (0x19) bits 10:8. */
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
/* (Diagnostics, with the statistics for PHY_DIAG_S after boot: BMCR, 1000BASE-T status, Broadcom
 * auxiliary status, receive error / false carrier / receiver-not-OK counters (cleared on read).
 * Not BMSR: its latched link bit is phy_poll's.) */
#ifndef PHY_DIAG_S
#define PHY_DIAG_S 300
#endif
static void phy_diag(void) {
    if (i9_uptime_s() > PHY_DIAG_S) return;
    printf("phy regs:");
    for (int i = 0; i < n_phy; i++) {
        int a = phy_addr[i];
        int bmcr = phy_rd(a, 0), gst = phy_rd(a, 0x0a), aux = phy_rd(a, 0x19);
        int rxe = phy_rd(a, 0x12), fcs = phy_rd(a, 0x13), nok = phy_rd(a, 0x14);
        printf(" [%d bmcr %04x 1000st %04x aux %04x rxerr %d falsecar %d notok %04x]", a, bmcr, gst, aux, rxe, fcs, nok);
    }
    printf("\n");
}
static void phy_poll(void) {
    static uint32_t last;
    static int next;
    if (!n_phy) return;
    if (phy_state[0] < 0) {                              /* Boot: all of them, settled. */
        for (int i = 0; i < n_phy; i++) {
            phy_rd(phy_addr[i], 1);
            phy_state[i] = (phy_rd(phy_addr[i], 1) & 4) ? (phy_rd(phy_addr[i], 0x19) >> 8) & 7 : 8;
        }
        last = i9_now_ms();
        phy_print();
        return;
    }
    if (i9_now_ms() - last < 1000) return;
    last = i9_now_ms();
    int i = next;
    next = (next + 1) % n_phy;
    uint64_t t0 = i9_cycles();
    int st = (phy_rd(phy_addr[i], 1) & 4) ? (phy_state[i] == 8 ? (phy_rd(phy_addr[i], 0x19) >> 8) & 7 : phy_state[i]) : 8;
    phy_poll_us = (uint32_t)((i9_cycles() - t0) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    if (st == phy_state[i]) return;
    int back = phy_state[i] == 8;
    phy_state[i] = st;
    phy_print();
    if (back) portdet_relink();
}
#endif

/* Status LEDs, every 100 ms ("on, flickering": lit, dark every other tick while frames pass).
 *   Core board D2 (green)            heartbeat: the firmware runs (LiteX LedChaser register).
 * XI050B4 carrier (CSR statled, hw/common.py add_status_leds):
 *   LED0  internet                   off: no Ethernet link; fast blink: finding the ports' roles;
 *                                    slow blink: no WAN address; on: online
 *   LED1  WAN port                   on while its link is up, flickering with its traffic
 *   LED2  LAN port                   likewise
 *   LED3  proxy                      on while proxied connections are open, flickering while they move
 *                                    data; off in direct mode (key SW0)
 *   all four on for 300 ms           a key's action done (i9_led_ack)
 *   RJ45 green                       link, flickering with the port's traffic
 *   RJ45 yellow                      1000 Mbit/s link
 * Traffic: frames through the CPU (both MACs) plus the NAT fast path's forwarded frames (which use
 * both ports). Link: MDIO (phy_poll, one PHY a second; phy_state[i] is PHY i, MDIO address i). */
static uint32_t led_ack_until;
void i9_led_ack(void) { led_ack_until = i9_now_ms() + 300; }

#if defined(CSR_LEDS_BASE) || defined(CSR_STATLED_BASE)
static void led_tick(void *arg) {
    (void)arg;
    static uint32_t n, last_lan, last_wan, last_nat, last_px;
    uint32_t rx, tx, drops, lan, wan, nat = 0, px;
    liteeth_stats(&lan_if, &rx, &tx, &drops); lan = rx + tx;
    liteeth_stats(&wan_if, &rx, &tx, &drops); wan = rx + tx;
#ifdef CSR_NATFAST_BASE
    nat = natfast_fwd0_read() + natfast_fwd1_read();
#endif
    uint32_t conns = proxy_activity(&px);
    int nat_busy = nat != last_nat;
    int busy_lan = lan != last_lan || nat_busy, busy_wan = wan != last_wan || nat_busy, busy_px = px != last_px;
    last_lan = lan; last_wan = wan; last_nat = nat; last_px = px;
    n++;
    int flick = n & 1;
#ifdef CSR_LEDS_BASE
    leds_out_write((n / 5) & 1);                                    /* 1 Hz heartbeat */
#endif
#ifdef CSR_STATLED_BASE
    int link[2] = {1, 1}, gig[2] = {0, 0};
#ifdef CSR_ETHPHY_MDIO_W_ADDR
    for (int i = 0; i < 2; i++) {
        int st = i < n_phy ? phy_state[i] : -1;
        link[i] = st >= 0 && st < 8; gig[i] = st == 6 || st == 7;
    }
#endif
    int wphy = portdet_swapped() ? 0 : 1, lphy = 1 - wphy;          /* physical PHY of each role */
    int busy_phy[2];
    busy_phy[wphy] = busy_wan; busy_phy[lphy] = busy_lan;
    int on_net;
    if (!link[0] && !link[1])                               on_net = 0;
    else if (!portdet_known())                              on_net = n & 2;
    else if (ip4_addr_isany_val(*netif_ip4_addr(&wan_if)))  on_net = (n / 5) & 1;
    else                                                    on_net = 1;
    uint32_t v = 0;
    if (on_net)                                     v |= 1 << 0;
    if (link[wphy] && !(busy_wan && flick))         v |= 1 << 1;
    if (link[lphy] && !(busy_lan && flick))         v |= 1 << 2;
    if (conns && !cfg_mode_direct() && !(busy_px && flick)) v |= 1 << 3;
    if ((int32_t)(led_ack_until - i9_now_ms()) > 0) v |= 15;
    for (int i = 0; i < 2; i++) {
        if (link[i] && !(busy_phy[i] && flick))     v |= 1u << (4 + 2 * i);
        if (link[i] && gig[i])                      v |= 1u << (5 + 2 * i);
    }
    statled_out_write(v);
#endif
    sys_timeout(100, led_tick, NULL);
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

/* Microseconds, wrapping (lwIP's pacing and RTT samples): cycles x 2^32 us-per-cycle, no division. */
uint32_t i9_now_us(void) {
    enum { M = (uint32_t)((1000000ull << 32) / CONFIG_CLOCK_FREQUENCY) };
    uint64_t c = pc_cycles64();
    return (uint32_t)(c >> 32) * M + (uint32_t)(((c & 0xffffffffu) * (uint64_t)M) >> 32);
}

uint32_t i9_rand32(void) { uint32_t r; pc_random((uint8_t *)&r, 4); return r; }

/* The first SNTP query goes out at boot, before a DHCP lease or out of the other port when the cables
 * are swapped; lwIP would ask again only after SNTP_RETRY_TIMEOUT. */
void i9_sntp_kick(void) {
    if (!time_base && sntp_enabled() && !ip4_addr_isany_val(*netif_ip4_addr(&wan_if))) { sntp_stop(); sntp_init(); }
}

static void wan_status(struct netif *n) {
    if (!ip4_addr_isany_val(*netif_ip4_addr(n))) {
        printf("wan: %s", ip4addr_ntoa(netif_ip4_addr(n)));
        printf(" gw %s", ip4addr_ntoa(netif_ip4_gw(n)));
        printf(" dns %s\n", ipaddr_ntoa(dns_getserver(0)));
        i9_sntp_kick();
    }
}

/* Frames taken per MAC per main-loop pass. A pass (proxy pumping included) can take a few hundred
 * microseconds: at 16, a burst of full frames at 1 Gbit/s (Wi-Fi aggregates come in bursts of up to
 * 64) outran the passes and used up the MAC's free DMA buffers (frames dropped in the receive FIFO,
 * ~0.5% of a download through the proxy on the board, each loss a TCP recovery). */
#ifndef RX_BUDGET
#define RX_BUDGET 64
#endif

/* Sleep (WFI) until mtime reaches t (thermal throttling). Without the profiler, the CLINT timer
 * compare is set for it and its interrupt enabled in mie only, mstatus.MIE clear: WFI resumes
 * without a trap. With the profiler, its periodic timer interrupts wake the CPU. */
static uint64_t wdog_next;              /* (Watchdog, below: its next tick; 0: off.) */
void i9_sleep_until(uint64_t t) {
#ifndef I9_PROFILE
    volatile uint32_t *cmp = (volatile uint32_t *)(CLINT_BASE + 0x4000);
    __asm__ volatile("csrc mstatus, %0" :: "r"(1 << 3));
    cmp[1] = 0xffffffff; cmp[0] = (uint32_t)t; cmp[1] = (uint32_t)(t >> 32);
    __asm__ volatile("csrs mie, %0" :: "r"(1 << 7));
#endif
    while ((int64_t)(i9_cycles() - t) < 0) __asm__ volatile("wfi");
#ifndef I9_PROFILE
    if (wdog_next) {                    /* The watchdog's tick (interrupts back on). */
        cmp[1] = 0xffffffff; cmp[0] = (uint32_t)wdog_next; cmp[1] = (uint32_t)(wdog_next >> 32);
        __asm__ volatile("csrs mstatus, %0" :: "r"(1 << 3));
    } else {
        __asm__ volatile("csrc mie, %0" :: "r"(1 << 7));
        cmp[1] = 0xffffffff; cmp[0] = 0xffffffff;
    }
#endif
}

/* Traps: interrupts are only used by the sampling profiler (CLINT timer, PROFILE=1 builds);
 * exceptions are fatal and reported (LiteX's default handler would silently re-execute the
 * faulting instruction forever). */
void trap_dispatch(uint32_t cause, uint32_t epc, uint32_t tval, uint32_t ra);

#ifdef I9_PROFILE
#define PROF_PERIOD  2000                        /* Cycles between samples. */
#define PROF_SHIFT   4                           /* 16-byte code buckets. */
#define PROF_BUCKETS 32768                       /* 512 KB of code (samples past it: counted). */
static uint32_t prof_hist[PROF_BUCKETS], prof_total, prof_out, prof_out_base;
static volatile int prof_frozen;           /* Transfer over: no samples until its dump. */
/* Callers (return address) of the samples taken in the leaf memory functions (memcpy & co). */
void *pc_cpu_memcpy(void *dst, const void *src, size_t n);
static uint32_t prof_ra[PROF_BUCKETS / 4], prof_ra_base[PROF_BUCKETS / 4];
#define RA_SHIFT (PROF_SHIFT + 2)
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
/* Main-loop phases: cycles spent in each (LAN RX, WAN RX, timers, proxy pumps, rest) and loops. */
enum { PH_LAN, PH_WAN, PH_TMR, PH_PROXY, PH_REST, PH_N };
static uint64_t ph_cyc[PH_N], ph_base[PH_N];
static uint32_t ph_loops, ph_loops_base, ph_frames[2], ph_frames_base[2];
/* Samples since the last mark: a transfer's profile when the dump follows its "perf:" line and
 * the mark was set as it started (i9_prof_mark: first connection / flow opened while none is). */
static uint32_t prof_base[PROF_BUCKETS], prof_base_total;
/* Samples taken while the WAN MAC waited > 3 ms for a poll (its frames pile up meanwhile): where,
 * the return address, and in which main-loop phase. Reset at each dump. */
extern uint32_t i9_rx_last[];
static uint32_t plong_hist[PROF_BUCKETS], plong_ra[PROF_BUCKETS / 4], plong_ph[PH_N], plong_total;
static volatile uint32_t ph_now;
void i9_prof_freeze(void);
void i9_prof_freeze(void) { prof_frozen = 1; }   /* At a transfer's "perf:" line (before printing). */
void i9_prof_mark(void) {
    prof_frozen = 1;            /* Its own copying not sampled (callers take their start time after it). */
    memcpy(prof_base, prof_hist, sizeof(prof_base));
    memcpy(prof_ra_base, prof_ra, sizeof(prof_ra_base));
    prof_base_total = prof_total; prof_out_base = prof_out;
    memcpy(ph_base, ph_cyc, sizeof(ph_base));
    ph_loops_base = ph_loops;
    ph_frames_base[0] = ph_frames[0]; ph_frames_base[1] = ph_frames[1];
    prof_frozen = 0;
}
/* Every non-empty bucket, 8 per line ("prof: +<bucket>:<count> ..."), then the phases. Dumped
 * after a transfer: the e2e perf mode waits before starting the next one. */
static void prof_dump(void) {
    printf("prof: %lu samples\n", (unsigned long)(prof_total - prof_base_total));
    if (prof_out != prof_out_base)
        printf("prof: %lu of them past the buckets (code beyond 0x%08lx)\n", (unsigned long)(prof_out - prof_out_base),
               (unsigned long)MAIN_RAM_BASE + ((unsigned long)PROF_BUCKETS << PROF_SHIFT));
    int k = 0;
    for (uint32_t i = 0; i < PROF_BUCKETS; i++) {
        uint32_t d = prof_hist[i] - prof_base[i];
        if (!d) continue;
        if (!k) printf("prof:");
        printf(" +%lx:%lu", (unsigned long)i, (unsigned long)d);
        if (++k == 8) { printf("\n"); k = 0; }
    }
    if (k) printf("\n");
    k = 0;
    for (uint32_t i = 0; i < PROF_BUCKETS / 4; i++) {
        uint32_t d = prof_ra[i] - prof_ra_base[i];
        if (!d) continue;
        if (!k) printf("prof: ra");
        printf(" +%lx:%lu", (unsigned long)i, (unsigned long)d);
        if (++k == 8) { printf("\n"); k = 0; }
    }
    if (k) printf("\n");
    printf("prof: base 0x%08lx shift %d ra %d\n", (unsigned long)MAIN_RAM_BASE, PROF_SHIFT, RA_SHIFT);
    printf("plong: %lu samples, phases lan %lu wan %lu timers %lu proxy %lu rest %lu\n", (unsigned long)plong_total,
        (unsigned long)plong_ph[PH_LAN], (unsigned long)plong_ph[PH_WAN], (unsigned long)plong_ph[PH_TMR],
        (unsigned long)plong_ph[PH_PROXY], (unsigned long)plong_ph[PH_REST]);
    k = 0;
    for (uint32_t i = 0; i < PROF_BUCKETS; i++) {
        if (!plong_hist[i]) continue;
        if (!k) printf("plong:");
        printf(" +%lx:%lu", (unsigned long)i, (unsigned long)plong_hist[i]);
        if (++k == 8) { printf("\n"); k = 0; }
    }
    if (k) printf("\n");
    k = 0;
    for (uint32_t i = 0; i < PROF_BUCKETS / 4; i++) {
        if (!plong_ra[i]) continue;
        if (!k) printf("plong: ra");
        printf(" +%lx:%lu", (unsigned long)i, (unsigned long)plong_ra[i]);
        if (++k == 8) { printf("\n"); k = 0; }
    }
    if (k) printf("\n");
    memset(plong_hist, 0, sizeof(plong_hist)); memset(plong_ra, 0, sizeof(plong_ra));
    memset(plong_ph, 0, sizeof(plong_ph)); plong_total = 0;
    printf("phase: loops %lu frames lan %lu wan %lu kcycles lan %lu wan %lu timers %lu proxy %lu rest %lu\n",
        (unsigned long)(ph_loops - ph_loops_base), (unsigned long)(ph_frames[0] - ph_frames_base[0]),
        (unsigned long)(ph_frames[1] - ph_frames_base[1]),
        (unsigned long)((ph_cyc[PH_LAN] - ph_base[PH_LAN]) / 1000), (unsigned long)((ph_cyc[PH_WAN] - ph_base[PH_WAN]) / 1000),
        (unsigned long)((ph_cyc[PH_TMR] - ph_base[PH_TMR]) / 1000), (unsigned long)((ph_cyc[PH_PROXY] - ph_base[PH_PROXY]) / 1000),
        (unsigned long)((ph_cyc[PH_REST] - ph_base[PH_REST]) / 1000));
    i9_prof_mark();
}
#endif

/* Watchdog ------------------------------------------------------------------------------------
 * Before it, any fault (a trap, a deadlock, an engine that never finishes) hung the router until
 * the power was pulled, and nothing told what had happened. Now:
 *   - a trap (exception) resets the SoC;
 *   - the CLINT timer interrupts once a second (not in PROFILE builds: the sampler owns the timer);
 *     when the main loop has not passed for WDOG_LIMIT_S seconds, the SoC resets;
 *   - with the hardware watchdog (CSR watchdog0, newer bitstreams), fed by that interrupt while the
 *     loop passes, a CPU stuck where no interrupt is taken (a bus access that never completes)
 *     resets after WDOG_HW_S seconds.
 * The reset (CSR ctrl soc_rst: CRG and MMCM, then the BIOS and the firmware from flash) keeps the
 * SDRAM's contents: what happened is recorded in the last 256 bytes of main RAM (_reset_rec, above
 * the stack; the BIOS writes only the first 2 MiB), printed by the next boot and shown by /version.
 * The hardware watchdog's reset leaves no time to write anything: each boot leaves the record
 * "armed" (kind I9_RESET_HW, the uptime updated every tick), which a recorded reset overwrites; a
 * boot that finds it armed counts a reset by the hardware watchdog (or by something else that kept
 * the SDRAM's contents: a JTAG reload within a second or so). A power cycle loses the record. */
#ifndef WDOG_LIMIT_S
#define WDOG_LIMIT_S 8
#endif
#ifndef WDOG_TICK_HZ                                    /* (Simulation tests: shorter ticks.) */
#define WDOG_TICK_HZ 1
#endif
#ifndef WDOG_LIMIT_TICKS
#define WDOG_LIMIT_TICKS (WDOG_LIMIT_S * WDOG_TICK_HZ)
#endif
#define WDOG_TICK    (CONFIG_CLOCK_FREQUENCY / WDOG_TICK_HZ)
#ifndef WDOG_HW_S
#define WDOG_HW_S    20
#endif
#define RESET_MAGIC  0x52535431u                         /* "RST1" */
typedef struct { uint32_t magic, resets; i9_reset_info_t r; uint32_t sum; } reset_rec_t;
_Static_assert(sizeof(reset_rec_t) <= 128, "reset record: partial_rec_t follows at _reset_rec + 128");
extern uint8_t _reset_rec[];
#define RREC ((volatile reset_rec_t *)(void *)_reset_rec)
i9_reset_info_t i9_last_reset;
uint32_t i9_auto_resets;
static volatile uint32_t wdog_loops;                    /* Main-loop passes (and kicks). */
static uint32_t wdog_seen, wdog_stuck;
uint32_t proxy_activity(uint32_t *bytes);
size_t pc_heap_free(void);

uint32_t i9_uptime_s(void) { return (uint32_t)(pc_cycles64() / CONFIG_CLOCK_FREQUENCY); }
void i9_wdog_kick(void) { wdog_loops++; }
int i9_wdog_hw(void) {
#ifdef CSR_WATCHDOG0_BASE
    return wdog_next != 0;
#else
    return 0;
#endif
}

static uint32_t rrec_sum(void) {
    const volatile uint32_t *w = (const volatile uint32_t *)RREC;
    uint32_t h = 0x811c9dc5u;
    for (unsigned i = 0; i < offsetof(reset_rec_t, sum) / 4; i++) h = (h ^ w[i]) * 0x01000193u;
    return h;
}

/* Boot: take over the record (a reset by the watchdog or a trap), then leave the count only. */
static void reset_rec_boot(void) {
    volatile reset_rec_t *r = RREC;
    if (r->magic == RESET_MAGIC && r->sum == rrec_sum()) {
        i9_auto_resets = r->resets + (r->r.kind == I9_RESET_HW);     /* (Armed: nothing recorded.) */
        if (r->r.kind != I9_RESET_NONE) {
            i9_last_reset.kind = r->r.kind; i9_last_reset.cause = r->r.cause; i9_last_reset.epc = r->r.epc;
            i9_last_reset.tval = r->r.tval; i9_last_reset.ra = r->r.ra; i9_last_reset.up_s = r->r.up_s;
            i9_last_reset.heap_kb = r->r.heap_kb; i9_last_reset.conns = r->r.conns;
            if (i9_last_reset.kind == I9_RESET_HW) {
#ifdef CSR_WATCHDOG0_BASE
                printf("watchdog: reset #%lu without a record (the hardware watchdog: the CPU stuck where no "
                       "interrupt is taken?), %lu s up\n", (unsigned long)i9_auto_resets,
                    (unsigned long)i9_last_reset.up_s);
#else
                printf("watchdog: reset #%lu without a record (no hardware watchdog in this bitstream: a JTAG "
                       "reload?), %lu s up\n", (unsigned long)i9_auto_resets, (unsigned long)i9_last_reset.up_s);
#endif
            } else if (i9_last_reset.kind == I9_RESET_ASSERT) {
                const char *m = i9_reset_str(i9_last_reset.ra), *f = i9_reset_file(i9_last_reset.cause);
                printf("watchdog: reset #%lu after an lwIP assertion, %lu s up: \"%s\" (%s:%lu, called from "
                       "0x%08lx), heap %lu KB free, %lu connections\n", (unsigned long)i9_auto_resets,
                    (unsigned long)i9_last_reset.up_s, m ? m : "?", f ? f : "?", (unsigned long)i9_last_reset.tval,
                    (unsigned long)i9_last_reset.epc, (unsigned long)i9_last_reset.heap_kb,
                    (unsigned long)i9_last_reset.conns);
            } else
            printf("watchdog: reset #%lu after %s, %lu s up: mcause 0x%08lx mepc 0x%08lx mtval 0x%08lx "
                   "ra 0x%08lx, heap %lu KB free, %lu connections\n", (unsigned long)i9_auto_resets,
                i9_last_reset.kind == I9_RESET_TRAP ? "a trap" : "the main loop stopped",
                (unsigned long)i9_last_reset.up_s, (unsigned long)i9_last_reset.cause,
                (unsigned long)i9_last_reset.epc, (unsigned long)i9_last_reset.tval,
                (unsigned long)i9_last_reset.ra, (unsigned long)i9_last_reset.heap_kb,
                (unsigned long)i9_last_reset.conns);
        }
    }
    memset((void *)r, 0, sizeof(*r));
    r->magic = RESET_MAGIC; r->resets = i9_auto_resets; r->r.kind = I9_RESET_HW;   /* (Armed.) */
    r->sum = rrec_sum();
}

/* Record what happened, reset (soc_reset: the record out of the caches first). */
static void __attribute__((noreturn)) wdog_reset(uint32_t kind, uint32_t cause, uint32_t epc,
                                                 uint32_t tval, uint32_t ra) {
    volatile reset_rec_t *r = RREC;
    uint32_t bytes;
    __asm__ volatile("csrc mstatus, %0" :: "r"(1 << 3));    /* (No watchdog tick from here on.) */
    r->magic = RESET_MAGIC; r->resets = i9_auto_resets + (kind != I9_RESET_NONE);
    r->r.kind = kind; r->r.cause = cause; r->r.epc = epc; r->r.tval = tval; r->r.ra = ra;
    r->r.up_s = i9_uptime_s(); r->r.heap_kb = (uint32_t)(pc_heap_free() >> 10);
    r->r.conns = proxy_activity(&bytes);
    r->sum = rrec_sum();
    soc_reset();
}

const char *i9_reset_kind(uint32_t kind) {
    return kind == I9_RESET_TRAP ? "trap" : kind == I9_RESET_ASSERT ? "assert" :
           kind == I9_RESET_HW ? "hardware" : "hang";
}

/* A string of the record: in this image's .rodata, printable, terminated; a path's last part. */
const char *i9_reset_str(uint32_t p) {
    extern char _frodata[], _erodata[];
    if (p < (uint32_t)(uintptr_t)_frodata || p >= (uint32_t)(uintptr_t)_erodata) return NULL;
    const char *s = (const char *)(uintptr_t)p;
    for (const char *c = s; ; c++) {
        if (c >= _erodata || c - s > 255) return NULL;
        if (*c == 0) return s;
        if (*c < 0x20 || *c > 0x7e || *c == '"' || *c == '\\') return NULL;
    }
}
const char *i9_reset_file(uint32_t p) {
    const char *s = i9_reset_str(p), *base = s;
    if (s) for (; *s; s++) if (*s == '/') base = s + 1;
    return base;
}

/* lwIP's LWIP_PLATFORM_ASSERT (arch/cc.h). */
void __attribute__((noinline)) i9_assert_fail(const char *msg, const char *file, int line) {
    uint32_t from = (uint32_t)(uintptr_t)__builtin_return_address(0);
    con_sync();
    printf("\nlwIP assert: %s (%s:%d), called from 0x%08lx: reset\n", msg, file, line, (unsigned long)from);
    wdog_reset(I9_RESET_ASSERT, (uint32_t)(uintptr_t)file, from, (uint32_t)line, (uint32_t)(uintptr_t)msg);
}

#ifndef I9_PROFILE
#define MTIMECMP_LO (*(volatile uint32_t *)(CLINT_BASE + 0x4000))
#define MTIMECMP_HI (*(volatile uint32_t *)(CLINT_BASE + 0x4004))
static void wdog_cmp(uint64_t t) { MTIMECMP_HI = 0xffffffff; MTIMECMP_LO = (uint32_t)t; MTIMECMP_HI = (uint32_t)(t >> 32); }
#ifdef CSR_WATCHDOG0_BASE
#define WDOG_HW_ON ((1u << CSR_WATCHDOG0_CONTROL_ENABLE_OFFSET) | (1u << CSR_WATCHDOG0_CONTROL_RESET_OFFSET))
static void wdog_hw_feed(void) { watchdog0_control_write(WDOG_HW_ON | (1u << CSR_WATCHDOG0_CONTROL_FEED_OFFSET)); }
#endif

/* From the main loop's start: a tick per second. */
static void wdog_start(void) {
#ifdef CSR_WATCHDOG0_BASE
    watchdog0_cycles_write((uint32_t)WDOG_HW_S * CONFIG_CLOCK_FREQUENCY);
    wdog_hw_feed();
#endif
    wdog_seen = wdog_loops;
    wdog_next = pc_cycles64() + WDOG_TICK;
    wdog_cmp(wdog_next);
    __asm__ volatile("csrs mie, %0" :: "r"(1 << 7));        /* MTIE */
    __asm__ volatile("csrs mstatus, %0" :: "r"(1 << 3));    /* MIE  */
}

static void wdog_tick(uint32_t epc, uint32_t ra) {
    if (wdog_loops != wdog_seen) {
        wdog_seen = wdog_loops; wdog_stuck = 0;
#ifdef CSR_WATCHDOG0_BASE
        wdog_hw_feed();
#endif
        RREC->r.up_s = i9_uptime_s(); RREC->sum = rrec_sum();   /* (Armed record: when, if the hw resets.) */
    } else if (++wdog_stuck >= WDOG_LIMIT_TICKS) {
        con_sync();
        printf("\nWATCHDOG: main loop stopped for %lu ms at pc 0x%08lx (ra 0x%08lx): reset\n",
            (unsigned long)(WDOG_LIMIT_TICKS * 1000 / WDOG_TICK_HZ), (unsigned long)epc, (unsigned long)ra);
        wdog_reset(I9_RESET_HANG, 0, epc, 0, ra);
    }
    wdog_next += WDOG_TICK;
    if ((int64_t)(wdog_next - pc_cycles64()) < 0) wdog_next = pc_cycles64() + WDOG_TICK;
    wdog_cmp(wdog_next);
}
#endif

/* Control API: POST /restart, and to check the above on the board, POST /debug/trap (an illegal
 * instruction), /debug/hang (a loop that never returns), /debug/hwhang (the same with interrupts off:
 * a CPU stuck on the bus) and /debug/assert (a failed lwIP assertion).
 * Done by the main loop 300 ms later, once the reply has gone out. */
static int restart_what;
static uint32_t restart_at;
void i9_restart_request(int what) { restart_what = what; restart_at = i9_now_ms() + 300; }
static void restart_poll(void) {
    if (!restart_what || (int32_t)(i9_now_ms() - restart_at) < 0) return;
    int what = restart_what;
    restart_what = 0;
    con_sync();
    printf("control: %s\n", what == I9_RESTART ? "restart" : what == I9_RESTART_TRAP ? "test: trap" :
                             what == I9_RESTART_HANG ? "test: hang" : what == I9_RESTART_HWHANG ?
                             "test: hang with interrupts off" : "test: assertion");
    con_queued = 1;
    if (what == I9_RESTART_TRAP) __asm__ volatile("unimp");
    if (what == I9_RESTART_HANG) for (;;) __asm__ volatile("" ::: "memory");
    if (what == I9_RESTART_HWHANG) {                         /* (Only the hardware watchdog is left.) */
        __asm__ volatile("csrc mstatus, %0" :: "r"(1 << 3));
        for (;;) __asm__ volatile("" ::: "memory");
    }
    LWIP_ASSERT("test (POST /debug/assert)", what != I9_RESTART_ASSERT);
    wdog_reset(I9_RESET_NONE, 0, 0, 0, 0);
}

void trap_dispatch(uint32_t cause, uint32_t epc, uint32_t tval, uint32_t ra) {
#ifndef I9_PROFILE
    if (cause == 0x80000007) { wdog_tick(epc, ra); return; }  /* Machine timer interrupt. */
#endif
#ifdef I9_PROFILE
    if (cause == 0x80000007) {                                  /* Machine timer interrupt. */
        uint32_t b = (epc - MAIN_RAM_BASE) >> PROF_SHIFT;
        if (!prof_frozen) {
            if (b < PROF_BUCKETS) prof_hist[b]++; else prof_out++;
            prof_total++;
            uint32_t lp = i9_rx_last[1];
            if (lp && (uint32_t)pc_cycles64() - lp > CONFIG_CLOCK_FREQUENCY / 333) {
                uint32_t r = (ra - MAIN_RAM_BASE) >> RA_SHIFT;
                if (b < PROF_BUCKETS) plong_hist[b]++;
                if (r < PROF_BUCKETS / 4) plong_ra[r]++;
                plong_ph[ph_now < PH_N ? ph_now : PH_REST]++;
                plong_total++;
            }
            if (epc - (uint32_t)(uintptr_t)pc_cpu_memcpy < (uint32_t)((uintptr_t)&memmove + 0x100 - (uintptr_t)pc_cpu_memcpy)) {
                uint32_t r = (ra - MAIN_RAM_BASE) >> RA_SHIFT;
                if (r < PROF_BUCKETS / 4) prof_ra[r]++;
            }
        }
        prof_arm();
        return;
    }
#endif
    con_sync();
    printf("\nTRAP mcause=0x%08lx mepc=0x%08lx mtval=0x%08lx ra=0x%08lx: reset\n",
        (unsigned long)cause, (unsigned long)epc, (unsigned long)tval, (unsigned long)ra);
    wdog_reset(I9_RESET_TRAP, cause, epc, tval, ra);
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
    if (f && keys_safe_mode()) {
        printf("config: key SW3 held: safe mode, the built-in configuration (the stored one is kept)\n");
        f = NULL;
    }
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
    full_reset_check();
    printf("\n== i9plus bare-metal proxy router (lwIP %s, proxy-core) ==\n", LWIP_VERSION_STRING);
    reset_rec_boot();
    if (i9_partial_resets)
        printf("watchdog: the reset reached only the CPU %lu times before it took (soc_rst missed by the MMCM: "
               "this bitstream's CRG), %lu in all\n", (unsigned long)i9_partial_resets, (unsigned long)i9_partial_total);
    if (pc_hw_aead_attach((volatile uint32_t *)PC_AEAD_CSR_BASE, (volatile uint32_t *)PC_AEAD_BUF_BASE,
                          PC_AEAD_BUF_SIZE) == 0)
        printf("crypto: ChaCha20-Poly1305 FPGA engine\n");
    else
        printf("crypto: ChaCha20-Poly1305 in software (no engine)\n");
#ifdef PC_AESGCM_CSR_BASE
    if (pc_hw_aesgcm_attach((volatile uint32_t *)PC_AESGCM_CSR_BASE) == 0)
        printf("crypto: AES-GCM FPGA engine\n");
#endif

    const char *err;
    attach_ruledb();
    cfgp = load_config();
    if (cfg_install(cfgp, &err) < 0) { printf("config: %s\n", err); for (;;) ; }
    for (int i = 0; i < cfg.n_outbounds; i++)
        printf("outbound %s: %s %s:%u (%s)%s%s\n", cfg.outbounds[i].name, cfg.outbounds[i].proto->type,
            cfg.outbounds[i].server, cfg.outbounds[i].port,
            pc_hw_aead_present() || pc_hw_aesgcm_present() ? "hw" : "sw",
            cfg.outbounds[i].dialer ? " via " : "",
            cfg.outbounds[i].dialer ? pc_target_name(&cfg, cfg.outbounds[i].dialer - 1) : "");
    printf("rules: %d (%d skipped), groups: %d\n", cfg.n_rules, cfg.n_skipped, cfg.n_groups);
#ifndef CSR_XADC_SIM_TEMPERATURE_ADDR
    x25519_hw_init(1);
    rsa_hw_init(1);
#else
    x25519_hw_init(0);                       /* (Simulation: the RFC vector only, the software ladder takes minutes.) */
    rsa_hw_init(0);
#endif
    sha256_hw_init();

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
    portdet_start(&lan_if, &wan_if, cfg.wan_ip[0] ? &gw : NULL);   /* (Either port can be the WAN.) */
#if defined(CSR_LEDS_BASE) || defined(CSR_STATLED_BASE)
    sys_timeout(100, led_tick, NULL);
#endif
    keys_start();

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
#ifndef I9_PROFILE
    uint32_t step_max[4] = {0, 0, 0, 0};                /* Longest LAN / WAN poll, timers, proxy pass. */
#endif
    con_queued = 1;
#ifndef I9_PROFILE
    wdog_start();
#endif
    for (;;) {
        wdog_loops++;
        restart_poll();
#ifdef I9_PROFILE
        uint64_t t0 = i9_cycles();
        ph_now = PH_LAN;
        con_drain();
        ph_frames[0] += (uint32_t)liteeth_poll(&lan_if, RX_BUDGET);
        uint64_t t1 = i9_cycles();
        ph_now = PH_WAN;
        ph_frames[1] += (uint32_t)liteeth_poll(&wan_if, RX_BUDGET);
        uint64_t t2 = i9_cycles();
        ph_now = PH_TMR;
        tmr_t0 = (uint32_t)t2;
        sys_check_timeouts();
        tcp_tmr_more();
        tcp_cc_poll();
        uint64_t t3 = i9_cycles();
        ph_now = PH_PROXY;
        proxy_poll();
        thermal_poll();
        uint64_t t4 = i9_cycles();
        ph_now = PH_REST;
        if (!prof_frozen) {
            ph_cyc[PH_LAN] += t1 - t0; ph_cyc[PH_WAN] += t2 - t1; ph_cyc[PH_TMR] += t3 - t2; ph_cyc[PH_PROXY] += t4 - t3;
            ph_loops++;
        }
#else
        /* (Longest pass of each step: frames wait in the engines' 8 KB FIFOs meanwhile.) */
        uint32_t t0 = (uint32_t)i9_cycles();
        con_drain();
        liteeth_poll(&lan_if, RX_BUDGET);
        uint32_t t1 = (uint32_t)i9_cycles();
        liteeth_poll(&wan_if, RX_BUDGET);
        uint32_t t2 = (uint32_t)i9_cycles();
        tmr_t0 = t2;
        sys_check_timeouts();
        tcp_tmr_more();
        tcp_cc_poll();              /* (Paced segments whose time has come.) */
        uint32_t t3 = (uint32_t)i9_cycles();
        proxy_poll();
        thermal_poll();
        uint32_t t4 = (uint32_t)i9_cycles();
        if (t1 - t0 > step_max[0]) step_max[0] = t1 - t0;
        if (t2 - t1 > step_max[1]) step_max[1] = t2 - t1;
        if (t3 - t2 > step_max[2]) step_max[2] = t3 - t2;
        if (t4 - t3 > step_max[3]) step_max[3] = t4 - t3;
#endif
#ifndef PC_NO_VLESS
        pc_vless_prepare();         /* (VLESS key pairs ahead on the X25519 engine: a status read.) */
#endif
#ifndef PC_NO_TROJAN
        pc_trojan_prepare();        /* (Trojan's: the engine is free for one of them at a time.) */
#endif
        thermal_idle();
#ifdef CSR_ETHPHY_MDIO_W_ADDR
        phy_poll();
#endif
        if (i9_now_ms() - last_stat > 2000 || i9_stats_request) {
            uint32_t rx0, tx0, d0, rx1, tx1, d1;
            int requested = i9_stats_request;
            (void)requested;                            /* (PROFILE builds.) */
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
            if (n_phy) { phy_print(); phy_diag(); }
#endif
#ifndef I9_PROFILE
            printf("main loop, longest step: lan %lu us, wan %lu us, timers %lu us, proxy %lu us\n",
                (unsigned long)(step_max[0] / (CONFIG_CLOCK_FREQUENCY / 1000000)),
                (unsigned long)(step_max[1] / (CONFIG_CLOCK_FREQUENCY / 1000000)),
                (unsigned long)(step_max[2] / (CONFIG_CLOCK_FREQUENCY / 1000000)),
                (unsigned long)(step_max[3] / (CONFIG_CLOCK_FREQUENCY / 1000000)));
            step_max[0] = step_max[1] = step_max[2] = step_max[3] = 0;
#endif
            thermal_stats();
            proxy_stats();
            dhcpd_stats();
            portdet_stats();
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
#ifdef I9_PROFILE
        if (!prof_frozen) ph_cyc[PH_REST] += i9_cycles() - t4;
#endif
    }
    return 0;
}
