/*
 * lwIP netif driver for the DMA MACs (hw/ethdma.py), polled.
 *
 * RX: the engine writes each frame into a 2 KB buffer we gave it (frame at +2: ETH_PAD_SIZE) and
 *     reports length + one's complement sum. Zero copy: the buffer is lent to lwIP as a custom pbuf
 *     and given back to the engine when lwIP frees it. When the engine runs low on buffers (lwIP
 *     holding many), frames are copied into pool pbufs instead, so held pbufs can never starve RX.
 *     TCP/UDP checksums are verified here from the hardware sum (lwIP's checks are off for these
 *     netifs). Receive offload (GRO): consecutive in-order TCP segments of one lwIP connection in a
 *     poll batch are handed to lwIP as one segment (a pbuf chain of the frames, headers of the
 *     first), and a run of pure ACKs of one connection as its last one: lwIP's per-segment work
 *     (input, ACK, callbacks) is done once per batch. While a crypto engine works (the proxy's
 *     busy hook: ethdma_stage), frames are taken from the MAC, checked and merged ahead into a
 *     ready queue, handed to lwIP (in order) at the next poll, or at once, those the proxy accepts
 *     (plain segments of its relaying connections) when its pump allows it.
 * TX: scatter-gather straight from the pbuf chain (no copy); the frame keeps a pbuf reference
 *     until the engine has read it (TX_DONE), which also keeps lwIP from rewriting a TCP segment
 *     still in flight (tcp_output_segment_busy). TCP/UDP checksums are inserted by the engine:
 *     the field is seeded with the pseudo-header sum. Segmentation offload (GSO): a TCP segment
 *     larger than the MTU (lwIP connections given a large MSS, see proxy_lwip.c) is sent as
 *     MTU-sized frames: per frame a copy of the headers (length, IP id and checksum, sequence
 *     number, PSH/FIN on the last one) followed by its slice of the payload, still zero copy.
 */
#include <string.h>
#include <stdio.h>
#include <generated/csr.h>
#include <generated/soc.h>
#include <generated/mem.h>

#include "lwip/opt.h"
#include "lwip/def.h"
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "lwip/etharp.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ip.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "netif/ethernet.h"
#include "netif_liteeth.h"

#ifdef CSR_ETHDMA0_BASE

u16_t lwip_standard_chksum(const void *dataptr, int len);   /* lwIP inet_chksum.c (memory order). */
void  ethdma_print_stats(void);
int   i9_rx_pressure(void);

/* RX buffers of each MAC (powers of 2; hw/common.py ETH_NBUFS: the WAN has more). */
#ifdef ETHDMA0_NBUFS
#define NBUFS0    ETHDMA0_NBUFS
#else
#define NBUFS0    ETHDMA_NBUFS
#endif
#ifdef ETHDMA1_NBUFS
#define NBUFS1    ETHDMA1_NBUFS
#else
#define NBUFS1    ETHDMA_NBUFS
#endif
#define NBUFS_MAX (NBUFS0 > NBUFS1 ? NBUFS0 : NBUFS1)
#define BUF_SIZE  2048
/* Copy (don't lend) when fewer buffers are left in the engine: a reserve for the next burst (Wi-Fi
 * aggregates, up to 64 frames; a proxied download at ~100 Mbit/s: 8 frames per ms, against poll
 * gaps of up to ~10 ms while a run of out-of-order segments is processed: with 48 of 128 the WAN
 * engine overflowed hundreds of frames per transfer). Lent buffers are those lwIP and the proxy
 * hold: out-of-order segments for an RTT, data waiting for the other side. Percent of the MAC's
 * buffers: 50 (WAN 256 of 512, LAN 64 of 128). Board, 110 MHz, local bench 2 x 50 MiB per
 * protocol: 75% copied 101k frames and let 100 overflow, 50% 59k and 6 (ss aes down 221-227 ->
 * 238-240 Mbit/s); the LAN engine never went below 84 free. */
#ifndef LOW_WATER_PCT
#define LOW_WATER_PCT 50
#endif
#define TX_RING   64
#define TX_DESC   32
#define MAX_SG    8             /* Longer chains (or non-RAM data) go through a bounce pbuf. */
#define GSO_SEG   1460          /* TCP payload per frame of a segment larger than the MTU. */
#define HDR_SLOT  128           /* Header copy of a GSO frame (one slot per TX queue entry). */

typedef struct ethdma ethdma_t;

/* Receive offload: the run being gathered (frames of one connection, in order). */
#define GRO_MAX   32            /* Frames per merged segment (IP length stays < 64 KB). */
#define RQ_N      64            /* Ready queue (packets staged during crypto work). */
enum { G_NONE, G_DATA, G_ACK };
typedef struct {
    struct pbuf *seg[GRO_MAX];
    int      n, kind;
    uint32_t saddr, daddr, ports;   /* Network order (as in the headers). */
    uint32_t next_seq, ack;         /* Host order: after the last data byte; last frame's ACK. */
    uint32_t ip_len;
    uint8_t  ack_raw[4], wnd_raw[2], psh;
} gro_t;

typedef struct {
    struct pbuf_custom pc;
    ethdma_t *m;
    uint16_t idx;
} rxbuf_t;

struct ethdma {
    uintptr_t rx_base, rx_free, rx_done, rx_pop, rx_drops;
    uintptr_t tx_addr, tx_csum, tx_len, tx_space, tx_done, rx_errors;
    uint8_t  *bufs;
    uint32_t  nbufs, low_water;
    rxbuf_t   rxb[NBUFS_MAX];
    uint16_t  given[NBUFS_MAX]; /* Buffers given to the engine, in order (it uses them in order). */
    uint32_t  g_head, g_tail;
    struct { struct pbuf *p; uint32_t seq; } txq[TX_RING];
    uint32_t  tq_head, tq_tail, tx_seq;
    uint32_t  rx_frames, tx_frames, sw_drops, csum_errors, rx_copies, tx_bounces;
    uint32_t  gro_merged, gro_acks, gso_segs, gso_frames, tso_segs, staged;
    uint32_t  tx_ctl;           /* Last value written to the (sticky) tx_csum CSR. */
    gro_t     gro;
    struct netif *netif;
    struct pbuf *rq[RQ_N];      /* Ready queue: packets for lwIP, in order. */
    uint32_t  rq_head, rq_tail;
    int       staging, hold;        /* hold: the queue's head waits for the main loop (and the rest). */
    uint32_t  hooked, held;
    uint32_t  tx_full_cycles;           /* Waiting for TX ring room. */
    uint32_t  quiet;                    /* Staging: polls in a row with nothing new (run pending). */
    uint32_t  tx_room;          /* TX descriptors known free (a lower bound: the CSR read is slow). */
    /* RX service, since the last stats line: longest time between polls (cycles), fewest buffers
     * left with the engine after a poll (all its frames taken), most frames taken in one poll. */
    uint32_t  last_poll, gap_max, free_min, burst_max;
    uint32_t  rx_timed_out;         /* Polls ended by the time limit (RX_TIME_US). */
    uint8_t   hdr[TX_RING][HDR_SLOT] __attribute__((aligned(4)));
};

#define CSRS(n) \
    CSR_ETHDMA##n##_RX_BASE_ADDR, CSR_ETHDMA##n##_RX_FREE_ADDR, CSR_ETHDMA##n##_RX_DONE_ADDR, \
    CSR_ETHDMA##n##_RX_POP_ADDR, CSR_ETHDMA##n##_RX_DROPS_ADDR, CSR_ETHDMA##n##_TX_ADDR_ADDR, \
    CSR_ETHDMA##n##_TX_CSUM_ADDR, CSR_ETHDMA##n##_TX_LEN_ADDR, CSR_ETHDMA##n##_TX_SPACE_ADDR, \
    CSR_ETHDMA##n##_TX_DONE_ADDR, CSR_ETHDMA##n##_RX_ERRORS_ADDR

static uint8_t rxmem0[NBUFS0 * BUF_SIZE] __attribute__((aligned(BUF_SIZE)));
#ifdef CSR_ETHDMA1_BASE
static uint8_t rxmem1[NBUFS1 * BUF_SIZE] __attribute__((aligned(BUF_SIZE)));
#endif
_Static_assert((NBUFS0 & (NBUFS0 - 1)) == 0 && (NBUFS1 & (NBUFS1 - 1)) == 0, "RX buffers: powers of 2");

/* CSRs (in ethdma_t's order), RX memory and buffers of each MAC. The rest of ethdma_t starts
 * zeroed: in .bss, not in the image. */
static const struct { uintptr_t csr[11]; uint8_t *bufs; uint32_t nbufs; } mac_cfg[] = {
    { { CSRS(0) }, rxmem0, NBUFS0 },
#ifdef CSR_ETHDMA1_BASE
    { { CSRS(1) }, rxmem1, NBUFS1 },
#endif
};

#define NMACS ((int)(sizeof(mac_cfg) / sizeof(mac_cfg[0])))
static ethdma_t macs[NMACS];

static void macs_setup(void) {
    for (int i = 0; i < NMACS; i++) {
        ethdma_t *m = &macs[i];
        const uintptr_t *c = mac_cfg[i].csr;
        if (m->bufs) continue;
        m->rx_base = c[0]; m->rx_free = c[1];  m->rx_done = c[2]; m->rx_pop = c[3]; m->rx_drops = c[4];
        m->tx_addr = c[5]; m->tx_csum = c[6];  m->tx_len = c[7];  m->tx_space = c[8]; m->tx_done = c[9];
        m->rx_errors = c[10];
        m->bufs = mac_cfg[i].bufs;
        m->nbufs = mac_cfg[i].nbufs;
#ifdef NBUFS1_USE                       /* (A/B tests: fewer WAN buffers than the engine takes.) */
        if (i == 1 && NBUFS1_USE < m->nbufs) m->nbufs = NBUFS1_USE;
#endif
        m->low_water = m->nbufs * LOW_WATER_PCT / 100;
        m->free_min = ~0u;
        m->tx_ctl = ~0u;
    }
}

static inline uint32_t rd(uintptr_t a)              { return csr_read_simple(a); }
static inline void     wr(uintptr_t a, uint32_t v)  { csr_write_simple(v, a); }

/* tx_csum: checksum / TSO control of the next descriptors (sticky: written when it changes). */
static inline void set_ctl(ethdma_t *m, uint32_t v) {
    if (v != m->tx_ctl) { wr(m->tx_csum, v); m->tx_ctl = v; }
}

static inline int in_ram(const void *p, uint32_t len) {
    uintptr_t a = (uintptr_t)p;
    return a >= MAIN_RAM_BASE && a + len <= MAIN_RAM_BASE + MAIN_RAM_SIZE;
}

static inline uint32_t fold(uint32_t s) {
    s = (s & 0xffff) + (s >> 16);
    return (s & 0xffff) + (s >> 16);
}

/* Pseudo-header sum, memory order (lwIP convention). ip: 4-byte aligned IPv4 header. */
static inline uint32_t pseudo_sum(const uint8_t *ip, uint32_t proto, uint32_t l4len) {
    const uint16_t *h = (const uint16_t *)(ip + 12);
    return (uint32_t)h[0] + h[1] + h[2] + h[3] + lwip_htons((u16_t)proto) + lwip_htons((u16_t)l4len);
}

/* RX ------------------------------------------------------------------------------------------- */

static inline void give(ethdma_t *m, uint16_t idx) {
    m->given[m->g_tail++ & (m->nbufs - 1)] = idx;
    wr(m->rx_free, idx);
}

static void rxbuf_free(struct pbuf *p) {
    rxbuf_t *b = (rxbuf_t *)p;
    give(b->m, b->idx);
}

/* TCP/UDP checksum of a received frame (f: frame, 4-byte aligned + 2). 1: good or not checked. */
static int rx_csum_ok(const uint8_t *f, uint32_t len, uint32_t hwsum) {
    if (f[12] != 0x08 || f[13] != 0x00) return 1;               /* Not IPv4. */
    const uint8_t *ip = f + 14;
    uint32_t ihl = (ip[0] & 15u) * 4, tot = ((uint32_t)ip[2] << 8) | ip[3], proto = ip[9];
    if ((ip[0] >> 4) != 4 || ihl < 20 || tot < ihl || 14 + tot > len) return 1;   /* lwIP drops. */
    if ((ip[6] & 0x3f) || ip[7]) return 1;                      /* Fragment (no reassembly). */
    if (proto != IP_PROTO_TCP && proto != IP_PROTO_UDP) return 1;
    const uint8_t *l4 = ip + ihl;
    uint32_t l4len = tot - ihl;
    if (proto == IP_PROTO_UDP && l4len >= 8 && l4[6] == 0 && l4[7] == 0) return 1;  /* No sum. */
    /* Hardware sum covers bytes 14.. to the frame's end: the IP header (which sums to 0 when valid)
     * and L4, and Ethernet padding if any (short frames: 60-byte pure ACKs), which adds nothing
     * when zeros, as it should be; else sum the L4 bytes here. */
    uint32_t s = hwsum;
    for (const uint8_t *q = f + 14 + tot, *e = f + len; q < e; q++)
        if (*q) { s = lwip_standard_chksum(l4, (int)l4len); break; }
    return fold(s + pseudo_sum(ip, proto, l4len)) == 0xffff;
}

#ifdef I9_DBG_FRAMES
/* (Debug builds: the first frames of the LAN engine after each boot, both ways.) */
static int dbg_rx, dbg_tx;                         /* (Set at init: .data is not reloaded by a warm reset in simulation.) */
static void dbg_frame(const char *dir, uint32_t a, uint32_t b, const uint8_t *f, uint32_t len) {
    printf("dbg %s %lx %lx len %lu:", dir, (unsigned long)a, (unsigned long)b, (unsigned long)len);
    for (uint32_t i = 0; i < len && i < 54; i++) printf("%s%02x", (i == 6 || i == 12 || i == 14 || i == 34) ? " " : "", f[i]);
    printf("\n");
}
#endif

/* GRO ----------------------------------------------------------------------------------------- */

static void tx_reap(ethdma_t *m);

/* A packet for lwIP: now, or into the ready queue while staging. */
static void deliver(struct netif *netif, ethdma_t *m, struct pbuf *p) {
    if (m->staging) { m->rq[m->rq_tail++ % RQ_N] = p; return; }
    if (netif->input(p, netif) != ERR_OK) pbuf_free(p);
}

static inline uint32_t rd32be(const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
/* (IP addresses, ports: received frames' IP and TCP headers are 4-byte aligned, as pseudo_sum()
 * takes them: buffer + 2-byte pad + 14; one load instead of four byte loads through the stack.) */
static inline uint32_t rd32(const uint8_t *b) { uint32_t v; memcpy(&v, __builtin_assume_aligned(b, 4), 4); return v; }

/* Hand the gathered run to lwIP: one frame, or the frames chained as one segment (IP length,
 * header checksum, ACK / window / PSH of the last frame). */
static void gro_flush(struct netif *netif, ethdma_t *m) {
    gro_t *g = &m->gro;
    if (!g->n) return;
    struct pbuf *h = g->seg[0];
    if (g->n > 1) {
        u16_t tot = 0;
        for (int i = g->n - 1; i >= 0; i--) {
            g->seg[i]->next = i + 1 < g->n ? g->seg[i + 1] : NULL;
            tot = (u16_t)(tot + g->seg[i]->len);
            g->seg[i]->tot_len = tot;
        }
        uint8_t *ip = (uint8_t *)h->payload + ETH_PAD_SIZE + 14, *th = ip + 20;
        ip[2] = (uint8_t)(g->ip_len >> 8); ip[3] = (uint8_t)g->ip_len;
        ip[10] = ip[11] = 0;
        u16_t c = inet_chksum(ip, 20);
        memcpy(ip + 10, &c, 2);
        memcpy(th + 8, g->ack_raw, 4);
        memcpy(th + 14, g->wnd_raw, 2);
        th[13] |= g->psh;
        m->gro_merged += (uint32_t)g->n - 1;
    }
    g->n = 0;
    g->kind = G_NONE;
    deliver(netif, m, h);
}

/* A pure ACK that the run of ACKs takes in place of its frame (as gro_input() would, before a
 * pbuf is made for it): its headers copied over the run's frame, its buffer given back at once
 * (a pbuf neither made nor freed, for most of the ACKs a downloading client sends). 1: taken. */
static int gro_ack_take(ethdma_t *m, const uint8_t *f, uint32_t len) {
    gro_t *g = &m->gro;
    if (g->kind != G_ACK || !g->n) return 0;
    const uint8_t *ip = f + 14, *th = ip + 20;
    if (len < 54 || f[12] != 0x08 || f[13] != 0x00 || ip[0] != 0x45 || (ip[6] & 0x3f) || ip[7] ||
        ip[9] != IP_PROTO_TCP || ip[2] || ip[3] != 40 || th[12] != 0x50 || th[13] != 0x10)
        return 0;
    uint32_t ack = rd32be(th + 8);
    if (rd32(ip + 12) != g->saddr || rd32(ip + 16) != g->daddr || rd32(th) != g->ports ||
        rd32be(th + 4) != g->next_seq || (int32_t)(ack - g->ack) <= 0)
        return 0;
    memcpy((uint8_t *)g->seg[0]->payload + ETH_PAD_SIZE, f, 54);   /* (Same IP length: 40.) */
    g->ack = ack;
    m->gro_acks++;
    return 1;
}

/* Deliver a received frame (f: frame in p at ETH_PAD_SIZE, len bytes), through the run. */
static void gro_input(struct netif *netif, ethdma_t *m, struct pbuf *p, const uint8_t *f, uint32_t len) {
    gro_t *g = &m->gro;
    const uint8_t *ip = f + 14, *th = ip + 20;
    uint32_t tot;
    /* IPv4 without options, not a fragment, TCP without options, flags ACK or ACK+PSH. */
    if (f[12] != 0x08 || f[13] != 0x00 || ip[0] != 0x45 || (ip[6] & 0x3f) || ip[7] || ip[9] != IP_PROTO_TCP ||
        (th[12] >> 4) != 5 || (th[13] & ~0x08) != 0x10 ||
        (tot = (uint32_t)ip[2] << 8 | ip[3]) < 40 || 14 + tot > len) {
        gro_flush(netif, m);
        deliver(netif, m, p);
        return;
    }
    uint32_t saddr = rd32(ip + 12), daddr = rd32(ip + 16), ports = rd32(th);
    uint32_t seq = rd32be(th + 4), ack = rd32be(th + 8), plen = tot - 40;
    int same = g->n && g->saddr == saddr && g->daddr == daddr && g->ports == ports;
    if (same && g->kind == G_DATA && plen && seq == g->next_seq && g->n < GRO_MAX &&
        g->ip_len + plen <= 0xffff - 64) {
        pbuf_remove_header(p, ETH_PAD_SIZE + 54);       /* Payload only (and no Ethernet padding). */
        p->len = p->tot_len = (u16_t)plen;
        g->seg[g->n++] = p;
        g->next_seq += plen; g->ip_len += plen;
        memcpy(g->ack_raw, th + 8, 4); memcpy(g->wnd_raw, th + 14, 2);
        g->psh |= th[13] & 0x08;
        return;
    }
    if (same && g->kind == G_ACK && !plen && seq == g->next_seq && (int32_t)(ack - g->ack) > 0) {
        pbuf_free(g->seg[0]);                           /* A later ACK of the run replaces it. */
        g->seg[0] = p; g->ack = ack;
        m->gro_acks++;
        return;
    }
    gro_flush(netif, m);
    /* A new run: only for established lwIP connections (not the frames the NAT forwards). */
    ip_addr_t src, dst;
    ip_addr_set_ip4_u32_val(src, saddr); ip_addr_set_ip4_u32_val(dst, daddr);
    struct tcp_pcb *pcb = tcp_hash_lookup(lwip_ntohs((u16_t)ports), lwip_ntohs((u16_t)(ports >> 16)), &src, &dst,
                                          netif_get_index(netif));
    if (!pcb || pcb->state != ESTABLISHED) {
        deliver(netif, m, p);
        return;
    }
    if (plen) pbuf_realloc(p, (u16_t)(ETH_PAD_SIZE + 14 + tot));     /* (No Ethernet padding.) */
    g->seg[0] = p; g->n = 1;
    g->kind = plen ? G_DATA : G_ACK;
    g->saddr = saddr; g->daddr = daddr; g->ports = ports;
    g->next_seq = seq + plen; g->ack = ack; g->ip_len = tot;
    memcpy(g->ack_raw, th + 8, 4); memcpy(g->wnd_raw, th + 14, 2);
    g->psh = 0;
}

uint64_t i9_cycles(void);
uint32_t i9_rx_last[NMACS];             /* (Profiler: samples taken while a MAC waits long for a poll.) */
/* Up to `budget` frames; lim: stop after lim cycles from t0 (0: no limit), the rest at the next poll. */
static int rx_poll(struct netif *netif, ethdma_t *m, int budget, uint32_t t0, uint32_t lim) {
    int n = 0;
    uint32_t now = (uint32_t)i9_cycles();
    if (m->last_poll && now - m->last_poll > m->gap_max) m->gap_max = now - m->last_poll;
    m->last_poll = now;
    i9_rx_last[m - macs] = now;
    while (n < budget) {
        if (m->staging && m->rq_tail - m->rq_head > RQ_N - 2) break;     /* (A frame: <= 2 packets.) */
        if (lim && n && (uint32_t)i9_cycles() - t0 > lim) { m->rx_timed_out++; break; }
        uint32_t d = rd(m->rx_done);
        if (!(d & (1u << 15))) break;
        wr(m->rx_pop, 1);
        n++;
        uint32_t len = d & 0xfff, err = (d >> 12) & 1, hwsum = d >> 16;
        uint16_t idx = m->given[m->g_head++ & (m->nbufs - 1)];
        uint8_t *buf = m->bufs + (uint32_t)idx * BUF_SIZE;      /* Pad (2 bytes) + frame. */
#ifdef I9_DBG_FRAMES
        if (m == macs && dbg_rx > 0) { dbg_rx--; dbg_frame("rx", d, idx, buf + ETH_PAD_SIZE, len); }
#endif
        if (err || len < 14 || len > 1518) { m->sw_drops++; give(m, idx); continue; }
        if (!rx_csum_ok(buf + ETH_PAD_SIZE, len, hwsum)) { m->csum_errors++; give(m, idx); continue; }
        if (gro_ack_take(m, buf + ETH_PAD_SIZE, len)) { m->rx_frames++; give(m, idx); continue; }
        struct pbuf *p;
        if (m->g_tail - m->g_head < m->low_water) {
            p = pbuf_alloc(PBUF_RAW, (u16_t)(len + ETH_PAD_SIZE), PBUF_POOL);
            if (p && p->next == NULL) memcpy(p->payload, buf, len + ETH_PAD_SIZE);
            else if (p) { pbuf_free(p); p = NULL; }
            give(m, idx);
            m->rx_copies++;
        } else {
            rxbuf_t *b = &m->rxb[idx];
            p = pbuf_alloced_custom(PBUF_RAW, (u16_t)(len + ETH_PAD_SIZE), PBUF_REF, &b->pc, buf, BUF_SIZE);
            if (!p) give(m, idx);
        }
        if (!p) { m->sw_drops++; continue; }
        m->rx_frames++;
        gro_input(netif, m, p, (const uint8_t *)p->payload + ETH_PAD_SIZE, len);
    }
    if (!m->staging) gro_flush(netif, m);           /* (Staging: the run goes on at the next poll.) */
    if (n < budget && m->g_tail - m->g_head < m->free_min) m->free_min = m->g_tail - m->g_head;
    if ((uint32_t)n > m->burst_max) m->burst_max = (uint32_t)n;
    return n;
}

/* The lwIP pcb of a queued packet, if it is a plain TCP segment (flags ACK, maybe PSH) for one. */
static struct tcp_pcb *plain_seg_pcb(struct netif *netif, struct pbuf *p) {
    const uint8_t *f = (const uint8_t *)p->payload + ETH_PAD_SIZE, *ip = f + 14;
    if (p->len < ETH_PAD_SIZE + 14 + 20 || f[12] != 0x08 || f[13] != 0x00 || (ip[0] >> 4) != 4 ||
        (ip[6] & 0x3f) || ip[7] || ip[9] != IP_PROTO_TCP)
        return NULL;
    uint32_t ihl = (ip[0] & 15u) * 4;
    const uint8_t *th = ip + ihl;
    if (ihl < 20 || p->len < ETH_PAD_SIZE + 14 + ihl + 20 || (th[13] & ~0x08) != 0x10) return NULL;
    ip_addr_t src, dst;
    uint32_t ports = rd32(th);
    ip_addr_set_ip4_u32_val(src, rd32(ip + 12)); ip_addr_set_ip4_u32_val(dst, rd32(ip + 16));
    return tcp_hash_lookup(lwip_ntohs((u16_t)ports), lwip_ntohs((u16_t)(ports >> 16)), &src, &dst,
                           netif_get_index(netif));
}

/* Crypto engine busy (proxy hook), a step: finished TX, up to `budget` frames per MAC taken ahead
 * into its ready queue and, with ok (the pump allows lwIP input), the queue's head given to lwIP
 * if ok accepts its pcb; else it and what follows wait for the main loop (hold). A run that stopped
 * growing is merged first. -1: nothing more to do in this wait (queues full or held). */
int ethdma_stage(int budget, int (*ok)(struct tcp_pcb *pcb));
uint64_t i9_cycles(void);
#define STAGE_RUN   8                   /* Segments. */
#define STAGE_QUIET 8                   /* Empty polls (~2 frame times at 1 Gbit/s). */
uint32_t ethdma_stage_cycles;           /* Of them, frames staged or given (not polling in vain). */
uint32_t ethdma_vain_empty, ethdma_vain_held;  /* Polling in vain: nothing received / input held back. */
int ethdma_stage(int budget, int (*ok)(struct tcp_pcb *pcb)) {
    int more = 0;
    uint32_t t0 = (uint32_t)i9_cycles(), did = 0;
    for (int i = 0; i < NMACS; i++) {
        ethdma_t *m = &macs[i];
        if (!m->netif) continue;
        tx_reap(m);
        int give = ok && !m->hold;
        m->staging = 1;
        int n = rx_poll(m->netif, m, budget, 0, 0);
        /* A pending run goes to lwIP once it is long, or when the next frame is not coming (each
         * delivery costs a TCP input pass: polling on every gap between frames halved merging). */
        if (n) m->quiet = 0;
        else if (give && m->rq_head == m->rq_tail && m->gro.n &&
                 (m->gro.n >= STAGE_RUN || ++m->quiet >= STAGE_QUIET)) {
            gro_flush(m->netif, m);
            m->quiet = 0;
        }
        m->staging = 0;
        m->staged += (uint32_t)n;
        did |= (uint32_t)n;
        if (give && m->rq_head != m->rq_tail) {
            struct pbuf *p = m->rq[m->rq_head % RQ_N];
            struct tcp_pcb *pcb = plain_seg_pcb(m->netif, p);
            if (pcb && ok(pcb)) {
                m->rq_head++; m->hooked++; did = 1;
                if (m->netif->input(p, m->netif) != ERR_OK) pbuf_free(p);
            } else { m->hold = 1; m->held++; }
        }
        if (m->rq_tail - m->rq_head <= RQ_N - 2 || (ok && !m->hold)) more = 1;
    }
    uint32_t dt = (uint32_t)i9_cycles() - t0;
    if (did) ethdma_stage_cycles += dt;
    else {
        int queued = 0;
        for (int i = 0; i < NMACS; i++) queued |= macs[i].netif && macs[i].rq_head != macs[i].rq_tail;
        if (queued) ethdma_vain_held += dt; else ethdma_vain_empty += dt;
    }
    return more ? 0 : -1;
}

/* TX ------------------------------------------------------------------------------------------- */

static void tx_reap(ethdma_t *m) {
    if (m->tq_head == m->tq_tail) return;
    uint32_t done = rd(m->tx_done);
    while (m->tq_head != m->tq_tail && (int32_t)(done - m->txq[m->tq_head % TX_RING].seq) >= 0) {
        if (m->txq[m->tq_head % TX_RING].p) pbuf_free(m->txq[m->tq_head % TX_RING].p);
        m->tq_head++;
    }
}

/* Room for n descriptors and a queue entry (waits). */
static void tx_wait(ethdma_t *m, uint32_t n) {
    if (m->tx_room >= n && m->tq_tail - m->tq_head < TX_RING) return;
    uint32_t t0 = (uint32_t)i9_cycles(), spin;
    for (spin = 0; (m->tx_room = rd(m->tx_space)) < n || m->tq_tail - m->tq_head >= TX_RING; spin++) {
        tx_reap(m);
        if (spin == 1000000) printf("ethdma%d: TX stuck\n", (int)(m - macs));
    }
    if (spin) m->tx_full_cycles += (uint32_t)i9_cycles() - t0;
}

/* One's complement update of a checksum for a 16-bit field changed from o to v (RFC 1624). */
static inline uint16_t csum_upd(uint16_t c, uint16_t o, uint16_t v) {
    uint32_t s = (uint32_t)(uint16_t)~c + (uint16_t)~o + v;
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* Checksum offload control for a frame (f: frame start), seeding the TCP/UDP checksum field. */
static uint32_t tx_csum_setup(uint8_t *f, uint32_t hdr_len) {
    if (hdr_len < 14 + 20 || f[12] != 0x08 || f[13] != 0x00) return 0;
    uint8_t *ip = f + 14;
    uint32_t ihl = (ip[0] & 15u) * 4, tot = ((uint32_t)ip[2] << 8) | ip[3], proto = ip[9];
    if ((ip[0] >> 4) != 4 || ihl < 20 || tot < ihl || (ip[6] & 0x3f) || ip[7]) return 0;
    uint32_t l4 = 14 + ihl, field;
    if (proto == IP_PROTO_TCP)      field = l4 + 16;
    else if (proto == IP_PROTO_UDP) field = l4 + 6;
    else return 0;
    if (field + 2 > hdr_len || field > 254) return 0;           /* Field not in the first pbuf. */
    *(uint16_t *)(f + field) = (uint16_t)fold(pseudo_sum(ip, proto, tot - ihl));
    return l4 | (field << 8) | (1u << 16);
}

/* Pieces of a GSO frame's payload: n bytes from (*q, *off), advanced. 0: too many / not in RAM. */
static int gso_pieces(struct pbuf **q, uint32_t *off, uint32_t n, const uint8_t **pa, uint32_t *pl) {
    int np = 0;
    struct pbuf *r = *q;
    uint32_t o = *off;
    while (n) {
        if (!r) return 0;
        if (o >= r->len) { r = r->next; o = 0; continue; }
        uint32_t c = r->len - o < n ? r->len - o : n;
        if (np == MAX_SG - 1 || !in_ram((const uint8_t *)r->payload + o, c)) return 0;
        pa[np] = (const uint8_t *)r->payload + o; pl[np] = c; np++;
        n -= c; o += c;
    }
    *q = r; *off = o;
    return np;
}

static err_t gso_output(ethdma_t *m, struct pbuf *p) {
    uint8_t *f = (uint8_t *)p->payload + ETH_PAD_SIZE, *ip = f + 14;
    if (p->len < ETH_PAD_SIZE + 54 || f[12] != 0x08 || f[13] != 0x00 || (ip[0] >> 4) != 4 ||
        ip[9] != IP_PROTO_TCP || (ip[6] & 0x3f) || ip[7]) return ERR_VAL;
    uint32_t ihl = (ip[0] & 15u) * 4, tot = (uint32_t)ip[2] << 8 | ip[3];
    uint8_t *th = ip + ihl;
    uint32_t thl = (uint32_t)(th[12] >> 4) * 4, hl = 14 + ihl + thl;
    if (ihl < 20 || thl < 20 || hl > HDR_SLOT - 4 || ETH_PAD_SIZE + hl > p->len || 14 + tot != (uint32_t)p->tot_len - ETH_PAD_SIZE)
        return ERR_VAL;
    uint32_t data = tot - ihl - thl, seq = rd32be(th + 4), id = (uint32_t)ip[4] << 8 | ip[5];
    uint8_t flags = th[13];
    const uint8_t *pa[MAX_SG];
    uint32_t pl[MAX_SG];
    /* Check pass: every frame's payload in at most MAX_SG - 1 RAM pieces, else one bounce copy. */
    struct pbuf *src = p, *q = p;
    uint32_t qoff = ETH_PAD_SIZE + hl;
    for (uint32_t off = 0; off < data; off += GSO_SEG)
        if (!gso_pieces(&q, &qoff, data - off < GSO_SEG ? data - off : GSO_SEG, pa, pl)) { src = NULL; break; }
    if (!src) {
        src = pbuf_alloc(PBUF_RAW, p->tot_len, PBUF_RAM);
        if (!src) return ERR_MEM;
        pbuf_copy(src, p);
        m->tx_bounces++;
    } else pbuf_ref(p);
    q = src; qoff = ETH_PAD_SIZE + hl;
    uint32_t k = 0;
#if defined(CSR_ETHDMA0_TX_CSUM_TSO_OFFSET) && !defined(NO_TSO)     /* (NO_TSO: A/B tests.) */
    /* TSO (hw/ethdma.py): every frame starts with the segment's own header, the engine writes each
     * frame's lengths, IP ID, sequence number, flags and checksums. The header is only read: no
     * per-frame copy (the copy's stores waited for the lines the engine had just read). */
    uint8_t *tf = (uint8_t *)src->payload + ETH_PAD_SIZE;
    if (ihl == 20 && !((uintptr_t)tf & 1) && in_ram(tf, hl)) {
        *(uint16_t *)(void *)(tf + 50) = (uint16_t)fold(pseudo_sum(tf + 14, IP_PROTO_TCP, 0));
        for (uint32_t off = 0; off < data; k++) {
            uint32_t n = data - off < GSO_SEG ? data - off : GSO_SEG, last = off + n == data;
            int np = gso_pieces(&q, &qoff, n, pa, pl);
            tx_wait(m, (uint32_t)np + 1);
            m->tx_room -= (uint32_t)np + 1;
            set_ctl(m, 34 | (50u << 8) | (1u << 16) | (1u << 17) | ((uint32_t)(k == 0) << 18) | (last << 19) | (n << 20));
            wr(m->tx_addr, (uint32_t)(uintptr_t)tf);
            wr(m->tx_len, hl);
            for (int i = 0; i < np; i++) {
                wr(m->tx_addr, (uint32_t)(uintptr_t)pa[i]);
                wr(m->tx_len, pl[i] | ((uint32_t)(i == np - 1) << 15));
            }
            m->txq[m->tq_tail % TX_RING].p   = last ? src : NULL;
            m->txq[m->tq_tail % TX_RING].seq = ++m->tx_seq;
            m->tq_tail++;
            m->tx_frames++;
            off += n;
        }
        m->gso_segs++;
        m->tso_segs++;
        m->gso_frames += k;
        return ERR_OK;
    }
#endif
    for (uint32_t off = 0; off < data; k++) {
        uint32_t n = data - off < GSO_SEG ? data - off : GSO_SEG;
        int last = off + n == data;
        int np = gso_pieces(&q, &qoff, n, pa, pl);
        uint8_t *slot = m->hdr[m->tq_tail % TX_RING], *h = slot + ETH_PAD_SIZE, *hip = h + 14, *hth = hip + ihl;
        if (!(((uintptr_t)p->payload) & 3)) {           /* Words (the pad too): aligned both sides. */
            const uint32_t *ws = p->payload;
            uint32_t *wd = (uint32_t *)(void *)slot;
            for (uint32_t i = 0, nw = (ETH_PAD_SIZE + hl + 3) / 4; i < nw; i++) wd[i] = ws[i];
        } else memcpy(h, f, hl);
        uint32_t itot = ihl + thl + n, nid = (id + k) & 0xffff, s = seq + off;
        uint16_t c, o, v;                                /* IP checksum: lwIP's, updated. */
        memcpy(&c, hip + 10, 2); memcpy(&o, hip + 2, 2);
        hip[2] = (uint8_t)(itot >> 8); hip[3] = (uint8_t)itot;
        memcpy(&v, hip + 2, 2); c = csum_upd(c, o, v);
        memcpy(&o, hip + 4, 2);
        hip[4] = (uint8_t)(nid >> 8); hip[5] = (uint8_t)nid;
        memcpy(&v, hip + 4, 2); c = csum_upd(c, o, v);
        memcpy(hip + 10, &c, 2);
        hth[4] = (uint8_t)(s >> 24); hth[5] = (uint8_t)(s >> 16); hth[6] = (uint8_t)(s >> 8); hth[7] = (uint8_t)s;
        if (!last) hth[13] = flags & (uint8_t)~(TCP_FIN | TCP_PSH);
        uint32_t csum = tx_csum_setup(h, hl);
        tx_wait(m, (uint32_t)np + 1);
        m->tx_room -= (uint32_t)np + 1;
        set_ctl(m, csum);
        wr(m->tx_addr, (uint32_t)(uintptr_t)h);
        wr(m->tx_len, hl);
        for (int i = 0; i < np; i++) {
            wr(m->tx_addr, (uint32_t)(uintptr_t)pa[i]);
            wr(m->tx_len, pl[i] | ((uint32_t)(i == np - 1) << 15));
        }
        m->txq[m->tq_tail % TX_RING].p   = last ? src : NULL;   /* Freed with the last frame. */
        m->txq[m->tq_tail % TX_RING].seq = ++m->tx_seq;
        m->tq_tail++;
        m->tx_frames++;
        off += n;
    }
    m->gso_segs++;
    m->gso_frames += k;
    return ERR_OK;
}

static err_t ethdma_output(struct netif *netif, struct pbuf *p) {
    ethdma_t *m = netif->state;
    struct pbuf *frame = p, *q;
    int nseg = 0, ok = 1;

    tx_reap(m);
#ifdef I9_DBG_FRAMES
    if (m == macs && dbg_tx > 0 && p->len > ETH_PAD_SIZE) {
        dbg_tx--; dbg_frame("tx", (uint32_t)(uintptr_t)p->payload, p->tot_len, (const uint8_t *)p->payload + ETH_PAD_SIZE, p->len - ETH_PAD_SIZE);
    }
#endif
    if (p->tot_len > ETH_PAD_SIZE + 14 + netif->mtu) return gso_output(m, p);
    for (q = p; q; q = q->next) {
        if (q->len == 0) continue;
        nseg++;
        if (!in_ram(q->payload, q->len)) ok = 0;
    }
    if (!ok || nseg > MAX_SG || p->len <= ETH_PAD_SIZE) {
        /* Bounce: one contiguous RAM copy. */
        frame = pbuf_alloc(PBUF_RAW, p->tot_len, PBUF_RAM);
        if (!frame) return ERR_MEM;
        pbuf_copy(frame, p);
        nseg = 1;
        m->tx_bounces++;
    } else {
        pbuf_ref(p);
    }

    uint8_t *f = (uint8_t *)frame->payload + ETH_PAD_SIZE;
    uint32_t csum = tx_csum_setup(f, frame->len - ETH_PAD_SIZE);

    /* Room for the descriptors and the pending frame. */
    tx_wait(m, (uint32_t)nseg);
    m->tx_room -= (uint32_t)nseg;

    set_ctl(m, csum);
    for (q = frame; q; q = q->next) {
        uint8_t *a = q->payload;
        uint32_t len = q->len;
        if (q == frame) { a += ETH_PAD_SIZE; len -= ETH_PAD_SIZE; }
        if (len == 0) continue;
        wr(m->tx_addr, (uint32_t)(uintptr_t)a);
        int last = 1;
        for (struct pbuf *r = q->next; r; r = r->next) if (r->len) { last = 0; break; }
        wr(m->tx_len, len | ((uint32_t)last << 15));
    }
    m->txq[m->tq_tail % TX_RING].p   = frame;
    m->txq[m->tq_tail % TX_RING].seq = ++m->tx_seq;
    m->tq_tail++;
    m->tx_frames++;
    return ERR_OK;
}

/* netif ---------------------------------------------------------------------------------------- */

/* Input processed per MAC and main-loop pass: when frames are costly (e.g. a thousand connections
 * opening or closing at once), the rest waits in the engine for the next pass rather than the
 * whole main loop (the other MAC, timers, the proxy) waiting for it. */
#ifndef RX_TIME_US
#define RX_TIME_US 1000
#endif
int liteeth_poll(struct netif *netif, int budget) {
    ethdma_t *m = netif->state;
    uint32_t t0 = (uint32_t)i9_cycles(), lim = RX_TIME_US * (CONFIG_CLOCK_FREQUENCY / 1000000);
    tx_reap(m);
    int n = 0;
    while (m->rq_head != m->rq_tail) {               /* Staged first (they came first). */
        if (n && (uint32_t)i9_cycles() - t0 > lim) { m->rx_timed_out++; return n; }   /* (hold stays.) */
        struct pbuf *p = m->rq[m->rq_head++ % RQ_N];
        if (netif->input(p, netif) != ERR_OK) pbuf_free(p);
        n++;
    }
    m->hold = 0;
    return n + rx_poll(netif, m, budget, t0, lim);
}

static err_t ethdma_init(struct netif *netif) {
    ethdma_t *m = netif->state;
    m->netif = netif;
    netif->name[0] = 'e';
    netif->name[1] = (char)('0' + (m - macs));
    netif->output = etharp_output;
    netif->linkoutput = ethdma_output;
    netif->mtu = 1500;
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    NETIF_SET_CHECKSUM_CTRL(netif, NETIF_CHECKSUM_GEN_IP | NETIF_CHECKSUM_GEN_ICMP |
                                   NETIF_CHECKSUM_CHECK_IP | NETIF_CHECKSUM_CHECK_ICMP);
#ifdef I9_DBG_FRAMES
    if (m == macs) dbg_rx = dbg_tx = I9_DBG_FRAMES;
#endif
    wr(m->rx_base, (uint32_t)(uintptr_t)m->bufs);
    for (int i = 0; i < (int)m->nbufs; i++) {
        m->rxb[i].pc.custom_free_function = rxbuf_free;
        m->rxb[i].m = m;
        m->rxb[i].idx = (uint16_t)i;
        give(m, (uint16_t)i);
    }
    return ERR_OK;
}

int liteeth_count(void) { macs_setup(); return NMACS; }

err_t liteeth_add(struct netif *netif, int index, const uint8_t mac[6], const ip4_addr_t *ip,
                  const ip4_addr_t *mask, const ip4_addr_t *gw) {
    if (index >= NMACS) return ERR_ARG;
    macs_setup();
    memcpy(netif->hwaddr, mac, 6);
    if (!netif_add(netif, ip, mask, gw, &macs[index], ethdma_init, ethernet_input)) return ERR_IF;
    return ERR_OK;
}

void liteeth_stats(struct netif *netif, uint32_t *rx, uint32_t *tx, uint32_t *drops) {
    ethdma_t *m = netif->state;
    *rx = m->rx_frames; *tx = m->tx_frames;
    *drops = rd(m->rx_drops) + m->sw_drops + m->csum_errors;
}

/* RX buffer pressure: an engine has less than half of its buffers (lwIP holds the rest). */
int i9_rx_pressure(void) {
    for (int i = 0; i < NMACS; i++)
        if (macs[i].g_tail - macs[i].g_head < macs[i].nbufs / 2) return 1;
    return 0;
}

void ethdma_print_stats(void) {
    macs_setup();
    for (int i = 0; i < NMACS; i++) {
        ethdma_t *m = &macs[i];
        uint32_t drops = rd(m->rx_drops), errors = rd(m->rx_errors);
        printf("ethdma%d: rx %lu tx %lu | overflow %lu, frame errors %lu, sw drops %lu, csum err %lu | "
               "rx copies %lu, tx bounces %lu, lent %lu | gro: %lu segments merged, %lu ACKs | gso: %lu segments (tso %lu), %lu frames | staged %lu, given in crypto waits %lu, held %lu | TX ring full %lu kcycles | "
               "RX poll gap max %lu us, engine buffers min %lu, frames per poll max %lu, polls cut by the time limit %lu\n",
               i, (unsigned long)m->rx_frames,
               (unsigned long)m->tx_frames, (unsigned long)(drops - errors), (unsigned long)errors,
               (unsigned long)m->sw_drops, (unsigned long)m->csum_errors,
               (unsigned long)m->rx_copies, (unsigned long)m->tx_bounces,
               (unsigned long)(m->nbufs - (m->g_tail - m->g_head)), (unsigned long)m->gro_merged,
               (unsigned long)m->gro_acks, (unsigned long)m->gso_segs, (unsigned long)m->tso_segs, (unsigned long)m->gso_frames,
               (unsigned long)m->staged, (unsigned long)m->hooked, (unsigned long)m->held,
               (unsigned long)(m->tx_full_cycles / 1000),
               (unsigned long)(m->gap_max / (CONFIG_CLOCK_FREQUENCY / 1000000)),
               (unsigned long)(m->free_min > m->nbufs ? m->nbufs : m->free_min), (unsigned long)m->burst_max,
               (unsigned long)m->rx_timed_out);
        m->gap_max = 0; m->free_min = ~0u; m->burst_max = 0;
    }
}

#endif /* CSR_ETHDMA0_BASE */
