/*
 * lwIP netif driver for the DMA MACs (hw/ethdma.py), polled.
 *
 * RX: the engine writes each frame into a 2 KB buffer we gave it (frame at +2: ETH_PAD_SIZE) and
 *     reports length + one's complement sum. Zero copy: the buffer is lent to lwIP as a custom pbuf
 *     and given back to the engine when lwIP frees it. When the engine runs low on buffers (lwIP
 *     holding many), frames are copied into pool pbufs instead, so held pbufs can never starve RX.
 *     TCP/UDP checksums are verified here from the hardware sum (lwIP's checks are off for these
 *     netifs).
 * TX: scatter-gather straight from the pbuf chain (no copy); the frame keeps a pbuf reference
 *     until the engine has read it (TX_DONE), which also keeps lwIP from rewriting a TCP segment
 *     still in flight (tcp_output_segment_busy). TCP/UDP checksums are inserted by the engine:
 *     the field is seeded with the pseudo-header sum.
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
#include "netif/ethernet.h"
#include "netif_liteeth.h"

#ifdef CSR_ETHDMA0_BASE

u16_t lwip_standard_chksum(const void *dataptr, int len);   /* lwIP inet_chksum.c (memory order). */
void  ethdma_print_stats(void);
int   i9_rx_pressure(void);

#define NBUFS     ETHDMA_NBUFS
#define BUF_SIZE  2048
#define LOW_WATER 24            /* Copy (don't lend) when fewer buffers are left in the engine. */
#define TX_RING   64
#define TX_DESC   32
#define MAX_SG    8             /* Longer chains (or non-RAM data) go through a bounce pbuf. */

typedef struct ethdma ethdma_t;

typedef struct {
    struct pbuf_custom pc;
    ethdma_t *m;
    uint16_t idx;
} rxbuf_t;

struct ethdma {
    uintptr_t rx_base, rx_free, rx_done, rx_pop, rx_drops;
    uintptr_t tx_addr, tx_csum, tx_len, tx_space, tx_done, rx_errors;
    uint8_t  *bufs;
    rxbuf_t   rxb[NBUFS];
    uint16_t  given[NBUFS];     /* Buffers given to the engine, in order (it uses them in order). */
    uint32_t  g_head, g_tail;
    struct { struct pbuf *p; uint32_t seq; } txq[TX_RING];
    uint32_t  tq_head, tq_tail, tx_seq;
    uint32_t  rx_frames, tx_frames, sw_drops, csum_errors, rx_copies, tx_bounces;
};

#define CSRS(n) \
    CSR_ETHDMA##n##_RX_BASE_ADDR, CSR_ETHDMA##n##_RX_FREE_ADDR, CSR_ETHDMA##n##_RX_DONE_ADDR, \
    CSR_ETHDMA##n##_RX_POP_ADDR, CSR_ETHDMA##n##_RX_DROPS_ADDR, CSR_ETHDMA##n##_TX_ADDR_ADDR, \
    CSR_ETHDMA##n##_TX_CSUM_ADDR, CSR_ETHDMA##n##_TX_LEN_ADDR, CSR_ETHDMA##n##_TX_SPACE_ADDR, \
    CSR_ETHDMA##n##_TX_DONE_ADDR, CSR_ETHDMA##n##_RX_ERRORS_ADDR

static uint8_t rxmem0[NBUFS * BUF_SIZE] __attribute__((aligned(BUF_SIZE)));
#ifdef CSR_ETHDMA1_BASE
static uint8_t rxmem1[NBUFS * BUF_SIZE] __attribute__((aligned(BUF_SIZE)));
#endif

static ethdma_t macs[] = {
    { CSRS(0), rxmem0 },
#ifdef CSR_ETHDMA1_BASE
    { CSRS(1), rxmem1 },
#endif
};

#define NMACS ((int)(sizeof(macs) / sizeof(macs[0])))

static inline uint32_t rd(uintptr_t a)              { return csr_read_simple(a); }
static inline void     wr(uintptr_t a, uint32_t v)  { csr_write_simple(v, a); }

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
    m->given[m->g_tail++ % NBUFS] = idx;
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
    /* Hardware sum covers bytes 14.. (IP header, which sums to 0 when valid, + L4) unless the
     * frame has Ethernet padding (short frames): then sum the L4 bytes here. */
    uint32_t s = (14 + tot == len) ? hwsum : lwip_standard_chksum(l4, (int)l4len);
    return fold(s + pseudo_sum(ip, proto, l4len)) == 0xffff;
}

static int rx_poll(struct netif *netif, ethdma_t *m, int budget) {
    int n = 0;
    while (n < budget) {
        uint32_t d = rd(m->rx_done);
        if (!(d & (1u << 15))) break;
        wr(m->rx_pop, 1);
        n++;
        uint32_t len = d & 0xfff, err = (d >> 12) & 1, hwsum = d >> 16;
        uint16_t idx = m->given[m->g_head++ % NBUFS];
        uint8_t *buf = m->bufs + (uint32_t)idx * BUF_SIZE;      /* Pad (2 bytes) + frame. */
        if (err || len < 14 || len > 1518) { m->sw_drops++; give(m, idx); continue; }
        if (!rx_csum_ok(buf + ETH_PAD_SIZE, len, hwsum)) { m->csum_errors++; give(m, idx); continue; }
        struct pbuf *p;
        if (m->g_tail - m->g_head < LOW_WATER) {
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
        if (netif->input(p, netif) != ERR_OK) pbuf_free(p);
    }
    return n;
}

/* TX ------------------------------------------------------------------------------------------- */

static void tx_reap(ethdma_t *m) {
    if (m->tq_head == m->tq_tail) return;
    uint32_t done = rd(m->tx_done);
    while (m->tq_head != m->tq_tail && (int32_t)(done - m->txq[m->tq_head % TX_RING].seq) >= 0) {
        pbuf_free(m->txq[m->tq_head % TX_RING].p);
        m->tq_head++;
    }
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

static err_t ethdma_output(struct netif *netif, struct pbuf *p) {
    ethdma_t *m = netif->state;
    struct pbuf *frame = p, *q;
    int nseg = 0, ok = 1;

    tx_reap(m);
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
    for (uint32_t spin = 0; rd(m->tx_space) < (uint32_t)nseg ||
                            m->tq_tail - m->tq_head >= TX_RING; spin++) {
        tx_reap(m);
        if (spin == 1000000) printf("ethdma%d: TX stuck\n", (int)(m - macs));
    }

    wr(m->tx_csum, csum);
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

int liteeth_poll(struct netif *netif, int budget) {
    ethdma_t *m = netif->state;
    tx_reap(m);
    return rx_poll(netif, m, budget);
}

static err_t ethdma_init(struct netif *netif) {
    ethdma_t *m = netif->state;
    netif->name[0] = 'e';
    netif->name[1] = (char)('0' + (m - macs));
    netif->output = etharp_output;
    netif->linkoutput = ethdma_output;
    netif->mtu = 1500;
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    NETIF_SET_CHECKSUM_CTRL(netif, NETIF_CHECKSUM_GEN_IP | NETIF_CHECKSUM_GEN_ICMP |
                                   NETIF_CHECKSUM_CHECK_IP | NETIF_CHECKSUM_CHECK_ICMP);
    wr(m->rx_base, (uint32_t)(uintptr_t)m->bufs);
    for (int i = 0; i < NBUFS; i++) {
        m->rxb[i].pc.custom_free_function = rxbuf_free;
        m->rxb[i].m = m;
        m->rxb[i].idx = (uint16_t)i;
        give(m, (uint16_t)i);
    }
    return ERR_OK;
}

int liteeth_count(void) { return NMACS; }

err_t liteeth_add(struct netif *netif, int index, const uint8_t mac[6], const ip4_addr_t *ip,
                  const ip4_addr_t *mask, const ip4_addr_t *gw) {
    if (index >= NMACS) return ERR_ARG;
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
        if (macs[i].g_tail - macs[i].g_head < NBUFS / 2) return 1;
    return 0;
}

void ethdma_print_stats(void) {
    for (int i = 0; i < NMACS; i++) {
        ethdma_t *m = &macs[i];
        uint32_t drops = rd(m->rx_drops), errors = rd(m->rx_errors);
        printf("ethdma%d: rx %lu tx %lu | overflow %lu, frame errors %lu, sw drops %lu, csum err %lu | "
               "rx copies %lu, tx bounces %lu, lent %lu\n", i, (unsigned long)m->rx_frames,
               (unsigned long)m->tx_frames, (unsigned long)(drops - errors), (unsigned long)errors,
               (unsigned long)m->sw_drops, (unsigned long)m->csum_errors,
               (unsigned long)m->rx_copies, (unsigned long)m->tx_bounces,
               (unsigned long)(NBUFS - (m->g_tail - m->g_head)));
    }
}

#endif /* CSR_ETHDMA0_BASE */
