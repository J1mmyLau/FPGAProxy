/*
 * lwIP netif driver for the LiteEth MACs (SRAM slot interface, polled).
 *
 * RX: the MAC writes frames (preamble/CRC stripped by hardware) into RX slots and raises
 *     sram_writer events; we copy the frame into a pool pbuf and ack the event (frees the slot).
 * TX: frames are staged in RAM then copied word by word into the next TX slot (round robin,
 *     at most nslots-1 commands in flight: the slot being reused has been sent).
 * The slot memories live in the uncached IO region: 32-bit accesses only.
 */
#include <string.h>
#include <stdio.h>
#include <generated/csr.h>
#include <generated/mem.h>
#include <generated/soc.h>

#include "lwip/opt.h"
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "lwip/etharp.h"
#include "netif/ethernet.h"
#include "netif_liteeth.h"

#ifdef CSR_ETHMAC_BASE      /* LiteEth SRAM-slot MACs (else: netif_ethdma.c) */

typedef struct {
    uint32_t (*rx_pending)(void);
    void     (*rx_ack)(uint32_t);
    uint32_t (*rx_slot)(void);
    uint32_t (*rx_len)(void);
    uint32_t (*tx_ready)(void);
    void     (*tx_slot)(uint32_t);
    void     (*tx_len)(uint32_t);
    void     (*tx_start)(uint32_t);
    uintptr_t base;
    uint32_t  rx_slots, tx_slots, slot_size, txslot;
    uint32_t  rx_frames, tx_frames, rx_drops;
} liteeth_t;

#define LITEETH(name, NAME) {                                                             \
    name##_sram_writer_ev_pending_read, name##_sram_writer_ev_pending_write,             \
    name##_sram_writer_slot_read, name##_sram_writer_length_read,                        \
    name##_sram_reader_ready_read, name##_sram_reader_slot_write,                        \
    name##_sram_reader_length_write, name##_sram_reader_start_write,                     \
    NAME##_BASE, NAME##_RX_SLOTS, NAME##_TX_SLOTS, NAME##_SLOT_SIZE, 0, 0, 0, 0 }

static liteeth_t macs[2] = {
    LITEETH(ethmac, ETHMAC),
#ifdef CSR_ETHMAC1_BASE
    LITEETH(ethmac1, ETHMAC1),
#endif
};

static uint8_t stage[2048] __attribute__((aligned(4)));

/* Copy from a 4-byte aligned IO slot into RAM (dst 2-byte aligned: ETH_PAD_SIZE = 2). */
static void io_to_ram16(uint16_t *dst, const volatile uint32_t *src, uint32_t len) {
    for (uint32_t i = 0; i < len; i += 4) {
        uint32_t w = *src++;
        *dst++ = (uint16_t)w;
        *dst++ = (uint16_t)(w >> 16);
    }
}

static err_t liteeth_output(struct netif *netif, struct pbuf *p) {
    liteeth_t *m = netif->state;
    uint32_t len;
#if ETH_PAD_SIZE
    pbuf_remove_header(p, ETH_PAD_SIZE);
#endif
    len = pbuf_copy_partial(p, stage, sizeof(stage), 0);
#if ETH_PAD_SIZE
    pbuf_add_header(p, ETH_PAD_SIZE);
#endif
    if (len > m->slot_size) return ERR_IF;
    for (uint32_t spin = 0; !m->tx_ready(); spin++)
        if (spin == 1000000) printf("liteeth%d: TX stuck (slot %lu)\n", (int)(m - macs), (unsigned long)m->txslot);
    volatile uint32_t *dst = (volatile uint32_t *)(m->base + m->slot_size * (m->rx_slots + m->txslot));
    const uint32_t *src = (const uint32_t *)stage;
    for (uint32_t i = 0; i < len; i += 4) *dst++ = *src++;
    m->tx_slot(m->txslot);
    m->tx_len(len);
    m->tx_start(1);
    m->txslot = (m->txslot + 1) % m->tx_slots;
    m->tx_frames++;
    return ERR_OK;
}

/* Poll one MAC: deliver up to `budget` received frames to lwIP. */
int liteeth_poll(struct netif *netif, int budget) {
    liteeth_t *m = netif->state;
    int n = 0;
    while (n < budget && (m->rx_pending() & 1)) {
        uint32_t slot = m->rx_slot(), len = m->rx_len();
        struct pbuf *p = NULL;
        if (len >= 14 && len <= 1518)
            p = pbuf_alloc(PBUF_RAW, (u16_t)(len + ETH_PAD_SIZE), PBUF_POOL);
        if (p && p->next == NULL) {
            const volatile uint32_t *src = (const volatile uint32_t *)(m->base + m->slot_size * slot);
            io_to_ram16((uint16_t *)((uint8_t *)p->payload + ETH_PAD_SIZE), src, len);
            m->rx_ack(1);
            m->rx_frames++;
            if (netif->input(p, netif) != ERR_OK) pbuf_free(p);
        } else {
            if (p) pbuf_free(p);
            m->rx_ack(1);
            m->rx_drops++;
        }
        n++;
    }
    return n;
}

static err_t liteeth_init(struct netif *netif) {
    liteeth_t *m = netif->state;
    netif->name[0] = 'e';
    netif->name[1] = (char)('0' + (m - macs));
    netif->output = etharp_output;
    netif->linkoutput = liteeth_output;
    netif->mtu = 1500;
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    /* Flush stale RX events. */
    while (m->rx_pending() & 1) m->rx_ack(1);
    return ERR_OK;
}

int liteeth_count(void) { return (int)(sizeof(macs) / sizeof(macs[0])); }

err_t liteeth_add(struct netif *netif, int index, const uint8_t mac[6], const ip4_addr_t *ip,
                  const ip4_addr_t *mask, const ip4_addr_t *gw) {
    if (index >= liteeth_count()) return ERR_ARG;
    memcpy(netif->hwaddr, mac, 6);
    if (!netif_add(netif, ip, mask, gw, &macs[index], liteeth_init, ethernet_input)) return ERR_IF;
    return ERR_OK;
}

void liteeth_stats(struct netif *netif, uint32_t *rx, uint32_t *tx, uint32_t *drops) {
    liteeth_t *m = netif->state;
    *rx = m->rx_frames; *tx = m->tx_frames; *drops = m->rx_drops;
}

#endif /* CSR_ETHMAC_BASE */
