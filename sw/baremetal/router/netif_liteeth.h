#ifndef NETIF_LITEETH_H
#define NETIF_LITEETH_H

#include "lwip/netif.h"

int   liteeth_count(void);
err_t liteeth_add(struct netif *netif, int index, const uint8_t mac[6], const ip4_addr_t *ip,
                  const ip4_addr_t *mask, const ip4_addr_t *gw);
int   liteeth_poll(struct netif *netif, int budget);
void  liteeth_stats(struct netif *netif, uint32_t *rx, uint32_t *tx, uint32_t *drops);

#endif
