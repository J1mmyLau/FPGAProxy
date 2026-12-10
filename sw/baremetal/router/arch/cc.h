/* lwIP port: VexRiscv-SMP bare-metal (LiteX libbase/picolibc). */
#ifndef LWIP_ARCH_CC_H
#define LWIP_ARCH_CC_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BYTE_ORDER LITTLE_ENDIAN

/* Byte order: inline (lwIP's out-of-line lwip_htons/htonl are called several times per packet;
 * inline, the constant cases fold at compile time). No Zbb: shifts. */
static inline uint16_t i9_bswap16(uint16_t x) { return (uint16_t)((x << 8) | (x >> 8)); }
static inline uint32_t i9_bswap32(uint32_t x) {
    return (x << 24) | ((x & 0xff00u) << 8) | ((x >> 8) & 0xff00u) | (x >> 24);
}
#define lwip_htons(x) i9_bswap16((uint16_t)(x))
#define lwip_htonl(x) i9_bswap32((uint32_t)(x))
#define LWIP_NO_INTTYPES_H 0
#define LWIP_PLATFORM_DIAG(x)   do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { printf("lwIP assert: %s (%s:%d)\n", x, __FILE__, __LINE__); \
                                     for (;;) ; } while (0)
uint32_t i9_rand32(void);
#define LWIP_RAND() i9_rand32()

#endif
