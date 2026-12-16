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
/* A failed assertion resets the board at once (main.c i9_assert_fail: the message, file and line go
 * into the watchdog's reset record, shown by /version after the reboot). It looped forever before:
 * the board stopped, LEDs frozen, the message gone to a console that is not wired out. */
void i9_assert_fail(const char *msg, const char *file, int line) __attribute__((noreturn));
#define LWIP_PLATFORM_ASSERT(x) i9_assert_fail(x, __FILE__, __LINE__)
uint32_t i9_rand32(void);
#define LWIP_RAND() i9_rand32()

#endif
