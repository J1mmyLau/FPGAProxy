/* X25519 engine driver (hw/crypto/x25519.py): pc_x25519() runs on the engine once the boot
 * self-test (RFC 7748 vector) passed. Operands are 15 limbs of 17 bits in the engine's register
 * file (slot * 16 + limb); the result (slot 0) is < 2^255, reduced to canonical form here. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <generated/csr.h>
#include <generated/soc.h>

#include "pc_aead.h"
#include "pc_crypto.h"
#include "router.h"

uint32_t pc_cycles(void);

#ifdef CSR_X25519_BASE

#define NL 15
#define LW 17
#define LM ((1u << LW) - 1)

static void to_limbs(uint32_t l[NL], const uint8_t b[32]) {
    uint32_t acc = 0; int n = 0, j = 0;
    for (int i = 0; i < 32 && j < NL; i++) {
        acc |= (uint32_t)(i == 31 ? b[i] & 0x7f : b[i]) << n;   /* (bit 255 ignored) */
        n += 8;
        while (n >= LW && j < NL) { l[j++] = acc & LM; acc >>= LW; n -= LW; }
    }
    if (j < NL) l[j++] = acc & LM;
    while (j < NL) l[j++] = 0;
}

/* l: < 2^255 -> canonical (mod p = 2^255 - 19), little-endian bytes. */
static void from_limbs(uint8_t b[32], const uint32_t l[NL]) {
    uint32_t s[NL], c = 19;
    for (int i = 0; i < NL; i++) { s[i] = l[i] + c; c = s[i] >> LW; s[i] &= LM; }
    uint32_t mask = 0u - c;                    /* l + 19 >= 2^255 <=> l >= p: take l - p. */
    uint32_t acc = 0; int n = 0, k = 0;
    for (int i = 0; i < NL; i++) {
        acc |= ((s[i] & mask) | (l[i] & ~mask)) << n;
        n += LW;
        while (n >= 8) { b[k++] = (uint8_t)acc; acc >>= 8; n -= 8; }
    }
    while (k < 32) { b[k++] = (uint8_t)acc; acc >>= 8; }
}

static void put_slot(int slot, const uint32_t l[NL]) {
    x25519_adr_write(slot * 16);
    for (int i = 0; i < NL; i++) x25519_wdata_write(l[i]);
}

static void put_small(int slot, uint32_t v) {
    uint32_t l[NL] = {0};
    l[0] = v;
    put_slot(slot, l);
}

static void engine_load(const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t k[32];
    uint32_t u[NL], kl[NL];
    memcpy(k, scalar, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;
    to_limbs(u, point);
    to_limbs(kl, k);
    put_slot(0, u); put_small(1, 1); put_small(2, 0); put_slot(3, u); put_small(4, 1);
    put_small(15, 121665); put_slot(16, kl);
    x25519_start_write(1);
    memset(k, 0, sizeof(k)); memset(kl, 0, sizeof(kl));
}

static void engine_read(uint8_t out[32]) {
    uint32_t r[NL];
    for (int i = 0; i < NL; i++) { x25519_adr_write(i); r[i] = x25519_rdata_read(); }
    from_limbs(out, r);
    put_small(16, 0);                          /* (scalar out of the engine) */
}

/* Asynchronous use (pc_x25519_start / _poll): 1 running, 2 finished early (result in a_out). */
static int a_state;
static uint8_t a_out[32];

/* Up to ~2.6 ms: received frames are staged meanwhile (and input to running relays processed), as
 * during long AEAD commands; the hook never starts a scalar multiplication. Counted with the AEAD
 * engine waits (its statistics split them: frames taken, output sent, polling in vain). */
static void engine_wait(void) {
    int more = pc_aead_busy_hook != NULL, first = 1;
    uint32_t t0 = pc_cycles();
    while (x25519_busy_read())
        if (more) { more = pc_aead_busy_hook(first); first = 0; }
    pc_aead_wait_cycles += pc_cycles() - t0; pc_aead_waits++;
}

static int x25519_engine(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    if (a_state == 1) {                        /* (A key pair being prepared: finished first.) */
        engine_wait();
        engine_read(a_out); a_state = 2;
    }
    engine_load(scalar, point);
    engine_wait();
    engine_read(out);
    return 0;
}

static int x25519_async_start(const uint8_t scalar[32], const uint8_t point[32]) {
    if (a_state) return -1;
    engine_load(scalar, point);
    a_state = 1;
    return 0;
}

static int x25519_async_poll(uint8_t out[32]) {
    if (a_state == 1) {
        if (x25519_busy_read()) return 0;
        engine_read(out);
    } else if (a_state == 2) {
        memcpy(out, a_out, 32); memset(a_out, 0, 32);
    } else return -1;
    a_state = 0;
    return 1;
}

static const uint8_t t_k[32] = {
    0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
    0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4 };
static const uint8_t t_u[32] = {
    0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
    0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c };
static const uint8_t t_r[32] = {
    0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f,
    0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52 };

int x25519_hw_us, x25519_sw_us;   /* Boot measurement (0: not run). */

void x25519_hw_init(int against_sw) {
    uint8_t r[32], r2[32];
    uint32_t t0 = pc_cycles();
    x25519_engine(r, t_k, t_u);
    uint32_t t1 = pc_cycles();
    int ok = memcmp(r, t_r, 32) == 0;
    uint32_t t2 = 0, t3 = 0;
    if (against_sw) {       /* The engine against the software ladder on a derived scalar / point. */
        uint8_t k2[32], u2[32];
        for (int i = 0; i < 32; i++) { k2[i] = r[i] ^ t_k[i]; u2[i] = r[31 - i]; }
        t2 = pc_cycles();
        pc_x25519(r2, k2, u2);                 /* (software: the hook is not set yet) */
        t3 = pc_cycles();
        x25519_engine(r, k2, u2);
        ok &= memcmp(r, r2, 32) == 0;
    }
    x25519_hw_us = (int)((t1 - t0) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    x25519_sw_us = (int)((t3 - t2) / (CONFIG_CLOCK_FREQUENCY / 1000000));
    if (ok) { pc_x25519_hw = x25519_engine; pc_x25519_start = x25519_async_start; pc_x25519_poll = x25519_async_poll; }
    printf("x25519: engine %s, %d us per scalar multiplication (software %d us)\n",
        ok ? "OK" : "FAILED self-test (software used)", x25519_hw_us, x25519_sw_us);
}

#else

int x25519_hw_us, x25519_sw_us;
void x25519_hw_init(int against_sw) { (void)against_sw; }

#endif
