/* SHA-256 engine driver (hw/crypto/sha256.py): pc_sha256_block_hw once the boot self-test (the
 * engine against the software on a few messages, and the FIPS 180-4 "abc" digest) passed. Per block:
 * 8 state + 16 message words shifted in, 64 rounds (65 cycles), a..h read back and added to the
 * state here. The engine is used from the main loop only (never from a crypto wait's hook), so
 * blocks never interleave. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <generated/csr.h>
#include <generated/soc.h>

#include "pc_crypto.h"
#include "router.h"

uint32_t pc_cycles(void);
int sha256_hw_cycles, sha256_sw_cycles;

#ifdef CSR_SHA256_BASE

static inline uint32_t ld32be(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void sha256_engine(uint32_t h[8], const uint8_t block[64]) {
    for (int i = 0; i < 8; i++) sha256_state_write(h[i]);
    for (int i = 0; i < 16; i++) sha256_msg_write(ld32be(block + 4 * i));
    sha256_start_write(1);
    while (sha256_busy_read()) ;
    h[0] += sha256_out0_read(); h[1] += sha256_out1_read(); h[2] += sha256_out2_read();
    h[3] += sha256_out3_read(); h[4] += sha256_out4_read(); h[5] += sha256_out5_read();
    h[6] += sha256_out6_read(); h[7] += sha256_out7_read();
}

static uint32_t one_block(const uint8_t *blk) {     /* Cycles of one compression. */
    pc_sha256_t c;
    pc_sha256_init(&c);
    uint32_t t0 = pc_cycles();
    pc_sha256_update(&c, blk, 64);                  /* (A whole block: compressed directly.) */
    return pc_cycles() - t0;
}

void sha256_hw_init(void) {
    static const uint8_t abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
    static const uint16_t lens[] = { 0, 1, 55, 56, 64, 65, 200, 599 };
    uint8_t m[600], sw[32], hw[32];
    for (int i = 0; i < (int)sizeof(m); i++) m[i] = (uint8_t)(i * 37 + (i >> 3) + 1);
    pc_sha256_block_hw = NULL;
    sha256_sw_cycles = (int)one_block(m);
    int ok = 1;
    for (unsigned k = 0; k < sizeof(lens) / sizeof(lens[0]); k++) {
        pc_sha256_block_hw = NULL;
        pc_sha256(m, lens[k], sw);
        pc_sha256_block_hw = sha256_engine;
        pc_sha256(m, lens[k], hw);
        ok &= memcmp(sw, hw, 32) == 0;
    }
    pc_sha256((const uint8_t *)"abc", 3, hw);
    ok &= memcmp(hw, abc, 32) == 0;
    sha256_hw_cycles = (int)one_block(m);
    if (!ok) pc_sha256_block_hw = NULL;
    printf("sha256: engine %s, %d cycles per block (software %d)\n",
        ok ? "OK" : "FAILED self-test (software used)", sha256_hw_cycles, sha256_sw_cycles);
}

#else

void sha256_hw_init(void) {}

#endif
