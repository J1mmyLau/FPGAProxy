/*
 * proxy-core: AEAD algorithms with interchangeable backends (software / FPGA engine).
 */
#ifndef PC_AEAD_H
#define PC_AEAD_H

#include <stddef.h>
#include <stdint.h>

typedef struct pc_aead_alg {
    const char *name;           /* Cipher name, e.g. "chacha20-ietf-poly1305", "aes-128-gcm". */
    const char *backend;        /* "sw" or "hw". */
    uint8_t key_len, nonce_len, tag_len;
    void (*seal)(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag);
    /* 0 if the tag is valid. `out` may have been written even when the tag is invalid. */
    int  (*open)(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                 const uint8_t *in, size_t len, const uint8_t *tag, uint8_t *out);
} pc_aead_alg_t;

/* Software implementations. */
extern const pc_aead_alg_t pc_aead_chacha20poly1305_sw;
extern const pc_aead_alg_t pc_aead_aes128gcm_sw, pc_aead_aes256gcm_sw;

/* FPGA engine (LiteX "aead" peripheral). Call pc_hw_aead_attach() first with the mapped CSR
 * block and buffer (bare-metal: physical addresses; Linux: mmap of /dev/mem). */
extern const pc_aead_alg_t pc_aead_chacha20poly1305_hw;
int  pc_hw_aead_attach(volatile uint32_t *csr, volatile uint32_t *buf, size_t buf_size);
int  pc_hw_aead_present(void);
/* AES-GCM DMA engine (LiteX "aesgcm" peripheral), when the SoC has one. */
extern const pc_aead_alg_t pc_aead_aes128gcm_hw, pc_aead_aes256gcm_hw;
int  pc_hw_aesgcm_attach(volatile uint32_t *csr);
int  pc_hw_aesgcm_present(void);

/* Scatter-gather input. Between pc_aead_sg_begin() and pc_aead_sg_end(), bytes [buf, buf + len)
 * are not in memory: they are the concatenation of the pieces (e.g. the pbufs of a received
 * stream). An AEAD (seal / open of any algorithm above) whose input, tag or AAD lies in that range
 * reads it from the pieces: the DMA engines with descriptors (no copy), software after gathering
 * just those bytes into buf. Anything else must not read the range, and each byte of it must be
 * read by at most one AEAD (an in-place output may already have replaced it). */
typedef struct { const uint8_t *p; uint32_t n; } pc_piece_t;
void pc_aead_sg_begin(uint8_t *buf, size_t len, const pc_piece_t *pieces, int npieces);
void pc_aead_sg_end(void);
/* For a codec handed scattered input: 1 when [buf, buf + len) is exactly the virtual buffer.
 * pc_aead_sg_append(): bytes p[0..n) become its continuation (e.g. a trailer the AEAD must cover;
 * the software path gathers into buf, which must have room for them). pc_aead_sg_gather(): copy
 * it all into buf, an ordinary buffer from then on. */
int  pc_aead_sg_is(const uint8_t *buf, size_t len);
int  pc_aead_sg_append(const uint8_t *p, uint32_t n);
void pc_aead_sg_gather(void);

/* Called while a DMA engine runs a command of at least PC_AEAD_BUSY_MIN bytes, instead of only
 * polling it: other work that does not use the engines or the buffers of the command, a step at a
 * time (first: first call for this command), again until it returns 0 or the engine is done (NULL:
 * none). */
#define PC_AEAD_BUSY_MIN 1024
extern int (*pc_aead_busy_hook)(int first);
extern uint32_t pc_aead_wait_cycles, pc_aead_waits;     /* Engine commands waited for, cycles. */

/* Lookup by name; prefer_hw selects the engine when it is attached. */
const pc_aead_alg_t *pc_aead_find(const char *name, int prefer_hw);

/* Increment a little-endian nonce (Shadowsocks / RFC 8439 style counters). */
static inline void pc_nonce_inc(uint8_t *n, size_t len) {
    for (size_t i = 0; i < len; i++) if (++n[i]) break;
}

#endif
