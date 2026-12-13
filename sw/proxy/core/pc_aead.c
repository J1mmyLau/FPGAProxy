/*
 * proxy-core: AEAD registry + FPGA ChaCha20-Poly1305 engine driver.
 *
 * Engine protocol (hw/crypto/chacha20poly1305.py): data lives in the engine buffer; commands
 * INIT (key/nonce), AAD, UPDATE (in place, segments multiple of 64 bytes except the last), FINAL.
 */
#include <string.h>
#include "pc_aead.h"
#include "pc_crypto.h"
#include "pc_hw_regs.h"     /* Generated from csr.json: PC_AEAD_REG_* word offsets. */

/* Scatter-gather input ------------------------------------------------------------------------- */

static struct { uint8_t *buf; size_t len; const pc_piece_t *p; int n; } sg;

void pc_aead_sg_begin(uint8_t *buf, size_t len, const pc_piece_t *pieces, int npieces) {
    sg.buf = buf; sg.len = len; sg.p = pieces; sg.n = npieces;
}
void pc_aead_sg_end(void) { sg.buf = 0; }

int pc_aead_sg_is(const uint8_t *buf, size_t len) { return sg.buf && sg.buf == buf && sg.len == len; }

static pc_piece_t sg_ext[64];
int pc_aead_sg_append(const uint8_t *p, uint32_t n) {
    if (!sg.buf || sg.n >= (int)(sizeof(sg_ext) / sizeof(sg_ext[0]))) return -1;
    if (sg.p != sg_ext) memcpy(sg_ext, sg.p, (size_t)sg.n * sizeof(pc_piece_t));
    sg_ext[sg.n].p = p; sg_ext[sg.n].n = n;
    sg.p = sg_ext; sg.n++; sg.len += n;
    return 0;
}

int (*pc_aead_busy_hook)(int first);
uint32_t pc_aead_wait_cycles, pc_aead_waits;
uint32_t pc_cycles(void) __attribute__((weak));        /* (Platform's cycle counter, if any.) */
/* Wait for an engine (status register bit 0), giving the time to the busy hook (in steps, so that
 * a scatter-gather command can be fed between them). */
static inline void busy_wait(volatile uint32_t *status, uint32_t len, void (*feed)(void *), void *arg) {
    int more = len >= PC_AEAD_BUSY_MIN && pc_aead_busy_hook, first = 1;
    uint32_t t0 = pc_cycles ? pc_cycles() : 0;
    while (*status & 1) {
        if (feed) feed(arg);
        if (more) { more = pc_aead_busy_hook(first); first = 0; }
    }
    pc_aead_wait_cycles += (pc_cycles ? pc_cycles() : 0) - t0; pc_aead_waits++;
}

/* Bytes [off, off + n) of the virtual buffer, from its pieces. */
static void sg_read(uint8_t *dst, size_t off, size_t n) {
    for (int i = 0; i < sg.n && n; i++) {
        size_t l = sg.p[i].n;
        if (off >= l) { off -= l; continue; }
        size_t c = l - off < n ? l - off : n;
        memcpy(dst, sg.p[i].p + off, c);
        dst += c; n -= c; off = 0;
    }
}

/* [p, p + n) is about to be read from memory: gather the part of it in the virtual buffer. */
static void sg_fill(const uint8_t *p, size_t n) {
    if (!sg.buf || !n) return;
    uintptr_t a = (uintptr_t)p, b = a + n, s0 = (uintptr_t)sg.buf, s1 = s0 + sg.len;
    if (a < s0) a = s0;
    if (b > s1) b = s1;
    if (a < b) sg_read(sg.buf + (a - s0), a - s0, b - a);
}

void pc_aead_sg_gather(void) {
    if (sg.buf) { sg_read(sg.buf, 0, sg.len); sg.buf = 0; }
}

/* Software AEAD inputs. */
static inline void sg_fill_all(const uint8_t *ad, size_t adlen, const uint8_t *in, size_t len,
                               const uint8_t *tag) {
    if (sg.buf) { sg_fill(ad, adlen); sg_fill(in, len); if (tag) sg_fill(tag, 16); }
}

#if defined(PC_AEAD_REG_SG_LEN) || defined(PC_AESGCM_REG_SG_LEN)
/* Hardware gather: the offset of [p, p + n) in the virtual buffer when it lies inside it, else -1
 * (after gathering any part of it that is). */
static long sg_in(const uint8_t *p, size_t n) {
    if (!sg.buf || !n) return -1;
    uintptr_t a = (uintptr_t)p, s0 = (uintptr_t)sg.buf;
    if (a >= s0 && a + n <= s0 + sg.len) return (long)(a - s0);
    sg_fill(p, n);
    return -1;
}

/* Descriptors of virtual bytes [off, off + left) for an engine: as many as it has room for. */
typedef struct { volatile uint32_t *csr; int r_addr, r_len, r_space, i; size_t off, left; } sg_feed_t;
static void sg_feed_init(sg_feed_t *f, volatile uint32_t *csr, int r_addr, int r_len, int r_space,
                         size_t off, size_t len) {
    f->csr = csr; f->r_addr = r_addr; f->r_len = r_len; f->r_space = r_space; f->left = len;
    for (f->i = 0; f->i < sg.n && off >= sg.p[f->i].n; f->i++) off -= sg.p[f->i].n;
    f->off = off;
}
static void sg_feed(sg_feed_t *f);
static void sg_feed_cb(void *f) { if (((sg_feed_t *)f)->left) sg_feed(f); }
static void sg_feed(sg_feed_t *f) {
    while (f->left && f->i < sg.n && f->csr[f->r_space]) {
        const pc_piece_t *p = &sg.p[f->i++];
        size_t c = p->n - f->off;
        if (c > f->left) c = f->left;
        if (c) {
            f->csr[f->r_addr] = (uint32_t)(uintptr_t)(p->p + f->off);
            f->csr[f->r_len] = (uint32_t)c;
        }
        f->left -= c; f->off = 0;
    }
}
/* One command reading the descriptors (control bit 7): those that fit are queued before it starts,
 * the rest while it runs. */
static void sg_cmd(sg_feed_t *f, int r_dst, int r_length, int r_control, int r_status,
                   void *dst, uint32_t len, uint32_t control) {
    sg_feed(f);
    f->csr[r_dst] = (uint32_t)(uintptr_t)dst;
    f->csr[r_length] = len;
    f->csr[r_control] = control | (1u << 7);
    sg_feed(f);
    busy_wait(&f->csr[r_status], len, sg_feed_cb, f);
}
#endif

/* Software ------------------------------------------------------------------------------------- */

static void sw_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                    const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag) {
    sg_fill_all(ad, adlen, in, len, NULL);
    pc_chachapoly_seal(key, nonce, ad, adlen, in, len, out, tag);
}
static int sw_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t len, const uint8_t *tag, uint8_t *out) {
    sg_fill_all(ad, adlen, in, len, tag);
    return pc_chachapoly_open(key, nonce, ad, adlen, in, len, tag, out);
}

const pc_aead_alg_t pc_aead_chacha20poly1305_sw = {
    "chacha20-ietf-poly1305", "sw", 32, 12, 16, sw_seal, sw_open,
};

#define AES_GCM_SW(bits, klen) \
    static void a##bits##_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen, \
                               const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag) { \
        sg_fill_all(ad, adlen, in, len, NULL); \
        pc_aes_gcm_seal(key, klen, nonce, ad, adlen, in, len, out, tag); } \
    static int a##bits##_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen, \
                              const uint8_t *in, size_t len, const uint8_t *tag, uint8_t *out) { \
        sg_fill_all(ad, adlen, in, len, tag); \
        return pc_aes_gcm_open(key, klen, nonce, ad, adlen, in, len, tag, out); } \
    const pc_aead_alg_t pc_aead_aes##bits##gcm_sw = { "aes-" #bits "-gcm", "sw", klen, 12, 16, a##bits##_seal, a##bits##_open };
AES_GCM_SW(128, 16)
AES_GCM_SW(256, 32)

/* FPGA engine ---------------------------------------------------------------------------------- */

#define OP_INIT   1
#define OP_AAD    2
#define OP_UPDATE 3
#define OP_FINAL  4

static volatile uint32_t *hw_csr;
static volatile uint32_t *hw_buf;
static size_t   hw_seg;              /* Max UPDATE segment (multiple of 64). */
static uint32_t hw_key[8];
static int      hw_key_valid;

#define AAD_OFF 0                     /* Bytes: AAD at the start of the buffer ...           */
#define MSG_OFF 64                    /* ... message right after (AAD <= 64 bytes).          */

int pc_hw_aead_attach(volatile uint32_t *csr, volatile uint32_t *buf, size_t buf_size) {
    hw_csr = csr; hw_buf = buf;
    hw_key_valid = 0;
#ifdef PC_AEAD_DMA
    (void)buf_size;
    if (!csr) return -1;
    hw_seg = 65536 - 64;
#else
    hw_seg = (buf_size - MSG_OFF) & ~(size_t)63;
    if (!csr || !buf || hw_seg < 64) { hw_csr = 0; return -1; }
#endif
    hw_csr[PC_AEAD_REG_CTR] = 1;
    return 0;
}

int pc_hw_aead_present(void) { return hw_csr != 0; }

#ifdef PC_AEAD_UNALIGNED
#define DMA_OK(a, b) 1                   /* The DMA engines take any byte address. */
#else
#define DMA_OK(a, b) (!(((uintptr_t)(a) | (uintptr_t)(b)) & 3))
#endif

#ifdef PC_AEAD_DMA
/* DMA engine: src/dst are main-memory byte addresses (coherent DMA port; 4-byte aligned unless
 * PC_AEAD_UNALIGNED: unaligned buffers go through a bounce buffer). */
static inline void hw_dma_cmd(uint32_t op, const void *src, void *dst, uint32_t len, uint32_t decrypt) {
    hw_csr[PC_AEAD_REG_SRC] = (uint32_t)(uintptr_t)src;
    hw_csr[PC_AEAD_REG_DST] = (uint32_t)(uintptr_t)dst;
    hw_csr[PC_AEAD_REG_LENGTH] = len;
    hw_csr[PC_AEAD_REG_CONTROL] = op | (decrypt << 4);
    busy_wait(&hw_csr[PC_AEAD_REG_STATUS], len, NULL, NULL);
}
static uint32_t bounce[(65536 + 64) / 4];   /* For unaligned buffers. */
static uint32_t small_bounce[16];           /* Tiny unaligned buffers (e.g. 2-byte SS length). */
static uint32_t ad_bounce[16];
#endif

static inline uint32_t ld32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;       /* Little-endian CPU. */
}

static void hw_load_key_nonce(const uint8_t *key, const uint8_t *nonce) {
    uint32_t k[8];
    const uint32_t *kw = (const uint32_t *)(const void *)key;
    if ((uintptr_t)key & 3) { memcpy(k, key, 32); kw = k; }   /* (Aligned: compared in place.) */
    uint32_t d = !hw_key_valid;
    for (int i = 0; i < 8; i++) d |= kw[i] ^ hw_key[i];
    if (d) {
        for (int i = 0; i < 8; i++) hw_csr[PC_AEAD_REG_KEY0 + i] = hw_key[i] = kw[i];
        hw_key_valid = 1;
    }
    for (int i = 0; i < 3; i++) hw_csr[PC_AEAD_REG_NONCE0 + i] = ld32(nonce + 4 * i);
}

static void hw_read_tag(uint8_t *tag) {
    for (int i = 0; i < 4; i++) { uint32_t v = hw_csr[PC_AEAD_REG_TAG0 + i]; memcpy(tag + 4 * i, &v, 4); }
}

#ifdef PC_AEAD_DMA

/* UPDATE (op: with the auto bit for a one-shot AEAD) of `len` bytes from the descriptors of
 * virtual offset `so` (>= 0), else from `in`. */
static void hw_update(uint32_t op, long so, const uint8_t *in, uint8_t *out, size_t len, int decrypt) {
#ifdef PC_AEAD_REG_SG_LEN
    if (so >= 0) {
        sg_feed_t f;
        sg_feed_init(&f, hw_csr, PC_AEAD_REG_SG_ADDR, PC_AEAD_REG_SG_LEN, PC_AEAD_REG_SG_SPACE, (size_t)so, len);
        sg_cmd(&f, PC_AEAD_REG_DST, PC_AEAD_REG_LENGTH, PC_AEAD_REG_CONTROL, PC_AEAD_REG_STATUS,
               out, (uint32_t)len, op | ((uint32_t)decrypt << 4));
        return;
    }
#else
    (void)so;
#endif
    int aligned = DMA_OK(in, out);
    const void *src = in; void *dst = out;
    uint32_t *bb = len <= sizeof(small_bounce) ? small_bounce : bounce;
    if (!aligned) { memcpy(bb, in, len); src = dst = bb; }
    hw_dma_cmd(op, src, dst, (uint32_t)len, (uint32_t)decrypt);
    if (!aligned) memcpy(out, bb, len);
}

static void hw_run(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag, int decrypt) {
    hw_load_key_nonce(key, nonce);
    if (sg.buf) sg_fill(ad, adlen);
#ifdef PC_AEAD_REG_SG_LEN
    long so = sg_in(in, len);
#else
    long so = -1;
    sg_fill(in, len);
#endif
#ifdef PC_AEAD_ONESHOT
    /* No AAD (Shadowsocks): one command does INIT + UPDATE + FINAL. */
    if (!adlen && len <= hw_seg) {
        hw_update(OP_UPDATE | (1u << 5), so, in, out, len, decrypt);
        hw_read_tag(tag);
        return;
    }
#endif
    hw_dma_cmd(OP_INIT, 0, 0, 0, 0);
    if (adlen) {                                   /* adlen <= 64 */
        const void *a = ad;
        if (!DMA_OK(ad, ad)) { memcpy(ad_bounce, ad, adlen); a = ad_bounce; }
        hw_dma_cmd(OP_AAD, a, 0, (uint32_t)adlen, 0);
    }
    if (len) hw_update(OP_UPDATE, so, in, out, len, decrypt);
    hw_dma_cmd(OP_FINAL, 0, 0, 0, 0);
    hw_read_tag(tag);
}

#else /* Buffered engine: the CPU copies data into / out of the engine buffer. */

static inline void hw_cmd(uint32_t op, uint32_t off, uint32_t len, uint32_t decrypt) {
    hw_csr[PC_AEAD_REG_OFFSET] = off;
    hw_csr[PC_AEAD_REG_LENGTH] = len;
    hw_csr[PC_AEAD_REG_CONTROL] = op | (decrypt << 4);
    while (hw_csr[PC_AEAD_REG_STATUS] & 1)
        ;
}

static void buf_put(size_t off, const uint8_t *src, size_t len) {
    volatile uint32_t *d = hw_buf + off / 4;
    size_t i = 0;
    for (; i + 4 <= len; i += 4) *d++ = ld32(src + i);
    if (i < len) {
        uint8_t t[4] = {0};
        memcpy(t, src + i, len - i);
        *d = ld32(t);
    }
}

static void buf_get(size_t off, uint8_t *dst, size_t len) {
    volatile uint32_t *s = hw_buf + off / 4;
    size_t i = 0;
    for (; i + 4 <= len; i += 4) { uint32_t v = *s++; memcpy(dst + i, &v, 4); }
    if (i < len) { uint32_t v = *s; memcpy(dst + i, &v, len - i); }
}

static void hw_run(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag, int decrypt) {
    sg_fill_all(ad, adlen, in, len, NULL);
    hw_load_key_nonce(key, nonce);
    hw_cmd(OP_INIT, 0, 0, 0);
    if (adlen) {
        buf_put(AAD_OFF, ad, adlen);                   /* adlen <= 64 (TLS: 5, SS: 0). */
        hw_cmd(OP_AAD, AAD_OFF, (uint32_t)adlen, 0);
    }
    while (len) {
        size_t n = len > hw_seg ? hw_seg : len;
        buf_put(MSG_OFF, in, n);
        hw_cmd(OP_UPDATE, MSG_OFF, (uint32_t)n, (uint32_t)decrypt);
        buf_get(MSG_OFF, out, n);
        in += n; out += n; len -= n;
    }
    hw_cmd(OP_FINAL, 0, 0, 0);
    hw_read_tag(tag);
}

#endif

static void hw_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                    const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag) {
    if (adlen > 64) { sw_seal(key, nonce, ad, adlen, in, len, out, tag); return; }
    hw_run(key, nonce, ad, adlen, in, len, out, tag, 0);
}

static int hw_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t len, const uint8_t *tag, uint8_t *out) {
    uint8_t calc[16];
    if (adlen > 64) return sw_open(key, nonce, ad, adlen, in, len, tag, out);
    sg_fill(tag, 16);                      /* (Before an in-place output can cover it.) */
    hw_run(key, nonce, ad, adlen, in, len, out, calc, 1);
    return pc_memneq(calc, tag, 16) ? -1 : 0;
}

const pc_aead_alg_t pc_aead_chacha20poly1305_hw = {
    "chacha20-ietf-poly1305", "hw", 32, 12, 16, hw_seal, hw_open,
};

/* AES-GCM DMA engine -------------------------------------------------------------------------- */

static volatile uint32_t *ag_csr;

#ifdef PC_AESGCM_CSR_BASE
static uint32_t ag_key[8];
static size_t   ag_klen;

int pc_hw_aesgcm_attach(volatile uint32_t *csr) { ag_csr = csr; ag_klen = 0; return csr ? 0 : -1; }

static inline void ag_cmd(uint32_t ctl, const void *src, void *dst, uint32_t len) {
    ag_csr[PC_AESGCM_REG_SRC] = (uint32_t)(uintptr_t)src;
    ag_csr[PC_AESGCM_REG_DST] = (uint32_t)(uintptr_t)dst;
    ag_csr[PC_AESGCM_REG_LENGTH] = len;
    ag_csr[PC_AESGCM_REG_CONTROL] = ctl;
    busy_wait(&ag_csr[PC_AESGCM_REG_STATUS], len, NULL, NULL);
}

static void ag_run(const uint8_t *key, size_t klen, const uint8_t *nonce, const uint8_t *ad, size_t adlen,
                   const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag, int decrypt) {
    uint32_t k[8], k256 = klen == 32 ? 1u << 6 : 0;
    const uint32_t *kw = (const uint32_t *)(const void *)key;
    if ((uintptr_t)key & 3) { memcpy(k, key, klen); kw = k; }   /* (Aligned: compared in place.) */
    uint32_t d = ag_klen != klen;
    for (size_t i = 0; i < klen / 4; i++) d |= kw[i] ^ ag_key[i];
    if (d) {
        for (size_t i = 0; i < klen / 4; i++) ag_csr[PC_AESGCM_REG_KEY0 + i] = ag_key[i] = kw[i];
        ag_klen = klen;
    }
    for (int i = 0; i < 3; i++) ag_csr[PC_AESGCM_REG_NONCE0 + i] = ld32(nonce + 4 * i);
    if (sg.buf) sg_fill(ad, adlen);
    uint32_t upd = OP_UPDATE | ((uint32_t)decrypt << 4) | k256 | (adlen ? 0 : 1u << 5);
#ifdef PC_AESGCM_REG_SG_LEN
    long so = sg_in(in, len);
#else
    long so = -1;
    sg_fill(in, len);
#endif
    int aligned = so >= 0 || DMA_OK(in, out);
    const void *src = in; void *dst = out;
    uint32_t *bb = len <= sizeof(small_bounce) ? small_bounce : bounce;
    if (!aligned) { memcpy(bb, in, len); src = dst = bb; }
    if (adlen) {
        ag_cmd(OP_INIT | k256, 0, 0, 0);
        const void *a = ad;
        if (!DMA_OK(ad, ad)) { memcpy(ad_bounce, ad, adlen); a = ad_bounce; }
        ag_cmd(OP_AAD | k256, a, 0, (uint32_t)adlen);
    }
    if (!adlen || len) {                            /* No AAD: one command, INIT + UPDATE + FINAL. */
#ifdef PC_AESGCM_REG_SG_LEN
        if (so >= 0) {
            sg_feed_t f;
            sg_feed_init(&f, ag_csr, PC_AESGCM_REG_SG_ADDR, PC_AESGCM_REG_SG_LEN, PC_AESGCM_REG_SG_SPACE,
                         (size_t)so, len);
            sg_cmd(&f, PC_AESGCM_REG_DST, PC_AESGCM_REG_LENGTH, PC_AESGCM_REG_CONTROL, PC_AESGCM_REG_STATUS,
                   out, (uint32_t)len, upd);
        } else
#endif
        ag_cmd(upd, src, dst, (uint32_t)len);
    }
    if (adlen) ag_cmd(OP_FINAL | k256, 0, 0, 0);
    if (!aligned) memcpy(out, bb, len);
    for (int i = 0; i < 4; i++) { uint32_t v = ag_csr[PC_AESGCM_REG_TAG0 + i]; memcpy(tag + 4 * i, &v, 4); }
}

/* AAD the engine cannot take: longer than its 16-bit length, or unaligned (without byte-address DMA)
 * and longer than the bounce buffer. (A TLS ClientHello, REALITY's session id AAD: ~600 bytes.) */
#define AG_SW(ad, adlen) ((adlen) > 65535 || ((adlen) > sizeof(ad_bounce) && !DMA_OK(ad, ad)))
#define AES_GCM_HW(bits, klen) \
    static void h##bits##_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen, \
                               const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag) { \
        if (AG_SW(ad, adlen) || len > 65535) { a##bits##_seal(key, nonce, ad, adlen, in, len, out, tag); return; } \
        ag_run(key, klen, nonce, ad, adlen, in, len, out, tag, 0); } \
    static int h##bits##_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *ad, size_t adlen, \
                              const uint8_t *in, size_t len, const uint8_t *tag, uint8_t *out) { \
        uint8_t calc[16]; \
        if (AG_SW(ad, adlen) || len > 65535) return a##bits##_open(key, nonce, ad, adlen, in, len, tag, out); \
        sg_fill(tag, 16); \
        ag_run(key, klen, nonce, ad, adlen, in, len, out, calc, 1); \
        return pc_memneq(calc, tag, 16) ? -1 : 0; } \
    const pc_aead_alg_t pc_aead_aes##bits##gcm_hw = { "aes-" #bits "-gcm", "hw", klen, 12, 16, h##bits##_seal, h##bits##_open };
AES_GCM_HW(128, 16)
AES_GCM_HW(256, 32)
#else
int pc_hw_aesgcm_attach(volatile uint32_t *csr) { (void)csr; return -1; }
const pc_aead_alg_t pc_aead_aes128gcm_hw = { "aes-128-gcm", "sw", 16, 12, 16, a128_seal, a128_open };
const pc_aead_alg_t pc_aead_aes256gcm_hw = { "aes-256-gcm", "sw", 32, 12, 16, a256_seal, a256_open };
#endif

int pc_hw_aesgcm_present(void) { return ag_csr != 0; }

/* Registry ------------------------------------------------------------------------------------- */

const pc_aead_alg_t *pc_aead_find(const char *name, int prefer_hw) {
    if (!strcmp(name, "chacha20-ietf-poly1305") || !strcmp(name, "chacha20-poly1305"))
        return (prefer_hw && pc_hw_aead_present()) ? &pc_aead_chacha20poly1305_hw
                                                   : &pc_aead_chacha20poly1305_sw;
    int ag = prefer_hw && pc_hw_aesgcm_present();
    if (!strcmp(name, "aes-128-gcm")) return ag ? &pc_aead_aes128gcm_hw : &pc_aead_aes128gcm_sw;
    if (!strcmp(name, "aes-256-gcm")) return ag ? &pc_aead_aes256gcm_hw : &pc_aead_aes256gcm_sw;
    return 0;
}
