/* proxy-core platform hooks for bare-metal (LiteX): allocator, RNG, cycle counter. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "pc_proto.h"
#include "pc_crypto.h"
#include <generated/csr.h>
#include <generated/mem.h>

int pc_prefer_hw = 1;

extern uint8_t _heap_start[], _heap_end[];
static uint8_t *heap_ptr;

/* Allocator shared by everything that grows with traffic (lwIP's pcbs, segments and buffers, the
 * proxy's connection records, sessions and UDP flows, configurations and rule indexes), so TCP and
 * UDP use one pool and their numbers follow the free memory.
 *   Small blocks (<= 2048 B): size classes carved from 16 KiB slabs; a slab whose blocks are all
 *   free goes back to the large pool, so memory moves between classes (e.g. from UDP flows to TCP
 *   sessions) as the traffic changes.
 *   Large blocks: address-ordered free list, first fit, split on allocation, merged with their
 *   neighbours when freed; the top of the heap returns to the bump pointer.
 * Every block has an 8-byte header: its size (small: class | SMALL) and, for small blocks, its slab. */
typedef struct blk { size_t size; struct blk *next; } blk_t;
#define SMALL      0x80000000u
#define SLAB_SIZE  16384
static const uint32_t class_size[] = {16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 640, 768, 896,
                                      1024, 1280, 1536, 1792, 2048};
#define NCLASS ((int)(sizeof(class_size) / sizeof(class_size[0])))
typedef struct slab {
    struct slab *prev, *next;            /* Slabs of the class with free blocks. */
    void   *free;                        /* Free blocks (link in their payload). */
    uint16_t cls, nfree, total, pad;
} slab_t;
static slab_t *partial[NCLASS];
static blk_t *large_free;
static size_t large_free_bytes, small_bytes;
static uint32_t alloc_failures;

static inline int class_of(size_t size) {
    static const uint8_t small_cls[17] = {0, 0, 1, 2, 3, 4, 4, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7};
    static const uint8_t mid_cls[16]   = {0, 0, 8, 9, 10, 11, 12, 13, 14, 14, 15, 15, 16, 16, 17, 17};
    if (size <= 256)  return small_cls[(size + 15) >> 4];
    if (size <= 2048) return mid_cls[(size - 1) >> 7];
    return -1;
}

static void *bump(size_t size) {
    if (!heap_ptr) heap_ptr = _heap_start;
    if (heap_ptr + sizeof(blk_t) + size > _heap_end) { alloc_failures++; return NULL; }
    blk_t *b = (blk_t *)heap_ptr;
    b->size = size;
    heap_ptr += sizeof(blk_t) + size;
    return b + 1;
}

static void *large_alloc(size_t size) {
    size = (size + 7) & ~(size_t)7;
    for (blk_t **pp = &large_free; *pp; pp = &(*pp)->next) {
        blk_t *b = *pp;
        if (b->size < size) continue;
        if (b->size - size >= sizeof(blk_t) + 256) {                  /* Split: keep the tail free. */
            blk_t *r = (blk_t *)((uint8_t *)(b + 1) + size);
            r->size = b->size - size - sizeof(blk_t);
            r->next = b->next;
            *pp = r;
            b->size = size;
            large_free_bytes -= size + sizeof(blk_t);
        } else {
            *pp = b->next;
            large_free_bytes -= b->size;
        }
        return b + 1;
    }
    return bump(size);
}

static void large_free_blk(blk_t *b) {
    blk_t **pp = &large_free, *prev = NULL;
    while (*pp && *pp < b) { prev = *pp; pp = &(*pp)->next; }
    b->next = *pp; *pp = b;
    large_free_bytes += b->size;
    if (b->next && (uint8_t *)(b + 1) + b->size == (uint8_t *)b->next) {       /* Merge with next. */
        large_free_bytes += sizeof(blk_t);
        b->size += sizeof(blk_t) + b->next->size; b->next = b->next->next;
    }
    if (prev && (uint8_t *)(prev + 1) + prev->size == (uint8_t *)b) {         /* ... and previous. */
        large_free_bytes += sizeof(blk_t);
        prev->size += sizeof(blk_t) + b->size; prev->next = b->next; b = prev;
    }
    if ((uint8_t *)(b + 1) + b->size == heap_ptr) {                          /* Top: back to the bump. */
        blk_t **q = &large_free;
        while (*q != b) q = &(*q)->next;
        *q = b->next;
        large_free_bytes -= b->size;
        heap_ptr = (uint8_t *)b;
    }
}

static void slab_unlink(slab_t *s) {
    if (s->prev) s->prev->next = s->next; else partial[s->cls] = s->next;
    if (s->next) s->next->prev = s->prev;
    s->prev = s->next = NULL;
}

static void slab_link(slab_t *s) {
    s->prev = NULL; s->next = partial[s->cls];
    if (s->next) s->next->prev = s;
    partial[s->cls] = s;
}

void *pc_alloc(size_t size) {
    int c = class_of(size ? size : 1);
    if (c < 0) return large_alloc(size);
    slab_t *s = partial[c];
    if (!s) {
        s = large_alloc(SLAB_SIZE);
        if (!s) return NULL;
        memset(s, 0, sizeof(*s));
        s->cls = (uint16_t)c;
        uint32_t bs = (uint32_t)sizeof(blk_t) + class_size[c];
        uint8_t *p = (uint8_t *)s + ((sizeof(slab_t) + 7) & ~7u);
        for (uint8_t *e = (uint8_t *)s + SLAB_SIZE; p + bs <= e; p += bs) {
            blk_t *b = (blk_t *)p;
            b->size = SMALL | (uint32_t)c;
            b->next = (blk_t *)s;
            *(void **)(b + 1) = s->free; s->free = b + 1;
            s->total++;
        }
        s->nfree = s->total;
        small_bytes += SLAB_SIZE;
        slab_link(s);
    }
    void *r = s->free;
    s->free = *(void **)r;
    if (!--s->nfree) slab_unlink(s);
    return r;
}

void pc_free(void *p) {
    if (!p) return;
    blk_t *b = (blk_t *)p - 1;
    if (!(b->size & SMALL)) { large_free_blk(b); return; }
    slab_t *s = (slab_t *)b->next;
    *(void **)p = s->free; s->free = p;
    if (!s->nfree++) slab_link(s);
    if (s->nfree == s->total && (partial[s->cls] != s || s->next)) {
        /* Whole slab free: back to the large pool, unless it is the class's only one with free
         * blocks (else one block allocated and freed over and over builds a slab each time). */
        slab_unlink(s);
        small_bytes -= SLAB_SIZE;
        large_free_blk((blk_t *)s - 1);
    }
}

void *pc_calloc(size_t n, size_t size);
void *pc_calloc(size_t n, size_t size) {
    void *p = pc_alloc(n * size);
    if (p) memset(p, 0, n * size);
    return p;
}

/* Memory that can still be allocated (top of the heap + free large blocks). */
size_t pc_heap_free(void);
size_t pc_heap_free(void) {
    return (size_t)(_heap_end - (heap_ptr ? heap_ptr : _heap_start)) + large_free_bytes;
}

/* Formatting / strings missing from the minimal libc: snprintf subset (%s %c %d %i %u %x %X with
 * l, 0 / width), strncat. */
#include <stdarg.h>
#include <stdio.h>

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    size_t n = 0;
#define PUT(ch) do { if (n + 1 < size) buf[n] = (char)(ch); n++; } while (0)
    for (; *fmt; fmt++) {
        if (*fmt != '%') { PUT(*fmt); continue; }
        fmt++;
        char pad = ' ';
        int width = 0;
        if (*fmt == '0') { pad = '0'; fmt++; }
        while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
        while (*fmt == 'l') fmt++;
        char tmp[24]; int tl = 0;
        const char *str = tmp;
        switch (*fmt) {
        case 's': { str = va_arg(ap, const char *); if (!str) str = "(null)"; tl = (int)strlen(str); break; }
        case 'c': tmp[0] = (char)va_arg(ap, int); tl = 1; break;
        case 'd': case 'i': {
            long v = va_arg(ap, long); unsigned long u = v < 0 ? 0ul - (unsigned long)v : (unsigned long)v;
            char r[24]; int rl = 0;
            do { r[rl++] = (char)('0' + u % 10); u /= 10; } while (u);
            if (v < 0) r[rl++] = '-';
            while (rl) tmp[tl++] = r[--rl];
            break;
        }
        case 'u': case 'x': case 'X': {
            unsigned long u = va_arg(ap, unsigned long);
            unsigned base = *fmt == 'u' ? 10 : 16;
            const char *dig = *fmt == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
            char r[24]; int rl = 0;
            do { r[rl++] = dig[u % base]; u /= base; } while (u);
            while (rl) tmp[tl++] = r[--rl];
            break;
        }
        case '%': tmp[0] = '%'; tl = 1; break;
        default: tmp[0] = '%'; tmp[1] = *fmt; tl = 2; if (!*fmt) { fmt--; tl = 1; } break;
        }
        for (int i = tl; i < width; i++) PUT(pad);
        for (int i = 0; i < tl; i++) PUT(str[i]);
    }
    if (size) buf[n < size ? n : size - 1] = 0;
#undef PUT
    return (int)n;
}

int snprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

char *strncat(char *d, const char *s, size_t n) {
    char *e = d + strlen(d);
    while (n-- && *s) *e++ = *s++;
    *e = 0;
    return d;
}

size_t pc_heap_used(void);
uint32_t pc_cycles(void);
size_t pc_heap_used(void) { return heap_ptr ? (size_t)(heap_ptr - _heap_start) : 0; }

/* Cycle counter: the CLINT mtime, which counts sys_clk cycles (64-bit). VexiiRiscv reads it through
 * the time / timeh CSRs (Zicntr: its LiteX wrapper wires them to the CLINT's counter, one cycle
 * late): an instruction instead of a bus read, tens of cycles each, three per pc_cycles64(), which
 * the receive path calls on every poll. The VexRiscv configuration has no readable counter CSRs
 * (they trap): mtime memory mapped. */
#include <generated/mem.h>
#include <generated/soc.h>
#define MTIME_LO (*(volatile uint32_t *)(CLINT_BASE + 0xbff8))
#define MTIME_HI (*(volatile uint32_t *)(CLINT_BASE + 0xbffc))
uint64_t pc_cycles64(void);
#ifdef CONFIG_CPU_TYPE_VEXIIRISCV
uint64_t pc_cycles64(void) {
    uint32_t hi, lo, hi2;
    do {
        __asm__ volatile("csrr %0, timeh" : "=r"(hi));
        __asm__ volatile("csrr %0, time" : "=r"(lo));
        __asm__ volatile("csrr %0, timeh" : "=r"(hi2));
    } while (hi != hi2);
    return ((uint64_t)hi << 32) | lo;
}
uint32_t pc_cycles(void) { uint32_t lo; __asm__ volatile("csrr %0, time" : "=r"(lo)); return lo; }
#else
uint64_t pc_cycles64(void) {
    uint32_t hi, lo;
    do { hi = MTIME_HI; lo = MTIME_LO; } while (hi != MTIME_HI);
    return ((uint64_t)hi << 32) | lo;
}
uint32_t pc_cycles(void) { return MTIME_LO; }
#endif

/* ChaCha20 DRBG seeded from cycle-counter jitter (sufficient for salts/nonces in a demo; mix in
 * a hardware entropy source for production). */
static uint8_t rng_key[32];
static uint32_t rng_ctr;
static int rng_seeded;

void pc_random(uint8_t *buf, size_t len) {
    static const uint8_t nonce[12];
    if (!rng_seeded) {
        for (int i = 0; i < 32; i++) {
            uint32_t t = pc_cycles();
            for (volatile int k = 0; k < (int)(t & 31); k++) ;
            rng_key[i] ^= (uint8_t)(t ^ (t >> 8) ^ pc_cycles());
        }
        rng_seeded = 1;
    }
    memset(buf, 0, len);
    pc_chacha20_xor(rng_key, rng_ctr, nonce, buf, buf, len);
    rng_ctr += (uint32_t)((len + 63) / 64);
}

/* LiteX's reduced libc has no memcmp. Word by word while both are aligned (the crypto drivers
 * compare 16-32 byte keys before every operation). */
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b;
    if ((((uintptr_t)x | (uintptr_t)y) & 3) == 0)
        while (n >= 4 && *(const uint32_t *)x == *(const uint32_t *)y) { x += 4; y += 4; n -= 4; }
    for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}

/* Small libc functions missing from LiteX's reduced libc. */
int tolower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
int toupper(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }

int atoi(const char *s) {
    int v = 0, neg = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-' || *s == '+') neg = *s++ == '-';
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return neg ? -v : v;
}

char *strrchr(const char *s, int c) {
    const char *r = NULL;
    do { if (*s == (char)c) r = s; } while (*s++);
    return (char *)r;
}

char *strstr(const char *h, const char *n) {
    size_t nl = strlen(n);
    if (!nl) return (char *)h;
    for (; *h; h++) if (*h == *n && !strncmp(h, n, nl)) return (char *)h;
    return NULL;
}

char *strtok(char *s, const char *delim) {
    static char *save;
    if (!s) s = save;
    if (!s) return NULL;
    while (*s && strchr(delim, *s)) s++;
    if (!*s) { save = NULL; return NULL; }
    char *tok = s;
    while (*s && !strchr(delim, *s)) s++;
    if (*s) { *s = 0; save = s + 1; } else save = NULL;
    return tok;
}

#undef memcpy                           /* (i9_builtins.h) */
#undef memset

/* Word-wise memcpy/memset: LiteX's size-optimized libc copies byte by byte. Buffers with
 * different alignments (frequent: SS chunks of any length, 2-byte Ethernet/IP offsets) are copied
 * with aligned word loads/stores and shifts. */
void *pc_cpu_memcpy(void *dst, const void *src, size_t n);
static inline void *cpu_memcpy(void *dst, const void *src, size_t n) { return pc_cpu_memcpy(dst, src, n); }

#ifdef CSR_DMACOPY_BASE
/* DMA copy engine (hw/dmacopy.py): large copies between RAM buffers, any alignment, through the
 * coherent DMA port (the payload stays out of L1). Below DMACOPY_MIN the CPU (L1 hit) is faster. */
#define DMACOPY_MIN 512
static inline int dma_ram(const void *p, size_t n) {
    uintptr_t a = (uintptr_t)p;
    return a >= MAIN_RAM_BASE && a + n <= MAIN_RAM_BASE + MAIN_RAM_SIZE;
}
void *memcpy(void *dst, const void *src, size_t n) {
    if (n < DMACOPY_MIN || !dma_ram(dst, n) || !dma_ram(src, n)) return cpu_memcpy(dst, src, n);
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n) {
        uint32_t k = n > 0xffff ? 0xfffc : (uint32_t)n;
        csr_write_simple((uintptr_t)s, CSR_DMACOPY_SRC_ADDR);
        csr_write_simple((uintptr_t)d, CSR_DMACOPY_DST_ADDR);
        csr_write_simple(k, CSR_DMACOPY_LENGTH_ADDR);
        while (csr_read_simple(CSR_DMACOPY_STATUS_ADDR) & 1)
            ;
        d += k; s += k; n -= k;
    }
    return dst;
}
#else
void *memcpy(void *dst, const void *src, size_t n) { return cpu_memcpy(dst, src, n); }
#endif

void *pc_cpu_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    if ((((uintptr_t)d ^ (uintptr_t)s) & 3) == 0) {
        while (n && ((uintptr_t)d & 3)) { *d++ = *s++; n--; }
        uint32_t *dw = (uint32_t *)d;
        const uint32_t *sw = (const uint32_t *)s;
        for (; n >= 32; n -= 32, dw += 8, sw += 8) {
            uint32_t a = sw[0], b = sw[1], c = sw[2], e = sw[3], f = sw[4], g = sw[5], h = sw[6], i = sw[7];
            dw[0] = a; dw[1] = b; dw[2] = c; dw[3] = e; dw[4] = f; dw[5] = g; dw[6] = h; dw[7] = i;
        }
        for (; n >= 4; n -= 4) *dw++ = *sw++;
        d = (uint8_t *)dw; s = (const uint8_t *)sw;
    } else if (n >= 16) {
        /* Different alignments: aligned stores, each built from two aligned source words
         * (little-endian shift-merge). Source words read are those holding the copied bytes. */
        while ((uintptr_t)d & 3) { *d++ = *s++; n--; }
        uint32_t k = (uintptr_t)s & 3, sh = 8 * k, ish = 32 - sh;
        const uint32_t *sw = (const uint32_t *)(s - k);
        uint32_t *dw = (uint32_t *)d;
        uint32_t w0 = *sw++;
        for (; n >= 16; n -= 16, dw += 4, sw += 4) {
            uint32_t w1 = sw[0], w2 = sw[1], w3 = sw[2], w4 = sw[3];
            dw[0] = (w0 >> sh) | (w1 << ish);
            dw[1] = (w1 >> sh) | (w2 << ish);
            dw[2] = (w2 >> sh) | (w3 << ish);
            dw[3] = (w3 >> sh) | (w4 << ish);
            w0 = w4;
        }
        for (; n >= 4; n -= 4) {
            uint32_t w1 = *sw++;
            *dw++ = (w0 >> sh) | (w1 << ish);
            w0 = w1;
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw - 4 + k;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = dst;
    while (n && ((uintptr_t)d & 3)) { *d++ = (uint8_t)c; n--; }
    uint32_t v = (uint8_t)c * 0x01010101u, *dw = (uint32_t *)d;
    for (; n >= 4; n -= 4) *dw++ = v;
    d = (uint8_t *)dw;
    while (n--) *d++ = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (d >= s + n || d + n <= s) return memcpy(dst, src, n);   /* No overlap. */
    if (d <= s) return cpu_memcpy(dst, src, n);                   /* Forward copy is safe. */
    while (n--) d[n] = s[n];
    return dst;
}
