/*
 * AEAD / Shadowsocks benchmark on the router SoC (bare-metal, M-mode, caches on):
 * software ChaCha20-Poly1305 vs the FPGA engine, results checked against each other.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <generated/soc.h>

#include "pc_aead.h"
#include "pc_crypto.h"
#include "pc_proto.h"
#include "pc_hw_regs.h"
#include <generated/mem.h>

uint32_t pc_cycles(void);
size_t pc_heap_used(void);

#define MAXLEN 16384
static uint8_t in[MAXLEN], out_sw[MAXLEN], out_hw[MAXLEN], wire[2 * MAXLEN + 4096];

static void bench_aead(size_t len) {
    uint8_t key[32], nonce[12], tag_sw[16], tag_hw[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 13 + 1);
    for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)(i * 7 + 3);
    for (size_t i = 0; i < len; i++) in[i] = (uint8_t)(i * 31 + (i >> 8));

    uint32_t t0 = pc_cycles();
    pc_aead_chacha20poly1305_sw.seal(key, nonce, NULL, 0, in, len, out_sw, tag_sw);
    uint32_t t1 = pc_cycles();
    pc_aead_chacha20poly1305_hw.seal(key, nonce, NULL, 0, in, len, out_hw, tag_hw);
    uint32_t t2 = pc_cycles();
    int ok = !memcmp(out_sw, out_hw, len) && !memcmp(tag_sw, tag_hw, 16);
    /* Decrypt with the engine as well. */
    int dok = pc_aead_chacha20poly1305_hw.open(key, nonce, NULL, 0, out_sw, len, tag_sw, out_hw) == 0
              && !memcmp(out_hw, in, len);
    uint32_t sw = t1 - t0, hw = t2 - t1;
    printf("AEAD seal %5u B: sw %8lu cyc (%3lu.%02lu c/B)  hw %7lu cyc (%2lu.%02lu c/B)  x%lu  %s\n",
        (unsigned)len, (unsigned long)sw, (unsigned long)(sw / len), (unsigned long)(sw * 100 / len % 100),
        (unsigned long)hw, (unsigned long)(hw / len), (unsigned long)(hw * 100 / len % 100),
        (unsigned long)(sw / (hw ? hw : 1)), (ok && dok) ? "MATCH" : "MISMATCH");
}

static void bench_ss(int use_hw, size_t total) {
    pc_prefer_hw = use_hw;
    const pc_proto_t *p = pc_proto_find("ss");
    pc_outbound_t ob; memset(&ob, 0, sizeof(ob));
    const char *msg;
    ob.proto = p;
    p->configure(&ob, "cipher", "chacha20-ietf-poly1305", &msg);
    p->configure(&ob, "password", "bench", &msg);
    p->configure(&ob, NULL, NULL, &msg);
    pc_target_t dst = {PC_ATYP_IPV4, 4, {1, 2, 3, 4}, 443};
    void *c = pc_alloc(p->sess_size), *s = pc_alloc(p->sess_size);
    p->init(c, &ob, &dst); p->init(s, &ob, NULL);
    size_t done = 0, rx = 0;
    uint32_t t0 = pc_cycles();
    while (done < total) {
        size_t n = total - done < 4096 ? total - done : 4096;   /* 4 KB reads from the LAN socket. */
        size_t w = p->tx(c, in, n, wire, sizeof(wire));           /* encode (upstream) */
        size_t off = 0;                                           /* decode on the "server" */
        while (off < w) {
            size_t room; uint8_t *d = p->rx_space(s, &room);
            if (room > w - off) room = w - off;
            memcpy(d, wire + off, room); off += room;
            if (p->rx_commit(s, room) < 0) { printf("SS decode error\n"); return; }
            size_t dl; const uint8_t *pl;
            while ((pl = p->rx_data(s, &dl)) && dl) { rx += dl; p->rx_consume(s, dl); }
        }
        done += n;
    }
    uint32_t t = pc_cycles() - t0;
    /* Encode + decode of `total` bytes: per direction cost = t / 2. */
    unsigned long cpb100 = (unsigned long)((uint64_t)t * 100 / (2 * total));
    unsigned long mbps = (unsigned long)((uint64_t)total * 8 * 2 * 100 / (t ? t : 1));  /* @100 MHz */
    printf("SS %s: %lu B enc+dec in %lu cyc -> %lu.%02lu c/B/dir, ~%lu Mbit/s per direction @100MHz (rx %lu)\n",
        use_hw ? "hw" : "sw", (unsigned long)total, (unsigned long)t, cpb100 / 100, cpb100 % 100,
        mbps, (unsigned long)rx);
}

/* Cost of the memory paths the data plane uses (cycles per 32-bit access). */
static uint32_t ramwin[1024];
static void bench_access(void) {
    volatile uint32_t *io  = (volatile uint32_t *)(ETHMAC1_BASE + 0x2000);     /* Uncached IO RAM (MAC1 TX slots). */
    volatile uint32_t *csr = (volatile uint32_t *)(PC_AEAD_CSR_BASE + 4 * PC_AEAD_REG_STATUS);
    volatile uint32_t *ram = ramwin;
    uint32_t acc = 0, t, n = 1024;
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) io[i] = i;        t = pc_cycles() - t;
    printf("access: IO store   %3lu.%02lu cyc/word\n", (unsigned long)(t / n), (unsigned long)(t * 100 / n % 100));
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) acc += io[i];     t = pc_cycles() - t;
    printf("access: IO load    %3lu.%02lu cyc/word\n", (unsigned long)(t / n), (unsigned long)(t * 100 / n % 100));
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) acc += *csr;      t = pc_cycles() - t;
    printf("access: CSR load   %3lu.%02lu cyc/word\n", (unsigned long)(t / n), (unsigned long)(t * 100 / n % 100));
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) ram[i] = i;       t = pc_cycles() - t;
    printf("access: RAM store  %3lu.%02lu cyc/word (write-through L1)\n", (unsigned long)(t / n), (unsigned long)(t * 100 / n % 100));
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) acc += ram[i];    t = pc_cycles() - t;
    printf("access: RAM load   %3lu.%02lu cyc/word (L1 hit)\n", (unsigned long)(t / n), (unsigned long)(t * 100 / n % 100));
    t = pc_cycles(); memcpy(out_sw, in, 4096);                          t = pc_cycles() - t;
    printf("access: memcpy 4KB %3lu.%02lu cyc/byte\n", (unsigned long)(t / 4096), (unsigned long)(t * 100 / 4096 % 100));
    t = pc_cycles(); for (uint32_t i = 0; i < n; i++) acc += pc_cycles(); t = pc_cycles() - t;
    printf("access: (timer read overhead %lu cyc)  [%lu]\n", (unsigned long)(t / n), (unsigned long)(acc & 1));
}

int main(void) {
    printf("\n== i9plus proxy-core benchmark: %s, AEAD engine %s ==\n", CONFIG_CPU_HUMAN_NAME,
#ifdef PC_AEAD_DMA
        "DMA"
#else
        "buffer"
#endif
    );
    if (pc_hw_aead_attach((volatile uint32_t *)PC_AEAD_CSR_BASE, (volatile uint32_t *)PC_AEAD_BUF_BASE,
                          PC_AEAD_BUF_SIZE) != 0) {
        printf("no engine\n");
    }
    uint32_t a = pc_cycles(), b = pc_cycles();
    printf("cycle counter: %lu -> %lu\n", (unsigned long)a, (unsigned long)b);
    bench_access();
    static const size_t sizes[] = {64, 256, 1460, 4096, 16383};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) bench_aead(sizes[i]);
    bench_ss(0, 65536);
    bench_ss(1, 65536);
    printf("heap used: %lu\nBENCH DONE\n", (unsigned long)pc_heap_used());
    while (1) ;
    return 0;
}
