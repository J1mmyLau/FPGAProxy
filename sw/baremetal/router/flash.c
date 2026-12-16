/*
 * SPI flash writes through the LiteSPI master (the memory-mapped window stays read-only): WREN,
 * 4 KiB sector erase (0x20), page program (0x02), RDSR polling, and verification by reading back
 * through the master (the mapped window may be cached). Used to store the configuration.
 */
#include <string.h>
#include <stdio.h>
#include <generated/csr.h>
#include <generated/soc.h>
#include <generated/mem.h>
#include "router.h"

#if defined(CSR_SPIFLASH_MASTER_CS_ADDR) && defined(FLASH_CONFIG_OFFSET)

#define SECTOR 4096
#define PAGE   256

static void phy_x1_bytes(void) {
    uint32_t w = (8u & ((1u << CSR_SPIFLASH_MASTER_PHYCONFIG_LEN_SIZE) - 1)) << CSR_SPIFLASH_MASTER_PHYCONFIG_LEN_OFFSET;
    w |= 1u << CSR_SPIFLASH_MASTER_PHYCONFIG_WIDTH_OFFSET;
    w |= 1u << CSR_SPIFLASH_MASTER_PHYCONFIG_MASK_OFFSET;
    spiflash_master_phyconfig_write(w);
}

static uint8_t xfer(uint8_t b) {
    while (!((spiflash_master_status_read() >> CSR_SPIFLASH_MASTER_STATUS_TX_READY_OFFSET) & 1))
        ;
    spiflash_master_rxtx_write(b);
    while (!((spiflash_master_status_read() >> CSR_SPIFLASH_MASTER_STATUS_RX_READY_OFFSET) & 1))
        ;
    return (uint8_t)spiflash_master_rxtx_read();
}

static void begin(void) {
    while ((spiflash_master_status_read() >> CSR_SPIFLASH_MASTER_STATUS_RX_READY_OFFSET) & 1)
        spiflash_master_rxtx_read();                  /* Drain. */
    phy_x1_bytes();
    spiflash_master_cs_write(1);
}

static void end(void) { spiflash_master_cs_write(0); }

static void cmd_addr(uint8_t op, uint32_t a) {
    xfer(op); xfer((uint8_t)(a >> 16)); xfer((uint8_t)(a >> 8)); xfer((uint8_t)a);
}

static uint8_t rdsr(void) {
    uint8_t s;
    begin(); xfer(0x05); xfer(0); xfer(0); s = xfer(0); end();  /* Last of a few reads (as LiteX). */
    return s;
}

static int wait_ready(uint32_t max_ms) {
    uint32_t t0 = i9_now_ms();
    while (rdsr() & 1) {
        i9_wdog_kick();                 /* (A 64-sector configuration takes seconds.) */
        if (i9_now_ms() - t0 > max_ms) return -1;
    }
    return 0;
}

static void wren(void) { begin(); xfer(0x06); end(); }

static int erase_sector(uint32_t a) {
    wren();
    begin(); cmd_addr(0x20, a); end();
    return wait_ready(1000);
}

static int program_page(uint32_t a, const uint8_t *d, size_t n) {
    wren();
    begin(); cmd_addr(0x02, a);
    for (size_t i = 0; i < n; i++) xfer(d[i]);
    end();
    return wait_ready(100);
}

static int read_compare(uint32_t a, const uint8_t *d, size_t n) {
    int bad = 0;
    begin(); cmd_addr(0x03, a);
    for (size_t i = 0; i < n; i++) if (xfer(0) != d[i]) bad = 1;
    end();
    return bad ? -1 : 0;
}

/* Write len bytes at the flash offset (sector aligned): erase, program, verify. */
static int flash_write(uint32_t off, const uint8_t *d, size_t len) {
    for (uint32_t a = 0; a < len; a += SECTOR)
        if (erase_sector(off + a) < 0) return -1;
    for (uint32_t a = 0; a < len; a += PAGE) {
        size_t n = len - a < PAGE ? len - a : PAGE;
        if (program_page(off + a, d + a, n) < 0) return -1;
    }
    for (uint32_t a = 0; a < len; a += PAGE) {
        size_t n = len - a < PAGE ? len - a : PAGE;
        if (read_compare(off + a, d + a, n) < 0) return -2;
    }
    return 0;
}

int flash_save_config(const char *text, size_t len) {
    /* Stored NUL-terminated (the parser reads up to the NUL), with the "#i9cfg" marker line. */
    static const char mark[] = "#i9cfg\n";
    int need_mark = strncmp(text, "#i9cfg", 6) != 0;
    size_t total = (need_mark ? sizeof(mark) - 1 : 0) + len + 1;
    if (total > FLASH_CONFIG_SIZE) return -3;
    uint8_t *buf = pc_alloc(total);
    if (!buf) return -4;
    size_t o = 0;
    if (need_mark) { memcpy(buf, mark, sizeof(mark) - 1); o = sizeof(mark) - 1; }
    memcpy(buf + o, text, len); buf[o + len] = 0;
    if (read_compare(FLASH_CONFIG_OFFSET, buf, total) == 0) {
        pc_free(buf);
        printf("flash: configuration unchanged (%lu bytes), not rewritten\n", (unsigned long)total);
        return 0;
    }
    uint32_t t0 = i9_now_ms();
    int r = flash_write(FLASH_CONFIG_OFFSET, buf, total);
    pc_free(buf);
    printf("flash: configuration %s (%lu bytes, %lu ms)\n", r ? "write FAILED" : "saved",
        (unsigned long)total, (unsigned long)(i9_now_ms() - t0));
    return r;
}

const char *flash_config_text(void) {
    const char *f = (const char *)(SPIFLASH_BASE + FLASH_CONFIG_OFFSET);
    return strncmp(f, "#i9cfg", 6) ? NULL : f;
}

int flash_writable(void) { return 1; }

#else

int flash_save_config(const char *text, size_t len) { (void)text; (void)len; return -1; }
int flash_writable(void) { return 0; }
const char *flash_config_text(void) {
#if defined(SPIFLASH_BASE) && defined(FLASH_CONFIG_OFFSET)
    const char *f = (const char *)(SPIFLASH_BASE + FLASH_CONFIG_OFFSET);
    return strncmp(f, "#i9cfg", 6) ? NULL : f;
#else
    return NULL;
#endif
}

#endif
