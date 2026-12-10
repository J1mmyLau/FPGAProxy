/* proxy-core: rule database lookups (see pc_ruledb.h). Reads the blob in place (flash-mapped on the
 * router): a few word reads per lookup, no RAM. */
#include <string.h>
#include "pc_ruledb.h"
#include "pc_crypto.h"

typedef struct { char name[32]; uint32_t type, off, count, slots; } sec_t;

static const uint8_t *db;
static uint32_t db_len, db_nsec;

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

int pc_ruledb_attach(const void *blob, size_t len) {
    const uint8_t *b = blob;
    db = NULL; db_len = db_nsec = 0;
    if (!b) return 0;
    if (len < 16 || rd32(b) != PC_RULEDB_MAGIC || rd32(b + 4) != 1) return -1;
    uint32_t n = rd32(b + 8), total = rd32(b + 12);
    if (total > len || 16 + (size_t)n * sizeof(sec_t) > total) return -1;
    for (uint32_t i = 0; i < n; i++) {
        sec_t s;
        memcpy(&s, b + 16 + i * sizeof(sec_t), sizeof(s));
        uint64_t end = s.type == PC_RULEDB_IPV4 ? (uint64_t)s.off + 8ull * s.count : (uint64_t)s.off + 8ull * s.slots;
        if (end > total || (s.type == PC_RULEDB_DOMAINS && (s.slots & (s.slots - 1)))) return -1;
    }
    db = b; db_len = total; db_nsec = n;
    return 0;
}

int pc_ruledb_sections(void) { return (int)db_nsec; }

static const uint8_t *sec_ptr(int sec) { return db + 16 + (size_t)sec * sizeof(sec_t); }

const char *pc_ruledb_name(int sec, uint32_t *type, uint32_t *count) {
    if (!db || sec < 0 || (uint32_t)sec >= db_nsec) return NULL;
    const uint8_t *s = sec_ptr(sec);
    if (type) *type = rd32(s + 32);
    if (count) *count = rd32(s + 40);
    return (const char *)s;
}

int pc_ruledb_section(const char *name) {
    for (uint32_t i = 0; db && i < db_nsec; i++)
        if (!strncmp((const char *)sec_ptr((int)i), name, 32)) return (int)i;
    return -1;
}

int pc_ruledb_match_ip(int sec, uint32_t ip) {
    if (!db || sec < 0 || (uint32_t)sec >= db_nsec) return 0;
    const uint8_t *s = sec_ptr(sec);
    if (rd32(s + 32) != PC_RULEDB_IPV4) return 0;
    const uint8_t *r = db + rd32(s + 36);
    uint32_t lo = 0, hi = rd32(s + 40);
    while (lo < hi) {                                /* Last range with start <= ip. */
        uint32_t mid = (lo + hi) / 2;
        if (rd32(r + 8 * mid) <= ip) lo = mid + 1; else hi = mid;
    }
    return lo > 0 && ip <= rd32(r + 8 * (lo - 1) + 4);
}

int pc_ruledb_match_domain(int sec, const char *domain) {
    if (!db || sec < 0 || (uint32_t)sec >= db_nsec || !domain) return 0;
    const uint8_t *s = sec_ptr(sec);
    if (rd32(s + 32) != PC_RULEDB_DOMAINS) return 0;
    uint32_t slots = rd32(s + 44), mask = slots - 1, off = rd32(s + 36);
    const uint8_t *tab = db + off, *strs = tab + 8ull * slots;
    for (const char *d = domain; d; ) {              /* The name, then each parent domain. */
        size_t n = strlen(d);
        uint32_t h = pc_fnv1a32((const uint8_t *)d, n);
        for (uint32_t i = h & mask, k = 0; k <= mask; i = (i + 1) & mask, k++) {
            uint32_t so = rd32(tab + 8 * i + 4);
            if (!so) break;
            if (rd32(tab + 8 * i) != h) continue;
            const uint8_t *e = strs + so - 1;
            if (!memcmp(e + 1, d, n) && !e[1 + n] && (e[0] == 'S' || d == domain)) return 1;
        }
        d = strchr(d, '.');
        if (d) d++;
    }
    return 0;
}
