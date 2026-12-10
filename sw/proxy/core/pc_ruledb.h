/*
 * proxy-core: rule database. Large rule sets (GEOIP country ranges, GEOSITE / rule-provider domain
 * lists) are kept outside RAM in a read-only blob built off-line (scripts/mkruledb.py); the router
 * maps it from SPI flash. Layout (little endian, 4-byte aligned):
 *
 *   header   : magic "I9RD", version 1, section count, total length
 *   sections : name[32] ("geoip:cn", "geosite:cn", "set:ads", "ip:lan"...), type, offset, count, slots
 *   type 1   : count x {start, end} IPv4 ranges (host order), sorted, disjoint: binary search
 *   type 2   : slots x {fnv1a32, string offset + 1} open-addressing table, then the strings: a kind
 *              byte ('S' domain and its subdomains, 'F' this name only) and the lower-case name
 */
#ifndef PC_RULEDB_H
#define PC_RULEDB_H

#include <stddef.h>
#include <stdint.h>

#define PC_RULEDB_MAGIC 0x44523949u          /* "I9RD" */
enum { PC_RULEDB_IPV4 = 1, PC_RULEDB_DOMAINS = 2 };

int  pc_ruledb_attach(const void *blob, size_t len);     /* 0: valid (or blob NULL: detach). */
int  pc_ruledb_sections(void);
int  pc_ruledb_section(const char *name);                /* Index, -1 if absent. */
const char *pc_ruledb_name(int sec, uint32_t *type, uint32_t *count);
int  pc_ruledb_match_ip(int sec, uint32_t ip);
int  pc_ruledb_match_domain(int sec, const char *domain); /* Lower case. */

#endif
