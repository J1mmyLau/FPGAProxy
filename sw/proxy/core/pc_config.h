/*
 * proxy-core: configuration (subset of the mihomo/Clash YAML format) and rule matching.
 *
 *   redir-port: 7892
 *   mode: rule                       # rule | direct
 *   secret: xxx                      # control API (router): Authorization: Bearer xxx
 *   fast-direct: true                # router: DIRECT TCP forwarded by NAT when the route does not
 *                                    #   depend on a sniffed name (see tcp_nat.c)
 *   proxies:
 *     - {name: hk, type: ss, server: 1.2.3.4, port: 8388, cipher: chacha20-ietf-poly1305, password: pw}
 *     - name: jp
 *       type: vmess
 *       ...
 *   proxy-groups:
 *     - {name: PROXY, type: select, proxies: [hk, jp, DIRECT]}
 *   rule-providers:                  # contents come from the rule database (pc_ruledb.h)
 *     ads: {type: http, behavior: domain, url: ...}
 *   rules:
 *     - DOMAIN-SUFFIX,cn,DIRECT
 *     - DOMAIN-KEYWORD,google,PROXY
 *     - DOMAIN,example.com,REJECT
 *     - IP-CIDR,10.0.0.0/8,DIRECT
 *     - SRC-IP-CIDR,192.168.10.50/32,DIRECT
 *     - SRC-MAC,aa:bb:cc:dd:ee:ff,DIRECT   # router: a LAN device by its MAC (also behind an access point)
 *     - DST-PORT,123,DIRECT          # also ranges: 1000-2000
 *     - NETWORK,udp,PROXY
 *     - GEOIP,CN,DIRECT              # \
 *     - GEOSITE,cn,DIRECT            #  > rule database sections geoip:cn, geosite:cn, set:ads / ip:ads
 *     - RULE-SET,ads,REJECT          # /
 *     - MATCH,PROXY
 *
 * Rules are indexed (exact domains, domain suffixes and IP-CIDR prefixes in hash tables): matching
 * costs a few probes whatever the number of rules, and the first matching rule wins as in mihomo.
 * A configuration owns all its memory (pc_config_free), so front ends can replace it at run time.
 */
#ifndef PC_CONFIG_H
#define PC_CONFIG_H

#include <stdint.h>
#include "pc_proto.h"

#define PC_MAX_OUTBOUNDS 64
#define PC_MAX_GROUPS    32
#define PC_MAX_MEMBERS   32

/* Rule targets: >= 0 outbound index, or one of these. */
#define PC_TARGET_DIRECT (-1)
#define PC_TARGET_REJECT (-2)

enum { PC_RULE_DOMAIN, PC_RULE_SUFFIX, PC_RULE_KEYWORD, PC_RULE_IPCIDR, PC_RULE_SRCIP, PC_RULE_DSTPORT,
       PC_RULE_NETWORK, PC_RULE_GEOIP, PC_RULE_GEOSITE, PC_RULE_SET, PC_RULE_MATCH, PC_RULE_SRCMAC };

typedef struct {
    uint8_t  type, plen;
    int16_t  target;        /* Outbound, group (PC_MAX_OUTBOUNDS + g), DIRECT or REJECT. */
    uint32_t a, b;          /* IP/mask, port range, network, database sections, MAC (4 + 2 bytes). */
    uint32_t str;           /* Payload in the string pool (domain, keyword, name...). */
} pc_rule_t;

/* Group types: select (also load-balance / relay: their first member until selected), or chosen
 * by health checks of the outbounds (the front end measures them, pc_group_autoselect()). */
enum { PC_GROUP_SELECT, PC_GROUP_URLTEST, PC_GROUP_FALLBACK };
#define PC_DELAY_UNTESTED 0               /* Outbound delays (ms) given to pc_group_autoselect(). */
#define PC_DELAY_DEAD     0xffff
#define PC_CHECK_URL      "http://www.gstatic.com/generate_204"

typedef struct {
    char     name[32];
    uint8_t  n, selected;
    uint8_t  kind;                     /* PC_GROUP_*. */
    uint16_t interval;                 /* url-test / fallback: s between checks (default 300), */
    uint16_t timeout;                  /* ms a check may take (5000), */
    uint16_t tolerance;                /* url-test: ms a member must be faster to replace the
                                          current one (0), */
    char     url[96];                  /* URL checked (PC_CHECK_URL). */
    int16_t  members[PC_MAX_MEMBERS];  /* Outbound / group / DIRECT / REJECT. */
} pc_group_t;

typedef struct { uint32_t h, off; int32_t rule; } pc_dslot_t;      /* Domain index slot. */
typedef struct { uint32_t net; int32_t rule; } pc_islot_t;         /* IP index slot (+ plen). */

typedef struct pc_config {
    uint16_t      redir_port;
    uint8_t       mode_direct;
    uint8_t       fast_direct;      /* Router key "fast-direct" (default true): DIRECT TCP by NAT. */
    uint8_t       thermal_limit;    /* Router key "thermal-limit": throttling from this die
                                       temperature, C (0: the firmware's default). */
    char          wan_ip[20];       /* Router keys (not mihomo): static WAN "a.b.c.d/len" ... */
    char          wan_gateway[16];
    char          wan_dns[16];
    char          ntp_server[64];   /* ... and the NTP server (VMess / SS 2022 need the time). */
    char          secret[64];       /* Control API bearer token. */
    int           n_outbounds;
    pc_outbound_t outbounds[PC_MAX_OUTBOUNDS];
    int           n_groups;
    pc_group_t    groups[PC_MAX_GROUPS];
    int           n_rules, n_skipped;      /* Skipped: rule types not supported. */
    pc_rule_t    *rules;
    char         *pool;                    /* Strings of the rules. */
    uint32_t      pool_len;
    /* Indexes. */
    pc_dslot_t   *dom_exact, *dom_suffix;
    uint32_t      exact_mask, suffix_mask; /* Table sizes - 1. */
    pc_islot_t   *ip_tab;
    uint8_t      *ip_plen;                 /* Per slot. */
    uint32_t      ip_mask;
    uint64_t      plens;                   /* Prefix lengths present (bit n: /n). */
    int32_t      *linear;                  /* Rules evaluated in order (keyword, port, database...). */
    int           n_linear;
    int           match_rule;
    int           first_domain_rule;       /* Index of the first rule that looks at the name (INT_MAX: none). */
    int           n_srcmac;                /* SRC-MAC rules (callers look the client's MAC up only then). */
    char         *text;                    /* The source text (kept for the control API). */
    uint32_t      text_len;
} pc_config_t;

/* Parse a configuration text into a new configuration; returns NULL with *err / *line set. */
pc_config_t *pc_config_load(const char *text, const char **err, int *line);
void         pc_config_free(pc_config_t *cfg);

/* A connection as seen by the rules. */
typedef struct {
    const char *domain;     /* Sniffed or DNS-mapped name, NULL if none. */
    uint32_t    dst_ip;     /* Host order. */
    uint32_t    src_ip;
    uint16_t    dst_port;
    uint8_t     udp;
    const uint8_t *src_mac; /* The client's MAC (router: LAN frames), NULL if not known. */
} pc_match_t;

/* Route a connection: outbound index (groups resolved to their selection), DIRECT or REJECT.
 * *rule (optional): index of the matching rule, -1 when none matched (DIRECT). */
int pc_route(const pc_config_t *cfg, const pc_match_t *m, int *rule);

/* Groups / names. */
int  pc_target_find(const pc_config_t *cfg, const char *name);      /* -100 if unknown. */
/* A target (outbound, group, DIRECT, REJECT) with groups resolved to their current selection. */
int  pc_target_outbound(const pc_config_t *cfg, int target);
const char *pc_target_name(const pc_config_t *cfg, int target);
int  pc_group_select(pc_config_t *cfg, const char *group, const char *member);  /* <0: no such. */

/* Health checks. delay[] (per outbound, ms; PC_DELAY_UNTESTED / PC_DELAY_DEAD) of a target: of an
 * outbound its own, of a group that of its current selection, DIRECT / REJECT untested. */
uint16_t pc_target_delay(const pc_config_t *cfg, const uint16_t *delay, int target);
/* Re-select url-test groups (the member with the lowest delay, unless the current one is alive and
 * within `tolerance` of it; nothing measured: unchanged) and fallback groups (the first member not
 * dead; DIRECT, REJECT and untested members count as alive). switched(): each change, may be NULL.
 * Returns the number of changes. */
int pc_group_autoselect(pc_config_t *cfg, const uint16_t *delay,
                        void (*switched)(const pc_config_t *cfg, int group, uint16_t delay));

/* Sniff the destination host name from the first client bytes (TLS SNI or HTTP Host).
 * Returns 1 and fills host when found, 0 when the data is not TLS/HTTP, -1 when more data is
 * needed. */
int pc_sniff_host(const uint8_t *data, size_t len, char *host, size_t host_size);

#endif
