/*
 * proxy-core: minimal YAML subset parser for mihomo/Clash style configurations, indexed rule
 * matching and TLS-SNI / HTTP-Host sniffing. Portable C99; all memory through pc_alloc.
 */
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <limits.h>
#include "pc_config.h"
#include "pc_crypto.h"
#include "pc_ruledb.h"

/* Helpers -------------------------------------------------------------------------------------- */

static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = 0;
    return s;
}

/* Strip a trailing " # comment" (outside quotes) and surrounding quotes. */
static char *scalar(char *s) {
    int q = 0;
    for (char *p = s; *p; p++) {
        if (*p == '"' || *p == '\'') q = !q;
        else if (!q && *p == '#' && (p == s || p[-1] == ' ')) { *p = 0; break; }
    }
    s = trim(s);
    size_t n = strlen(s);
    if (n >= 2 && ((s[0] == '"' && s[n-1] == '"') || (s[0] == '\'' && s[n-1] == '\''))) {
        s[n-1] = 0; s++;
    }
    return s;
}

static void lower(char *s) { for (; *s; s++) *s = (char)tolower((unsigned char)*s); }

static int parse_ipv4(const char *s, uint32_t *ip) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned o = 0; int digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 3) { o = o * 10 + (unsigned)(*s++ - '0'); digits++; }
        if (!digits || o > 255) return -1;
        v = (v << 8) | o;
        if (i < 3 && *s++ != '.') return -1;
    }
    if (*s) return -1;
    *ip = v;
    return 0;
}

static int parse_cidr(char *s, uint32_t *net, uint8_t *plen) {
    char *slash = strchr(s, '/');
    int p = slash ? atoi(slash + 1) : 32;
    if (slash) *slash = 0;
    if (parse_ipv4(s, net) || p < 0 || p > 32) return -1;
    *plen = (uint8_t)p;
    *net &= p ? ~0u << (32 - p) : 0;
    return 0;
}

static int ncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int d = tolower((unsigned char)a[i]) - tolower((unsigned char)b[i]);
        if (d || !a[i]) return d;
    }
    return 0;
}

static void copy(char *dst, const char *src, size_t n) { strncpy(dst, src, n - 1); dst[n - 1] = 0; }

/* Growable arrays on pc_alloc (no realloc there). */
static int grow(void **p, uint32_t *cap, uint32_t need, size_t elem) {
    if (need <= *cap) return 0;
    uint32_t nc = *cap ? *cap : 64;
    while (nc < need) nc *= 2;
    void *n = pc_alloc((size_t)nc * elem);
    if (!n) return -1;
    if (*p) { memcpy(n, *p, (size_t)*cap * elem); pc_free(*p); }
    *p = n; *cap = nc;
    return 0;
}

/* Parse state ---------------------------------------------------------------------------------- */

typedef struct { char key[32]; char val[160]; } kv_t;
#define MAX_KV 48

typedef struct {
    pc_config_t *cfg;
    uint32_t rules_cap, pool_cap;
    /* Names resolved once everything is parsed (groups and rules may refer forward). */
    uint32_t *rule_target;                 /* Pool offsets of the rule targets. */
    uint32_t rt_cap;
    uint32_t member_name[PC_MAX_GROUPS][PC_MAX_MEMBERS];
    uint32_t dialer_name[PC_MAX_OUTBOUNDS];        /* 0: none. */
    /* rule-providers: name -> behavior. */
    char providers[32][32];
    uint8_t provider_ip[32];
    int n_providers;
} pstate_t;

static uint32_t pool_add(pstate_t *ps, const char *s) {
    pc_config_t *c = ps->cfg;
    uint32_t n = (uint32_t)strlen(s) + 1;
    if (grow((void **)&c->pool, &ps->pool_cap, c->pool_len + n, 1) < 0) return UINT32_MAX;
    memcpy(c->pool + c->pool_len, s, n);
    c->pool_len += n;
    return c->pool_len - n;
}

/* Flow mapping "{a: 1, b: "x,y", c: {d: 2}, e: [f, g]}" -> kv list; nested maps are flattened and
 * lists give one entry per element (same key). */
static int parse_flow(char *s, kv_t *kv, int n, int max);

static int flow_item(char *it, kv_t *kv, int n, int max) {
    char *colon = NULL;
    int q = 0;
    for (char *p = it; *p; p++) {
        if (*p == '"' || *p == '\'') q = !q;
        else if (!q && *p == ':' && (p[1] == ' ' || !p[1])) { colon = p; break; }
    }
    if (!colon) return n;
    *colon = 0;
    char *key = trim(it), *val = trim(colon + 1);
    if (*val == '{') return parse_flow(val, kv, n, max);
    if (*val == '[') {
        char *e = strrchr(val, ']');
        if (e) *e = 0;
        for (char *p = strtok(val + 1, ","); p && n < max; p = strtok(NULL, ",")) {
            copy(kv[n].key, key, sizeof(kv[n].key)); copy(kv[n].val, scalar(p), sizeof(kv[n].val)); n++;
        }
        return n;
    }
    if (n < max) { copy(kv[n].key, key, sizeof(kv[n].key)); copy(kv[n].val, scalar(val), sizeof(kv[n].val)); n++; }
    return n;
}

static int parse_flow(char *s, kv_t *kv, int n, int max) {
    s = trim(s);
    if (*s == '{') s++;
    size_t l = strlen(s);
    if (l && s[l - 1] == '}') s[l - 1] = 0;
    int depth = 0, q = 0;
    char *start = s;
    for (char *p = s; ; p++) {
        if (*p == '"' || *p == '\'') q = !q;
        else if (!q && (*p == '{' || *p == '[')) depth++;
        else if (!q && (*p == '}' || *p == ']')) depth--;
        if (!*p || (!q && !depth && *p == ',')) {
            char end = *p; *p = 0;
            n = flow_item(start, kv, n, max);
            if (!end) break;
            start = p + 1;
        }
    }
    return n;
}

/* Outbounds / groups ----------------------------------------------------------------------------- */

static int finish_outbound(pstate_t *ps, kv_t *kv, int n, const char **err) {
    pc_config_t *cfg = ps->cfg;
    pc_outbound_t *ob;
    const char *type = NULL;
    if (cfg->n_outbounds >= PC_MAX_OUTBOUNDS) { *err = "too many proxies"; return -1; }
    for (int i = 0; i < n; i++) if (!strcmp(kv[i].key, "type")) type = kv[i].val;
    if (!type) { *err = "proxy without type"; return -1; }
    ob = &cfg->outbounds[cfg->n_outbounds];
    memset(ob, 0, sizeof(*ob));
    ob->proto = pc_proto_find(type);
    if (!ob->proto) { *err = "unsupported proxy type (not compiled in?)"; return -1; }
    cfg->n_outbounds++;                          /* Counted now: freed with the config on error. */
    for (int i = 0; i < n; i++) {
        if (!strcmp(kv[i].key, "name"))        copy(ob->name, kv[i].val, sizeof(ob->name));
        else if (!strcmp(kv[i].key, "server")) copy(ob->server, kv[i].val, sizeof(ob->server));
        else if (!strcmp(kv[i].key, "port"))   ob->port = (uint16_t)atoi(kv[i].val);
        else if (!strcmp(kv[i].key, "udp"))    ob->udp = !strcmp(kv[i].val, "true");
        else if (!strcmp(kv[i].key, "dialer-proxy") || !strcmp(kv[i].key, "underlying-proxy")) {
            if (kv[i].val[0]) ps->dialer_name[cfg->n_outbounds - 1] = pool_add(ps, kv[i].val);
        }
        else if (strcmp(kv[i].key, "type") && ob->proto->configure(ob, kv[i].key, kv[i].val, err) < 0)
            return -1;
    }
    if (!ob->name[0] || !ob->server[0] || !ob->port) { *err = "proxy needs name/server/port"; return -1; }
    if (ob->proto->configure(ob, NULL, NULL, err) < 0) return -1;
    return 0;
}

static int clampi(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

static int finish_group(pstate_t *ps, kv_t *kv, int n, const char **err) {
    pc_config_t *cfg = ps->cfg;
    if (cfg->n_groups >= PC_MAX_GROUPS) { *err = "too many proxy groups"; return -1; }
    int g = cfg->n_groups;
    pc_group_t *gr = &cfg->groups[g];
    memset(gr, 0, sizeof(*gr));
    for (int i = 0; i < n; i++) {
        if (!strcmp(kv[i].key, "name")) copy(gr->name, kv[i].val, sizeof(gr->name));
        else if (!strcmp(kv[i].key, "proxies") && kv[i].val[0]) {
            if (gr->n >= PC_MAX_MEMBERS) { *err = "too many members in a proxy group"; return -1; }
            ps->member_name[g][gr->n++] = pool_add(ps, kv[i].val);
        }
        else if (!strcmp(kv[i].key, "type")) {
            if (!strcmp(kv[i].val, "url-test")) gr->kind = PC_GROUP_URLTEST;
            else if (!strcmp(kv[i].val, "fallback")) gr->kind = PC_GROUP_FALLBACK;
            /* (select; load-balance / relay behave as select: first member.) */
        }
        else if (!strcmp(kv[i].key, "url")) copy(gr->url, kv[i].val, sizeof(gr->url));
        else if (!strcmp(kv[i].key, "interval")) gr->interval = (uint16_t)clampi(atoi(kv[i].val), 10, 65535);
        else if (!strcmp(kv[i].key, "timeout")) gr->timeout = (uint16_t)clampi(atoi(kv[i].val), 100, 60000);
        else if (!strcmp(kv[i].key, "tolerance")) gr->tolerance = (uint16_t)clampi(atoi(kv[i].val), 0, 60000);
    }
    if (!gr->name[0] || !gr->n) { *err = "proxy group needs a name and proxies"; return -1; }
    if (!gr->url[0]) copy(gr->url, PC_CHECK_URL, sizeof(gr->url));
    if (!gr->interval) gr->interval = 300;
    if (!gr->timeout) gr->timeout = 5000;
    cfg->n_groups++;
    return 0;
}

int pc_target_find(const pc_config_t *cfg, const char *name) {
    if (!strcmp(name, "DIRECT")) return PC_TARGET_DIRECT;
    if (!strcmp(name, "REJECT") || !strcmp(name, "REJECT-DROP")) return PC_TARGET_REJECT;
    for (int i = 0; i < cfg->n_outbounds; i++) if (!strcmp(cfg->outbounds[i].name, name)) return i;
    for (int g = 0; g < cfg->n_groups; g++) if (!strcmp(cfg->groups[g].name, name)) return PC_MAX_OUTBOUNDS + g;
    return -100;
}

const char *pc_target_name(const pc_config_t *cfg, int t) {
    if (t == PC_TARGET_DIRECT) return "DIRECT";
    if (t == PC_TARGET_REJECT) return "REJECT";
    if (t >= 0 && t < cfg->n_outbounds) return cfg->outbounds[t].name;
    if (t >= PC_MAX_OUTBOUNDS && t < PC_MAX_OUTBOUNDS + cfg->n_groups) return cfg->groups[t - PC_MAX_OUTBOUNDS].name;
    return "?";
}

int pc_group_select(pc_config_t *cfg, const char *group, const char *member) {
    int t = pc_target_find(cfg, group);
    if (t < PC_MAX_OUTBOUNDS) return -1;
    pc_group_t *g = &cfg->groups[t - PC_MAX_OUTBOUNDS];
    for (int i = 0; i < g->n; i++)
        if (!strcmp(pc_target_name(cfg, g->members[i]), member)) { g->selected = (uint8_t)i; return 0; }
    return -2;
}

uint16_t pc_target_delay(const pc_config_t *cfg, const uint16_t *delay, int t) {
    for (int depth = 0; t >= PC_MAX_OUTBOUNDS && depth < 8; depth++) {
        const pc_group_t *g = &cfg->groups[t - PC_MAX_OUTBOUNDS];
        t = g->members[g->selected];
    }
    return t >= 0 && t < cfg->n_outbounds ? delay[t] : PC_DELAY_UNTESTED;
}

int pc_group_autoselect(pc_config_t *cfg, const uint16_t *delay,
                        void (*switched)(const pc_config_t *cfg, int group, uint16_t delay)) {
    int changes = 0;
    for (int pass = 0; pass < 2; pass++)          /* (A group may follow one listed after it.) */
        for (int k = 0; k < cfg->n_groups; k++) {
            pc_group_t *g = &cfg->groups[k];
            int pick = -1;
            uint16_t best = PC_DELAY_DEAD;
            if (g->kind == PC_GROUP_URLTEST) {
                for (int i = 0; i < g->n; i++) {
                    uint16_t d = pc_target_delay(cfg, delay, g->members[i]);
                    if (d != PC_DELAY_UNTESTED && d < best) { best = d; pick = i; }
                }
                uint16_t now = pc_target_delay(cfg, delay, g->members[g->selected]);
                if (pick < 0 || (now != PC_DELAY_UNTESTED && now != PC_DELAY_DEAD &&
                                 (uint32_t)now <= (uint32_t)best + g->tolerance)) continue;
            } else if (g->kind == PC_GROUP_FALLBACK) {
                for (int i = 0; i < g->n && pick < 0; i++)
                    if ((best = pc_target_delay(cfg, delay, g->members[i])) != PC_DELAY_DEAD) pick = i;
                if (pick < 0) continue;                 /* All dead: unchanged. */
            } else continue;
            if (pick == g->selected) continue;
            g->selected = (uint8_t)pick;
            changes++;
            if (switched) switched(cfg, k, best);
        }
    return changes;
}

/* Rules ---------------------------------------------------------------------------------------- */

/* aa:bb:cc:dd:ee:ff (or with '-'): 0 when good. */
static int parse_mac(const char *s, uint8_t m[6]) {
    for (int i = 0; i < 6; i++) {
        int v = 0;
        for (int k = 0; k < 2; k++, s++) {
            char c = *s;
            int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
                    c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0) return -1;
            v = v << 4 | d;
        }
        m[i] = (uint8_t)v;
        if (i < 5 && *s != ':' && *s != '-') return -1;
        if (i < 5) s++;
    }
    return *s ? -1 : 0;
}

static int add_rule(pstate_t *ps, char *s, const char **err) {
    pc_config_t *cfg = ps->cfg;
    char *f[5] = {0}; int nf = 0;
    for (char *p = strtok(s, ","); p && nf < 5; p = strtok(NULL, ",")) f[nf++] = trim(p);
    if (nf < 2) { *err = "bad rule"; return -1; }
    pc_rule_t r;
    memset(&r, 0, sizeof(r));
    const char *target;
    if (!strcmp(f[0], "MATCH") || !strcmp(f[0], "FINAL")) { r.type = PC_RULE_MATCH; target = f[1]; }
    else {
        if (nf < 3) { *err = "bad rule"; return -1; }
        target = f[2];
        char *v = f[1];
        if (!strcmp(f[0], "DOMAIN"))              { r.type = PC_RULE_DOMAIN;  lower(v); }
        else if (!strcmp(f[0], "DOMAIN-SUFFIX"))  { r.type = PC_RULE_SUFFIX;  lower(v); if (*v == '.') v++; }
        else if (!strcmp(f[0], "DOMAIN-KEYWORD")) { r.type = PC_RULE_KEYWORD; lower(v); }
        else if (!strcmp(f[0], "IP-CIDR") || !strcmp(f[0], "SRC-IP-CIDR")) {
            r.type = f[0][0] == 'S' ? PC_RULE_SRCIP : PC_RULE_IPCIDR;
            if (parse_cidr(v, &r.a, &r.plen)) { *err = "bad IP-CIDR"; return -1; }
        } else if (!strcmp(f[0], "SRC-MAC")) {
            uint8_t m[6];
            if (parse_mac(v, m)) { *err = "bad SRC-MAC (aa:bb:cc:dd:ee:ff)"; return -1; }
            r.type = PC_RULE_SRCMAC; lower(v);
            r.a = (uint32_t)m[0] << 24 | (uint32_t)m[1] << 16 | (uint32_t)m[2] << 8 | m[3];
            r.b = (uint32_t)m[4] << 8 | m[5];
        } else if (!strcmp(f[0], "DST-PORT")) {
            char *dash = strchr(v, '-');
            r.type = PC_RULE_DSTPORT;
            r.a = (uint32_t)atoi(v); r.b = dash ? (uint32_t)atoi(dash + 1) : r.a;
        } else if (!strcmp(f[0], "NETWORK")) {
            r.type = PC_RULE_NETWORK; lower(v);
            r.a = !strcmp(v, "udp");
        } else if (!strcmp(f[0], "GEOIP") || !strcmp(f[0], "GEOSITE") || !strcmp(f[0], "RULE-SET")) {
            char name[48];
            lower(v);
            if (f[0][3] == 'I') { r.type = PC_RULE_GEOIP; strcpy(name, "geoip:"); }
            else if (f[0][3] == 'S') { r.type = PC_RULE_GEOSITE; strcpy(name, "geosite:"); }
            else { r.type = PC_RULE_SET; strcpy(name, "set:"); }
            strncat(name, v, sizeof(name) - 12);
            r.a = (uint32_t)pc_ruledb_section(name);
            if (r.type == PC_RULE_SET) { name[0] = 'i'; name[1] = 'p'; memmove(name + 2, name + 3, strlen(name + 3) + 1);
                                         r.b = (uint32_t)pc_ruledb_section(name); }   /* "ip:<name>" */
            else r.b = UINT32_MAX;
            if (r.a == UINT32_MAX && r.b == UINT32_MAX) cfg->n_skipped++;      /* Not in the database. */
        } else { cfg->n_skipped++; return 0; }   /* IP-CIDR6, PROCESS-NAME, AND/OR...: skipped. */
        r.str = pool_add(ps, v);
    }
    if (grow((void **)&cfg->rules, &ps->rules_cap, (uint32_t)cfg->n_rules + 1, sizeof(pc_rule_t)) < 0 ||
        grow((void **)&ps->rule_target, &ps->rt_cap, (uint32_t)cfg->n_rules + 1, 4) < 0) { *err = "out of memory"; return -1; }
    ps->rule_target[cfg->n_rules] = pool_add(ps, target);
    cfg->rules[cfg->n_rules++] = r;
    return 0;
}

/* Index tables (open addressing). */
static uint32_t dom_hash(const char *s) { return pc_fnv1a32((const uint8_t *)s, strlen(s)); }

static void dom_insert(const pc_config_t *c, pc_dslot_t *t, uint32_t mask, const char *s, uint32_t off, int rule) {
    uint32_t h = dom_hash(s);
    for (uint32_t i = h & mask; ; i = (i + 1) & mask) {
        if (t[i].rule < 0) { t[i].h = h; t[i].off = off; t[i].rule = rule; return; }
        if (t[i].h == h && !strcmp(c->pool + t[i].off, s)) return;      /* First rule wins. */
    }
}

static int dom_lookup(const pc_config_t *c, const pc_dslot_t *t, uint32_t mask, const char *s) {
    uint32_t h = dom_hash(s);
    for (uint32_t i = h & mask; t[i].rule >= 0; i = (i + 1) & mask)
        if (t[i].h == h && !strcmp(c->pool + t[i].off, s)) return t[i].rule;
    return INT_MAX;
}

static uint32_t ip_hash(uint32_t net, uint8_t plen) { return (net ^ (net >> 15) ^ plen * 0x9e3779b1u) * 0x2c1b3c6du; }

static void ip_insert(pc_config_t *c, uint32_t net, uint8_t plen, int rule) {
    for (uint32_t i = ip_hash(net, plen) & c->ip_mask; ; i = (i + 1) & c->ip_mask) {
        if (c->ip_tab[i].rule < 0) { c->ip_tab[i].net = net; c->ip_plen[i] = plen; c->ip_tab[i].rule = rule; return; }
        if (c->ip_tab[i].net == net && c->ip_plen[i] == plen) return;
    }
}

static int ip_lookup(const pc_config_t *c, uint32_t net, uint8_t plen) {
    for (uint32_t i = ip_hash(net, plen) & c->ip_mask; c->ip_tab[i].rule >= 0; i = (i + 1) & c->ip_mask)
        if (c->ip_tab[i].net == net && c->ip_plen[i] == plen) return c->ip_tab[i].rule;
    return INT_MAX;
}

static uint32_t pow2_at_least(uint32_t n) { uint32_t p = 16; while (p < n) p *= 2; return p; }

static int build_indexes(pc_config_t *c) {
    uint32_t ne = 0, ns = 0, ni = 0, nl = 0;
    c->match_rule = INT_MAX;
    c->first_domain_rule = INT_MAX;
    c->n_srcmac = 0;
    for (int i = 0; i < c->n_rules; i++) {
        uint8_t t = c->rules[i].type;
        if (c->first_domain_rule == INT_MAX && (t == PC_RULE_DOMAIN || t == PC_RULE_SUFFIX ||
            t == PC_RULE_KEYWORD || t == PC_RULE_GEOSITE || (t == PC_RULE_SET && c->rules[i].a != UINT32_MAX)))
            c->first_domain_rule = i;
        if (t == PC_RULE_DOMAIN) ne++;
        else if (t == PC_RULE_SUFFIX) ns++;
        else if (t == PC_RULE_IPCIDR) ni++;
        else if (t == PC_RULE_MATCH) { if (c->match_rule == INT_MAX) c->match_rule = i; }
        else nl++;
        if (t == PC_RULE_SRCMAC) c->n_srcmac++;
    }
    uint32_t es = pow2_at_least(2 * ne), ss = pow2_at_least(2 * ns), is = pow2_at_least(2 * ni);
    c->exact_mask = es - 1; c->suffix_mask = ss - 1; c->ip_mask = is - 1;
    c->dom_exact = pc_alloc(es * sizeof(pc_dslot_t));
    c->dom_suffix = pc_alloc(ss * sizeof(pc_dslot_t));
    c->ip_tab = pc_alloc(is * sizeof(pc_islot_t));
    c->ip_plen = pc_alloc(is);
    c->linear = pc_alloc((nl + 1) * sizeof(int32_t));
    if (!c->dom_exact || !c->dom_suffix || !c->ip_tab || !c->ip_plen || !c->linear) return -1;
    for (uint32_t i = 0; i < es; i++) c->dom_exact[i].rule = -1;
    for (uint32_t i = 0; i < ss; i++) c->dom_suffix[i].rule = -1;
    for (uint32_t i = 0; i < is; i++) c->ip_tab[i].rule = -1;
    for (int i = 0; i < c->n_rules; i++) {
        pc_rule_t *r = &c->rules[i];
        if (r->type == PC_RULE_DOMAIN) dom_insert(c, c->dom_exact, c->exact_mask, c->pool + r->str, r->str, i);
        else if (r->type == PC_RULE_SUFFIX) dom_insert(c, c->dom_suffix, c->suffix_mask, c->pool + r->str, r->str, i);
        else if (r->type == PC_RULE_IPCIDR) { ip_insert(c, r->a, r->plen, i); c->plens |= 1ull << r->plen; }
        else if (r->type != PC_RULE_MATCH) c->linear[c->n_linear++] = i;
    }
    return 0;
}

/* Parser --------------------------------------------------------------------------------------- */

void pc_config_free(pc_config_t *c) {
    if (!c) return;
    for (int i = 0; i < c->n_outbounds; i++) pc_free(c->outbounds[i].cfg);
    pc_free(c->rules); pc_free(c->pool); pc_free(c->dom_exact); pc_free(c->dom_suffix);
    pc_free(c->ip_tab); pc_free(c->ip_plen); pc_free(c->linear); pc_free(c->text);
    pc_free(c);
}

/* Whether a target can resolve to a chained outbound (one with a dialer-proxy). */
static int reaches_chained(const pc_config_t *c, int t, int depth) {
    if (t < 0 || depth > 8) return 0;
    if (t < PC_MAX_OUTBOUNDS) return c->outbounds[t].dialer != 0;
    const pc_group_t *g = &c->groups[t - PC_MAX_OUTBOUNDS];
    for (int i = 0; i < g->n; i++) if (reaches_chained(c, g->members[i], depth + 1)) return 1;
    return 0;
}

static int resolve_names(pstate_t *ps, const char **err) {
    pc_config_t *c = ps->cfg;
    for (int g = 0; g < c->n_groups; g++)
        for (int m = 0; m < c->groups[g].n; m++) {
            int t = pc_target_find(c, c->pool + ps->member_name[g][m]);
            if (t == -100) { *err = "proxy group member is not a proxy, group, DIRECT or REJECT"; return -1; }
            c->groups[g].members[m] = (int16_t)t;
        }
    for (int i = 0; i < c->n_outbounds; i++) {
        if (!ps->dialer_name[i]) continue;
        int t = pc_target_find(c, c->pool + ps->dialer_name[i]);
        if (t < 0) { *err = "dialer-proxy is not a proxy or group"; return -1; }
        c->outbounds[i].dialer = (int16_t)(t + 1);
    }
    for (int i = 0; i < c->n_outbounds; i++)       /* (Also rules out loops.) */
        if (c->outbounds[i].dialer && reaches_chained(c, c->outbounds[i].dialer - 1, 0)) {
            *err = "dialer-proxy can reach a proxy with a dialer-proxy itself (one level only)"; return -1;
        }
    for (int i = 0; i < c->n_rules; i++) {
        int t = pc_target_find(c, c->pool + ps->rule_target[i]);
        if (t == -100) { *err = "rule target is not a proxy, group, DIRECT or REJECT"; return -1; }
        c->rules[i].target = (int16_t)t;
    }
    return 0;
}

pc_config_t *pc_config_load(const char *text, const char **err, int *line) {
    enum { TOP, PROXIES, GROUPS, PROVIDERS, RULES, OTHER } sect = TOP;
    static char buf[1024];
    static kv_t kv[MAX_KV];
    int nkv = 0, in_block = 0, block_indent = 0, list_key = 0;
    pstate_t ps;
    memset(&ps, 0, sizeof(ps));
    pc_config_t *cfg = ps.cfg = pc_alloc(sizeof(*cfg));
    *line = 0; *err = NULL;
    if (!cfg) { *err = "out of memory"; return NULL; }
    memset(cfg, 0, sizeof(*cfg));
    cfg->redir_port = 7892;
    cfg->fast_direct = 1;
    size_t tl = strlen(text);
    cfg->text = pc_alloc(tl + 1);
    if (!cfg->text) { *err = "out of memory"; goto fail; }
    memcpy(cfg->text, text, tl + 1);
    cfg->text_len = (uint32_t)tl;
    pool_add(&ps, "");                          /* Offset 0: empty string. */

    while (*text) {
        const char *nl = strchr(text, '\n');
        size_t len = nl ? (size_t)(nl - text) : strlen(text);
        if (len >= sizeof(buf)) len = sizeof(buf) - 1;
        memcpy(buf, text, len); buf[len] = 0;
        text = nl ? nl + 1 : text + strlen(text);
        (*line)++;
        int indent = 0;
        while (buf[indent] == ' ') indent++;
        char *s = trim(buf);
        if (!*s || *s == '#') continue;

        /* End of a block-style item (proxy / group). */
        if (in_block && (indent < block_indent || (indent == block_indent - 2 && *s == '-') || indent == 0)) {
            if ((sect == PROXIES ? finish_outbound(&ps, kv, nkv, err) : finish_group(&ps, kv, nkv, err)) < 0) goto fail;
            in_block = 0; nkv = 0;
        }
        if (indent == 0) {
            char *colon = strchr(s, ':');
            if (!colon) { *err = "syntax error"; goto fail; }
            *colon = 0;
            char *val = scalar(colon + 1);
            list_key = 0;
            if (!strcmp(s, "proxies")) sect = PROXIES;
            else if (!strcmp(s, "proxy-groups")) sect = GROUPS;
            else if (!strcmp(s, "rule-providers")) sect = PROVIDERS;
            else if (!strcmp(s, "rules")) sect = RULES;
            else {
                sect = OTHER;
                if (!strcmp(s, "redir-port")) cfg->redir_port = (uint16_t)atoi(val);
                else if (!strcmp(s, "mode"))        cfg->mode_direct = !strcmp(val, "direct");
                else if (!strcmp(s, "fast-direct")) cfg->fast_direct = strcmp(val, "false") != 0;
                else if (!strcmp(s, "secret"))      copy(cfg->secret, val, sizeof(cfg->secret));
                else if (!strcmp(s, "thermal-limit")) {
                    int l = atoi(val);
                    if (l < 50 || l > 100) { *err = "thermal-limit: 50..100 (C)"; goto fail; }
                    cfg->thermal_limit = (uint8_t)l;
                }
                else if (!strcmp(s, "wan-ip"))      copy(cfg->wan_ip, val, sizeof(cfg->wan_ip));
                else if (!strcmp(s, "wan-gateway")) copy(cfg->wan_gateway, val, sizeof(cfg->wan_gateway));
                else if (!strcmp(s, "wan-dns"))     copy(cfg->wan_dns, val, sizeof(cfg->wan_dns));
                else if (!strcmp(s, "ntp-server"))  copy(cfg->ntp_server, val, sizeof(cfg->ntp_server));
            }
            continue;
        }
        if (sect == PROXIES || sect == GROUPS) {
            if (*s == '-' && (!in_block || indent == block_indent - 2)) {
                s = trim(s + 1);
                if (*s == '{') {
                    nkv = parse_flow(s, kv, 0, MAX_KV);
                    if ((sect == PROXIES ? finish_outbound(&ps, kv, nkv, err) : finish_group(&ps, kv, nkv, err)) < 0) goto fail;
                    nkv = 0;
                    continue;
                }
                in_block = 1; nkv = 0; list_key = 0;
                block_indent = indent + 2;
            }
            if (!in_block) continue;
            if (*s == '-' && list_key && nkv < MAX_KV) {          /* "proxies:" block list item. */
                strcpy(kv[nkv].key, "proxies");
                copy(kv[nkv].val, scalar(s + 1), sizeof(kv[nkv].val));
                nkv++;
                continue;
            }
            /* key: value (nested maps flattened, flow values expanded). */
            char *colon = strchr(s, ':');
            if (colon) {
                char *val = trim(colon + 1);
                list_key = !*val && !strncmp(s, "proxies", 7);
                if (*val == '{' || *val == '[') nkv = flow_item(s, kv, nkv, MAX_KV);
                else if (nkv < MAX_KV) {
                    *colon = 0;
                    copy(kv[nkv].key, trim(s), sizeof(kv[nkv].key));
                    copy(kv[nkv].val, scalar(colon + 1), sizeof(kv[nkv].val));
                    nkv++;
                }
            }
        } else if (sect == PROVIDERS) {
            /* "name:" at the first indentation level; the database supplies the contents. */
            char *colon = strchr(s, ':');
            if (colon && indent <= 4 && *s != '-' && ps.n_providers < 32 &&
                (!strncmp(trim(colon + 1), "{", 1) || !*trim(colon + 1))) {
                *colon = 0;
                copy(ps.providers[ps.n_providers++], trim(s), 32);
            }
        } else if (sect == RULES && *s == '-') {
            if (add_rule(&ps, scalar(s + 1), err) < 0) goto fail;
        }
    }
    if (in_block && (sect == PROXIES ? finish_outbound(&ps, kv, nkv, err) : finish_group(&ps, kv, nkv, err)) < 0) goto fail;
    if (resolve_names(&ps, err) < 0) goto fail;
    if (build_indexes(cfg) < 0) { *err = "out of memory"; goto fail; }
    pc_free(ps.rule_target);
    return cfg;
fail:
    pc_free(ps.rule_target);
    pc_config_free(cfg);
    return NULL;
}

/* Routing -------------------------------------------------------------------------------------- */

static int resolve_group(const pc_config_t *cfg, int t) {
    for (int depth = 0; t >= PC_MAX_OUTBOUNDS && depth < 8; depth++) {
        const pc_group_t *g = &cfg->groups[t - PC_MAX_OUTBOUNDS];
        t = g->members[g->selected < g->n ? g->selected : 0];
    }
    return t >= PC_MAX_OUTBOUNDS ? PC_TARGET_REJECT : t;
}

int pc_target_outbound(const pc_config_t *cfg, int target) { return resolve_group(cfg, target); }

int pc_route(const pc_config_t *cfg, const pc_match_t *m, int *rule) {
    char d[256];
    int best = INT_MAX;
    if (rule) *rule = -1;
    if (cfg->mode_direct) return PC_TARGET_DIRECT;
    d[0] = 0;
    if (m->domain) { copy(d, m->domain, sizeof(d)); lower(d); }
    if (d[0]) {
        int r = dom_lookup(cfg, cfg->dom_exact, cfg->exact_mask, d);
        if (r < best) best = r;
        for (const char *p = d; p; ) {               /* The name and each parent domain. */
            r = dom_lookup(cfg, cfg->dom_suffix, cfg->suffix_mask, p);
            if (r < best) best = r;
            p = strchr(p, '.');
            if (p) p++;
        }
    }
    for (int plen = 0; plen <= 32; plen++)
        if (cfg->plens & (1ull << plen)) {
            int r = ip_lookup(cfg, plen ? m->dst_ip & (~0u << (32 - plen)) : 0, (uint8_t)plen);
            if (r < best) best = r;
        }
    if (cfg->match_rule < best) best = cfg->match_rule;
    for (int k = 0; k < cfg->n_linear && cfg->linear[k] < best; k++) {
        const pc_rule_t *r = &cfg->rules[cfg->linear[k]];
        int hit = 0;
        switch (r->type) {
        case PC_RULE_KEYWORD: hit = d[0] && strstr(d, cfg->pool + r->str); break;
        case PC_RULE_SRCIP:   hit = (m->src_ip & (r->plen ? ~0u << (32 - r->plen) : 0)) == r->a; break;
        case PC_RULE_SRCMAC:  hit = m->src_mac && r->a == ((uint32_t)m->src_mac[0] << 24 | (uint32_t)m->src_mac[1] << 16 |
                                    (uint32_t)m->src_mac[2] << 8 | m->src_mac[3]) &&
                                    r->b == ((uint32_t)m->src_mac[4] << 8 | m->src_mac[5]); break;
        case PC_RULE_DSTPORT: hit = m->dst_port >= r->a && m->dst_port <= r->b; break;
        case PC_RULE_NETWORK: hit = m->udp == r->a; break;
        case PC_RULE_GEOIP:   hit = pc_ruledb_match_ip((int)r->a, m->dst_ip); break;
        case PC_RULE_GEOSITE: hit = d[0] && pc_ruledb_match_domain((int)r->a, d); break;
        case PC_RULE_SET:     hit = (d[0] && pc_ruledb_match_domain((int)r->a, d)) ||
                                    pc_ruledb_match_ip((int)r->b, m->dst_ip); break;
        }
        if (hit) { best = cfg->linear[k]; break; }
    }
    if (best == INT_MAX) return PC_TARGET_DIRECT;
    if (rule) *rule = best;
    return resolve_group(cfg, cfg->rules[best].target);
}

/* Sniffing ------------------------------------------------------------------------------------- */

static int sniff_tls(const uint8_t *p, size_t len, char *host, size_t hs) {
    /* TLS record: 0x16 0x03 xx len16 | handshake: 0x01 len24 | ver(2) random(32) sid ... */
    if (len < 5) return -1;
    if (p[0] != 0x16 || p[1] != 0x03) return 0;
    size_t rec = (size_t)p[3] << 8 | p[4];
    if (len < 5 + rec) return len < 5 + 2048 ? -1 : 0;
    const uint8_t *h = p + 5, *end = p + 5 + rec;
    if (h + 4 > end || h[0] != 0x01) return 0;
    h += 4 + 2 + 32;
    if (h + 1 > end) return 0;
    h += 1 + h[0];                                     /* session id */
    if (h + 2 > end) return 0;
    h += 2 + ((size_t)h[0] << 8 | h[1]);               /* cipher suites */
    if (h + 1 > end) return 0;
    h += 1 + h[0];                                     /* compression */
    if (h + 2 > end) return 0;
    const uint8_t *ext_end = h + 2 + ((size_t)h[0] << 8 | h[1]);
    h += 2;
    if (ext_end > end) ext_end = end;
    while (h + 4 <= ext_end) {
        unsigned type = (unsigned)h[0] << 8 | h[1];
        size_t elen = (size_t)h[2] << 8 | h[3];
        const uint8_t *e = h + 4;
        if (e + elen > ext_end) return 0;
        if (type == 0 && elen >= 5 && e[2] == 0) {      /* server_name, host_name */
            size_t nl = (size_t)e[3] << 8 | e[4];
            if (nl == 0 || nl >= hs || e + 5 + nl > e + elen) return 0;
            memcpy(host, e + 5, nl); host[nl] = 0;
            return 1;
        }
        h = e + elen;
    }
    return 0;
}

static int sniff_http(const uint8_t *p, size_t len, char *host, size_t hs) {
    static const char *methods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};
    int is_http = 0;
    for (unsigned i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t ml = strlen(methods[i]);
        if (len >= ml ? !memcmp(p, methods[i], ml) : !memcmp(p, methods[i], len)) { is_http = len >= ml; if (len < ml) return -1; }
    }
    if (!is_http) return 0;
    for (size_t i = 0; i + 6 < len; i++) {
        if ((p[i] == '\n') && (p[i+1] == 'H' || p[i+1] == 'h') && !ncasecmp((const char *)p + i + 1, "host:", 5)) {
            size_t j = i + 6, k = 0;
            while (j < len && p[j] == ' ') j++;
            while (j < len && p[j] != '\r' && p[j] != '\n' && p[j] != ':' && k + 1 < hs) host[k++] = (char)p[j++];
            if (j >= len) return -1;
            host[k] = 0;
            return k ? 1 : 0;
        }
        if (p[i] == '\n' && i + 2 < len && p[i+1] == '\r' && p[i+2] == '\n') return 0;  /* End of headers. */
    }
    return len < 2048 ? -1 : 0;
}

int pc_sniff_host(const uint8_t *data, size_t len, char *host, size_t host_size) {
    if (!len) return -1;
    if (data[0] == 0x16) return sniff_tls(data, len, host, host_size);
    return sniff_http(data, len, host, host_size);
}
