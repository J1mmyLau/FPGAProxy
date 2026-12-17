/*
 * Run-time control of the router.
 *
 * Configuration generations: the active configuration is replaced as a whole (new rules, proxies
 * and groups apply to new connections; existing ones keep the generation they were routed with,
 * which is freed when the last of them ends).
 *
 * HTTP API on the LAN address, port 9090 (subset of mihomo's REST API, so its web dashboards and
 * curl can drive it; "secret:" in the configuration -> "Authorization: Bearer <secret>"):
 *   GET    /version /configs /configs/raw /proxies /proxies/:name /rules /connections /ruledb
 *          /thermal              die temperature, VCCINT, throttling state (router, not mihomo)
 *   PUT    /configs              body: YAML, or {"payload": "<yaml>"}: replace the configuration,
 *                                and store it in SPI flash (kept across reboots); with
 *                                ?save=false only until the next reboot (trying one out)
 *   PATCH  /configs              {"mode": "rule" | "direct"}
 *   GET    /keys                 carrier keys: pressed, events, last action (PUT {"pressed": mask}:
 *                                simulation only)
 *   PUT    /proxies/:group       {"name": "<member>"}: select group member
 *   DELETE /connections[/:id]    close connections (e.g. to apply new rules to all)
 *   PUT    /thermal              {"temperature": C}: simulation builds only (test of throttling)
 */
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <generated/soc.h>
#include "lwip/tcp.h"
#include "lwip/dns.h"
#include "router.h"
#include "pc_crypto.h"
#include "pc_proto.h"
#include "thermal.h"
#include "pc_config.h"
#include "pc_ruledb.h"

#define API_PORT     9090
#define REQ_MAX      (1024 * 1024 + 4096)
#define RULES_MAX    5000                /* In GET /rules. */

/* Generations ---------------------------------------------------------------------------------- */

static cfg_gen_t *cur;
int cfg_mode_direct(void) { return cur && cur->cfg->mode_direct; }
static uint32_t gen_ids, n_reloads;

cfg_gen_t *cfg_current(void) { return cur; }
void cfg_hold(cfg_gen_t *g) { if (g) g->refs++; }

void cfg_release(cfg_gen_t *g) {
    if (g && !--g->refs) { pc_config_free(g->cfg); pc_free(g); }
}

int cfg_install(pc_config_t *cfg, const char **err) {
    for (int i = 0; i < cfg->n_outbounds; i++)
        if (cfg->outbounds[i].proto->sess_size > PC_SESS_MAX) { *err = "protocol session too large"; return -1; }
    cfg_gen_t *g = pc_alloc(sizeof(*g));
    if (!g) { *err = "out of memory"; return -1; }
    memset(g, 0, sizeof(*g));
    g->cfg = cfg;
    g->id = ++gen_ids;
    g->refs = 1;                                  /* Held by "current". */
    for (int i = 0; i < cfg->n_outbounds; i++)
        if (ipaddr_aton(cfg->outbounds[i].server, &g->ob_ip[i])) g->ob_ok[i] = 1;
    cfg_gen_t *old = cur;
    cur = g;
    if (old) {
        /* Health check results of outbounds that are still there (same name and server). */
        for (int i = 0; i < cfg->n_outbounds; i++)
            for (int j = 0; j < old->cfg->n_outbounds; j++)
                if (!strcmp(cfg->outbounds[i].name, old->cfg->outbounds[j].name) &&
                    !strcmp(cfg->outbounds[i].server, old->cfg->outbounds[j].server)) {
                    g->ob_delay[i] = old->ob_delay[j];
                    break;
                }
        /* Keep the group selections of the previous configuration where the names still exist. */
        for (int k = 0; k < old->cfg->n_groups; k++) {
            const pc_group_t *og = &old->cfg->groups[k];
            pc_group_select(cfg, og->name, pc_target_name(old->cfg, og->members[og->selected]));
        }
        cfg_release(old);
        n_reloads++;
    }
    cfg_resolve_servers();
    return 0;
}

/* One lookup per server name (an airport's nodes share a few: one request each would fill lwIP's
 * DNS table), its address given to every outbound with that name. */
static void set_server_ip(int i, const ip_addr_t *ip) {
    const char *name = cur->cfg->outbounds[i].server;
    for (int j = 0; j < cur->cfg->n_outbounds; j++)
        if (!strcmp(cur->cfg->outbounds[j].server, name)) { cur->ob_ip[j] = *ip; cur->ob_ok[j] = 1; }
}

static void dns_found(const char *name, const ip_addr_t *ip, void *arg) {
    uint32_t v = (uint32_t)(uintptr_t)arg, id = v >> 8, i = v & 0xff;
    if (!cur || cur->id != id || i >= (uint32_t)cur->cfg->n_outbounds) return;
    if (ip) {
        if (!cur->ob_ok[i] || !ip_addr_cmp(&cur->ob_ip[i], ip)) printf("proxy: %s -> %s\n", name, ipaddr_ntoa(ip));
        set_server_ip((int)i, ip);
    } else if (!cur->ob_ok[i]) printf("proxy: cannot resolve %s\n", name);
}

/* Called every 5 s: names not resolved yet; every 10 minutes all of them again (the addresses of
 * a name can change: an airport's have TTLs of seconds), the outbounds keeping their address
 * meanwhile. */
void cfg_resolve_servers(void) {
    static uint32_t calls;
    if (!cur) return;
    int refresh = ++calls % 120 == 0;
    for (int i = 0; i < cur->cfg->n_outbounds; i++) {
        if (cur->ob_ok[i] && !refresh) continue;
        const char *name = cur->cfg->outbounds[i].server;
        int j = 0;
        while (j < i && strcmp(cur->cfg->outbounds[j].server, name)) j++;
        if (j < i) continue;                            /* (Looked up for outbound j.) */
        ip_addr_t ip;
        err_t e = dns_gethostbyname(name, &ip, dns_found, (void *)(uintptr_t)((cur->id << 8) | (uint32_t)i));
        if (e == ERR_OK) set_server_ip(i, &ip);
    }
}

/* Small output buffer ---------------------------------------------------------------------------- */

typedef struct { char *p; size_t n, cap; int oom; } obuf_t;

static void ob_need(obuf_t *o, size_t more) {
    if (o->oom || o->n + more + 1 <= o->cap) return;
    size_t nc = o->cap ? o->cap : 4096;
    while (nc < o->n + more + 1) nc *= 2;
    char *np = pc_alloc(nc);
    if (!np) { o->oom = 1; return; }
    if (o->p) { memcpy(np, o->p, o->n); pc_free(o->p); }
    o->p = np; o->cap = nc;
}

static void ob_put(obuf_t *o, const char *s, size_t n) {
    ob_need(o, n);
    if (o->oom) return;
    memcpy(o->p + o->n, s, n); o->n += n; o->p[o->n] = 0;
}

static void ob_str(obuf_t *o, const char *s) { ob_put(o, s, strlen(s)); }

/* JSON string (quoted, escaped). */
static void ob_json(obuf_t *o, const char *s) {
    ob_put(o, "\"", 1);
    for (; *s; s++) {
        char e[8];
        if (*s == '"' || *s == '\\') { e[0] = '\\'; e[1] = *s; ob_put(o, e, 2); }
        else if ((unsigned char)*s < 0x20) { snprintf(e, sizeof(e), "\\u%04x", (unsigned char)*s); ob_str(o, e); }
        else ob_put(o, s, 1);
    }
    ob_put(o, "\"", 1);
}

/* Request parsing helpers ----------------------------------------------------------------------- */

/* Value of "key": <integer> in a JSON body (def if absent). */
static int json_int(const char *body, const char *key, int def) {
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *k = strstr(body, pat);
    if (!k) return def;
    const char *p = k + strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '-' && (*p < '0' || *p > '9')) return def;
    return atoi(p);
}

/* Value of "key": "..." in a JSON body, unescaped into a new buffer (NULL if absent). */
static char *json_string(const char *body, size_t len, const char *key) {
    char pat[40];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *k = strstr(body, pat);
    if (!k) return NULL;
    const char *p = k + strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return NULL;
    p++;
    char *out = pc_alloc(len + 1), *w = out;
    if (!out) return NULL;
    while (*p && *p != '"') {
        if (*p != '\\') { *w++ = *p++; continue; }
        p++;
        switch (*p) {
        case 'n': *w++ = '\n'; break;
        case 'r': *w++ = '\r'; break;
        case 't': *w++ = '\t'; break;
        case 'u': {
            unsigned v = (unsigned)strtoul((char[]){p[1], p[2], p[3], p[4], 0}, NULL, 16);
            if (v < 0x80) *w++ = (char)v;
            else if (v < 0x800) { *w++ = (char)(0xc0 | v >> 6); *w++ = (char)(0x80 | (v & 63)); }
            else { *w++ = (char)(0xe0 | v >> 12); *w++ = (char)(0x80 | ((v >> 6) & 63)); *w++ = (char)(0x80 | (v & 63)); }
            p += 4;
            break;
        }
        default: *w++ = *p; break;
        }
        if (*p) p++;
    }
    *w = 0;
    return out;
}

static void url_decode(char *s) {
    char *w = s;
    for (; *s; s++) {
        if (*s == '%' && s[1] && s[2]) {
            char h[3] = {s[1], s[2], 0};
            *w++ = (char)strtoul(h, NULL, 16); s += 2;
        } else *w++ = *s;
    }
    *w = 0;
}

static const char *header(const char *req, const char *name) {
    size_t n = strlen(name);
    for (const char *p = strstr(req, "\r\n"); p; p = strstr(p + 2, "\r\n")) {
        if (p[2] == '\r') return NULL;                     /* End of headers. */
        const char *h = p + 2;
        size_t i = 0;
        while (i < n && h[i] && ((h[i] | 32) == (name[i] | 32))) i++;
        if (i == n && h[n] == ':') { h += n + 1; while (*h == ' ') h++; return h; }
    }
    return NULL;
}

/* Responses ------------------------------------------------------------------------------------- */

static const char *proto_kind(const char *t) {
    if (!strcmp(t, "ss")) return "Shadowsocks";
    if (!strcmp(t, "vmess")) return "Vmess";
    if (!strcmp(t, "socks5")) return "Socks5";
    if (!strcmp(t, "http")) return "Http";
    return t;
}

static void proxy_obj(obuf_t *o, const pc_config_t *c, int t) {
    ob_str(o, "{\"name\":");
    ob_json(o, pc_target_name(c, t));
    if (t == PC_TARGET_DIRECT) ob_str(o, ",\"type\":\"Direct\",\"udp\":true");
    else if (t == PC_TARGET_REJECT) ob_str(o, ",\"type\":\"Reject\",\"udp\":true");
    else if (t < PC_MAX_OUTBOUNDS) {
        const pc_outbound_t *ob = &c->outbounds[t];
        ob_str(o, ",\"type\":"); ob_json(o, proto_kind(ob->proto->type));
        ob_str(o, ob->udp ? ",\"udp\":true" : ",\"udp\":false");
        ob_str(o, ",\"server\":"); ob_json(o, ob->server);
    } else {
        const pc_group_t *g = &c->groups[t - PC_MAX_OUTBOUNDS];
        static const char *const kinds[] = {"Selector", "URLTest", "Fallback"};
        ob_str(o, ",\"type\":"); ob_json(o, kinds[g->kind < 3 ? g->kind : 0]);
        ob_str(o, ",\"now\":");
        ob_json(o, pc_target_name(c, g->members[g->selected]));
        ob_str(o, ",\"all\":[");
        for (int i = 0; i < g->n; i++) { if (i) ob_str(o, ","); ob_json(o, pc_target_name(c, g->members[i])); }
        ob_str(o, "]");
    }
    /* Health checks (mihomo: delay 0 = failed); outbounds and groups (their selection's). */
    uint16_t d = c == cur->cfg && t >= 0 ? pc_target_delay(c, cur->ob_delay, t) : PC_DELAY_UNTESTED;
    char tmp[48];
    if (d == PC_DELAY_UNTESTED) ob_str(o, ",\"history\":[]}");
    else {
        snprintf(tmp, sizeof(tmp), ",\"alive\":%s,\"history\":[{\"delay\":%u}]}",
                 d == PC_DELAY_DEAD ? "false" : "true", d == PC_DELAY_DEAD ? 0 : d);
        ob_str(o, tmp);
    }
}

static void proxy_json(obuf_t *o, const pc_config_t *c, int t) {
    ob_json(o, pc_target_name(c, t));
    ob_str(o, ":");
    proxy_obj(o, c, t);
}

static const char *rule_kind(uint8_t t) {
    static const char *k[] = {"Domain", "DomainSuffix", "DomainKeyword", "IPCIDR", "SrcIPCIDR", "DstPort",
                              "Network", "GeoIP", "GeoSite", "RuleSet", "Match", "SrcMAC"};
    return t <= PC_RULE_SRCMAC ? k[t] : "?";
}

static const char *req_query = "";        /* The request's query string (after '?'). */

static int handle(const char *method, char *path, const char *req, const char *body, size_t blen,
                  obuf_t *o, const char **ctype) {
    pc_config_t *c = cur->cfg;
    char tmp[96];
    *ctype = "application/json";
    if (!strcmp(path, "/") ) { ob_str(o, "{\"hello\":\"i9plus router\"}"); return 200; }
    if (!strcmp(path, "/version")) {                  /* (+ the X25519 engine's boot measurement) */
        char v[1536];
        int n = snprintf(v, sizeof(v), "{\"version\":\"i9plus-router\",\"meta\":false,"
            "\"x25519\":{\"hw\":%s,\"us\":%d,\"softwareUs\":%d},"
            "\"sha256\":{\"hw\":%s,\"cyclesPerBlock\":%d,\"softwareCycles\":%d},"
            "\"rsa\":{\"hw\":%s,\"bits\":%d,\"us\":%d,\"softwareUs\":%d,\"operations\":%lu,\"r2Cached\":%lu}",
            pc_x25519_hw ? "true" : "false", x25519_hw_us, x25519_sw_us,
            pc_sha256_block_hw ? "true" : "false", sha256_hw_cycles, sha256_sw_cycles,
            pc_rsa_hw ? "true" : "false", rsa_hw_bits, rsa_hw_us, rsa_sw_us, (unsigned long)rsa_hw_ops,
            (unsigned long)rsa_r2_hits);
#ifndef PC_NO_VLESS
        /* (VLESS Vision connections whose upstream / downstream went raw, since boot.) */
        n += snprintf(v + n, sizeof(v) - n, ",\"visionDirect\":{\"up\":%lu,\"down\":%lu}",
            (unsigned long)pc_vless_direct[0], (unsigned long)pc_vless_direct[1]);
#endif
#ifndef PC_NO_TROJAN
        /* (Trojan TLS handshakes, certificate chains verified, chain checks answered by the cache.) */
        n += snprintf(v + n, sizeof(v) - n, ",\"trojan\":{\"handshakes\":%lu,\"chainsVerified\":%lu,\"chainCacheHits\":%lu,"
            "\"lastChainUs\":%lu,\"lastVerifyUs\":%lu}",
            (unsigned long)pc_trojan_stats[0], (unsigned long)pc_trojan_stats[1], (unsigned long)pc_trojan_stats[2],
            (unsigned long)(pc_trojan_cycles[0] / (CONFIG_CLOCK_FREQUENCY / 1000000)),
            (unsigned long)(pc_trojan_cycles[1] / (CONFIG_CLOCK_FREQUENCY / 1000000)));
#endif
        n += snprintf(v + n, sizeof(v) - n, ",\"ports\":{\"known\":%s,\"swapped\":%s}",
            portdet_known() ? "true" : "false", portdet_swapped() ? "true" : "false");
        /* (Watchdog: resets it made since power-up, the last one's record: pc, cause, when.) */
        { size_t pc_heap_free(void);
          n += snprintf(v + n, sizeof(v) - n, ",\"uptimeS\":%lu,\"heapFreeKB\":%lu,\"watchdog\":{\"hardware\":%s,\"resets\":%lu"
            ",\"cpuOnlyResets\":%lu",
            (unsigned long)i9_uptime_s(), (unsigned long)(pc_heap_free() >> 10), i9_wdog_hw() ? "true" : "false",
            (unsigned long)i9_auto_resets, (unsigned long)i9_partial_total); }
        if (i9_last_reset.kind == I9_RESET_HW)            /* (Nothing recorded: the uptime then.) */
            n += snprintf(v + n, sizeof(v) - n, ",\"last\":{\"kind\":\"hardware\",\"uptimeS\":%lu}",
                (unsigned long)i9_last_reset.up_s);
        else if (i9_last_reset.kind == I9_RESET_ASSERT) {      /* (lwIP assertion: message, file:line, caller.) */
            const char *m = i9_reset_str(i9_last_reset.ra), *f = i9_reset_file(i9_last_reset.cause);
            n += snprintf(v + n, sizeof(v) - n, ",\"last\":{\"kind\":\"assert\",\"assert\":\"%s\",\"where\":\"%s:%lu\","
                "\"pc\":\"0x%08lx\",\"uptimeS\":%lu,\"heapFreeKB\":%lu,\"connections\":%lu}", m ? m : "?", f ? f : "?",
                (unsigned long)i9_last_reset.tval, (unsigned long)i9_last_reset.epc, (unsigned long)i9_last_reset.up_s,
                (unsigned long)i9_last_reset.heap_kb, (unsigned long)i9_last_reset.conns);
        } else if (i9_last_reset.kind != I9_RESET_NONE)
            n += snprintf(v + n, sizeof(v) - n, ",\"last\":{\"kind\":\"%s\",\"mcause\":\"0x%08lx\",\"pc\":\"0x%08lx\","
                "\"mtval\":\"0x%08lx\",\"ra\":\"0x%08lx\",\"uptimeS\":%lu,\"heapFreeKB\":%lu,\"connections\":%lu}",
                i9_reset_kind(i9_last_reset.kind), (unsigned long)i9_last_reset.cause,
                (unsigned long)i9_last_reset.epc, (unsigned long)i9_last_reset.tval, (unsigned long)i9_last_reset.ra,
                (unsigned long)i9_last_reset.up_s, (unsigned long)i9_last_reset.heap_kb, (unsigned long)i9_last_reset.conns);
        n += snprintf(v + n, sizeof(v) - n, "}");
        snprintf(v + n, sizeof(v) - n, "}");
        ob_str(o, v);
        return 200;
    }
    if (!strcmp(path, "/debug/console") && !strcmp(method, "GET")) {
        const char *p[3]; uint32_t n[3]; int gap;
        i9_log_parts(p, n, &gap);
        *ctype = "text/plain";
        ob_put(o, p[0], n[0]);
        if (gap) ob_str(o, "\n[... console output lost here ...]\n");
        ob_put(o, p[1], n[1]);
        ob_put(o, p[2], n[2]);
        return o->oom ? 500 : 200;
    }
#ifdef I9_TUNE
    if (!strcmp(path, "/debug/tune")) {      /* ?wnd=<KB>&budget=<KB>&cc=<TCP_CC_..>: for new growth / connections. */
        extern uint32_t i9_tune_wnd, i9_tune_budget, i9_tune_cc;
        const char *q;
        if (!strcmp(method, "PUT")) {
            if ((q = strstr(req_query, "wnd=")) != NULL)    i9_tune_wnd = (uint32_t)strtoul(q + 4, NULL, 10) << 10;
            if ((q = strstr(req_query, "budget=")) != NULL) i9_tune_budget = (uint32_t)strtoul(q + 7, NULL, 10) << 10;
            if ((q = strstr(req_query, "cc=")) != NULL)     i9_tune_cc = (uint32_t)strtoul(q + 3, NULL, 10);
        }
        snprintf(tmp, sizeof(tmp), "{\"wnd\":%lu,\"budget\":%lu,\"cc\":%lu}", (unsigned long)(i9_tune_wnd >> 10),
                 (unsigned long)(i9_tune_budget >> 10), (unsigned long)i9_tune_cc);
        ob_str(o, tmp);
        return 200;
    }
#endif
    if (!strcmp(method, "POST") && (!strcmp(path, "/restart") || !strcmp(path, "/debug/trap") ||
                                    !strcmp(path, "/debug/hang") || !strcmp(path, "/debug/hwhang") ||
                                    !strcmp(path, "/debug/assert"))) {
        i9_restart_request(path[1] == 'r' ? I9_RESTART : path[7] == 't' ? I9_RESTART_TRAP :
                           path[7] == 'h' && path[8] == 'a' ? I9_RESTART_HANG :
                           path[7] == 'h' ? I9_RESTART_HWHANG : I9_RESTART_ASSERT);
        return 204;
    }
    if (!strcmp(path, "/configs") && !strcmp(method, "GET")) {
        snprintf(tmp, sizeof(tmp), "{\"port\":0,\"socks-port\":0,\"redir-port\":%u,", c->redir_port);
        ob_str(o, tmp);
        ob_str(o, c->mode_direct ? "\"mode\":\"direct\"" : "\"mode\":\"rule\"");
        snprintf(tmp, sizeof(tmp), ",\"allow-lan\":true,\"ipv6\":false,\"rules\":%d,\"proxies\":%d,", c->n_rules, c->n_outbounds);
        ob_str(o, tmp);
        snprintf(tmp, sizeof(tmp), "\"generation\":%lu,\"flash\":%s}", (unsigned long)cur->id, flash_writable() ? "true" : "false");
        ob_str(o, tmp);
        return 200;
    }
    if (!strcmp(path, "/configs/raw")) { *ctype = "text/yaml"; ob_put(o, c->text, c->text_len); return 200; }
    if (!strcmp(path, "/configs") && !strcmp(method, "PATCH")) {
        char *m = json_string(body, blen, "mode");
        if (!m) return 400;
        c->mode_direct = !strcmp(m, "direct") || !strcmp(m, "Direct");
        pc_free(m);
        return 204;
    }
    if (!strcmp(path, "/configs") && !strcmp(method, "PUT")) {
        char *payload = NULL;
        const char *text = body;
        if (blen && body[0] == '{') {
            payload = json_string(body, blen, "payload");
            if (!payload) { ob_str(o, "{\"message\":\"body: YAML, or JSON with a payload\"}"); return 400; }
            text = payload;
        }
        const char *err; int line;
        uint32_t t0 = i9_now_ms();
        pc_config_t *nc = pc_config_load(text, &err, &line);
        if (!nc) {
            ob_str(o, "{\"message\":");
            snprintf(tmp, sizeof(tmp), "line %d: %s", line, err ? err : "error");
            ob_json(o, tmp); ob_str(o, "}");
            pc_free(payload);
            return 400;
        }
        uint32_t t1 = i9_now_ms();
        if (cfg_install(nc, &err) < 0) {
            pc_config_free(nc);
            ob_str(o, "{\"message\":"); ob_json(o, err); ob_str(o, "}");
            pc_free(payload);
            return 400;
        }
        int keep = strstr(req_query, "save=false") == NULL;
        int saved = keep ? flash_save_config(cur->cfg->text, cur->cfg->text_len) : -1;
        printf("control: configuration %lu installed: %d proxies, %d groups, %d rules (%d skipped), "
               "parsed in %lu ms, %s\n", (unsigned long)cur->id, nc->n_outbounds, nc->n_groups, nc->n_rules,
               nc->n_skipped, (unsigned long)(t1 - t0),
               saved == 0 ? "saved to flash" : keep ? "not saved (no flash)" : "not saved (save=false)");
        snprintf(tmp, sizeof(tmp), "{\"generation\":%lu,\"rules\":%d,\"skipped\":%d,\"saved\":%s}",
                 (unsigned long)cur->id, nc->n_rules, nc->n_skipped, saved == 0 ? "true" : "false");
        ob_str(o, tmp);
        pc_free(payload);
        return 200;
    }
    if (!strcmp(path, "/proxies")) {
        ob_str(o, "{\"proxies\":{");
        proxy_json(o, c, PC_TARGET_DIRECT); ob_str(o, ",");
        proxy_json(o, c, PC_TARGET_REJECT);
        for (int i = 0; i < c->n_outbounds; i++) { ob_str(o, ","); proxy_json(o, c, i); }
        for (int g = 0; g < c->n_groups; g++) { ob_str(o, ","); proxy_json(o, c, PC_MAX_OUTBOUNDS + g); }
        ob_str(o, "}}");
        return 200;
    }
    if (!strncmp(path, "/proxies/", 9)) {
        char *name = path + 9;
        size_t nl = strlen(name);
        int delay = nl > 6 && !strcmp(name + nl - 6, "/delay");
        if (delay) name[nl - 6] = 0;
        url_decode(name);
        int t = pc_target_find(c, name);
        if (t == -100) return 404;
        if (delay) {            /* (mihomo tests now; here: the last background check's result.) */
            uint16_t d = t >= 0 ? pc_target_delay(c, cur->ob_delay, t) : PC_DELAY_UNTESTED;
            probe_kick();
            if (d == PC_DELAY_UNTESTED) { ob_str(o, "{\"message\":\"not checked (only url-test / fallback members are)\"}"); return 503; }
            if (d == PC_DELAY_DEAD) { ob_str(o, "{\"message\":\"Timeout\"}"); return 408; }
            snprintf(tmp, sizeof(tmp), "{\"delay\":%u}", d);
            ob_str(o, tmp);
            return 200;
        }
        if (!strcmp(method, "PUT")) {
            char *m = json_string(body, blen, "name");
            int r = m ? pc_group_select(c, name, m) : -1;
            pc_free(m);
            return r < 0 ? 400 : 204;
        }
        proxy_obj(o, c, t);
        return 200;
    }
    if (!strcmp(path, "/rules")) {
        ob_str(o, "{\"rules\":[");
        for (int i = 0; i < c->n_rules && i < RULES_MAX; i++) {
            const pc_rule_t *r = &c->rules[i];
            if (i) ob_str(o, ",");
            ob_str(o, "{\"type\":"); ob_json(o, rule_kind(r->type));
            ob_str(o, ",\"payload\":"); ob_json(o, c->pool + r->str);
            ob_str(o, ",\"proxy\":"); ob_json(o, pc_target_name(c, r->target)); ob_str(o, "}");
        }
        snprintf(tmp, sizeof(tmp), "],\"total\":%d}", c->n_rules);
        ob_str(o, tmp);
        return 200;
    }
    if (!strcmp(path, "/connections")) {
        if (!strcmp(method, "DELETE")) { proxy_close_all(); return 204; }
        uint64_t up, down;
        uint32_t bytes, n = proxy_activity(&bytes);        /* (Sized by the connections open: one
                                                            * 840 KB block took memory the relays needed.) */
        ob_need(o, (n < 2100 ? n + 16 : 2100) * 420 + 256);
        if (o->oom) return 500;
        ob_str(o, "{\"connections\":[");
        o->n += proxy_conns_json(o->p + o->n, o->cap - o->n - 64, &up, &down);
        snprintf(tmp, sizeof(tmp), "],\"uploadTotal\":%lu,\"downloadTotal\":%lu}", (unsigned long)up, (unsigned long)down);
        ob_str(o, tmp);
        return 200;
    }
    if (!strncmp(path, "/connections/", 13) && !strcmp(method, "DELETE"))
        return proxy_close_one(path + 13) < 0 ? 404 : 204;
    if (!strcmp(path, "/keys")) {            /* Keys SW0-3; PUT {"pressed": mask}: simulation only. */
        if (!strcmp(method, "PUT")) {
            int m = json_int(body, "pressed", -1);
            if (m < 0 || m > 15) return 400;
            return keys_set_sim(m) < 0 ? 404 : 204;
        }
        ob_need(o, 256);
        if (o->oom) return 500;
        o->n += keys_json(o->p + o->n, o->cap - o->n);
        return 200;
    }
    if (!strcmp(path, "/dhcp")) {            /* The LAN's leases (MAC, host name: for SRC-MAC rules). */
        ob_need(o, 128 * 192 + 64);
        if (o->oom) return 500;
        o->n += dhcpd_json(o->p + o->n, o->cap - o->n);
        return 200;
    }
    if (!strcmp(path, "/thermal")) {
        if (!strcmp(method, "PUT")) {
            int t = json_int(body, "temperature", -1000);
            if (t < -40 || t > 150) return 400;
            return thermal_set_sim(t) < 0 ? 404 : 204;
        }
        ob_need(o, 256);
        if (o->oom) return 500;
        o->n += thermal_json(o->p + o->n, o->cap - o->n);
        return 200;
    }
    if (!strcmp(path, "/ruledb")) {
        ob_str(o, "{\"sections\":[");
        for (int i = 0; i < pc_ruledb_sections(); i++) {
            uint32_t type, count;
            const char *n = pc_ruledb_name(i, &type, &count);
            snprintf(tmp, sizeof(tmp), "%s{\"name\":", i ? "," : "");
            ob_str(o, tmp); ob_json(o, n);
            snprintf(tmp, sizeof(tmp), ",\"type\":\"%s\",\"entries\":%lu}", type == 1 ? "ipv4" : "domains", (unsigned long)count);
            ob_str(o, tmp);
        }
        ob_str(o, "]}");
        return 200;
    }
    (void)req;
    return 404;
}

/* HTTP server (raw lwIP, one request per connection) ------------------------------------------- */

typedef struct {
    struct tcp_pcb *pcb;
    char *req; uint32_t len, cap;
    char *resp; uint32_t rlen, roff;
    uint8_t replied;
} hconn_t;

static uint32_t n_requests;

static void hc_free(hconn_t *h) {
    if (h->pcb) { tcp_arg(h->pcb, NULL); tcp_recv(h->pcb, NULL); tcp_sent(h->pcb, NULL); tcp_err(h->pcb, NULL); }
    pc_free(h->req); pc_free(h->resp); pc_free(h);
}

static void hc_send(hconn_t *h) {
    while (h->roff < h->rlen) {
        u16_t room = tcp_sndbuf(h->pcb);
        uint32_t n = h->rlen - h->roff;
        if (n > room) n = room;
        if (n > 8192) n = 8192;
        if (!n || tcp_write(h->pcb, h->resp + h->roff, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        h->roff += n;
    }
    tcp_output(h->pcb);
    if (h->roff == h->rlen) {
        struct tcp_pcb *p = h->pcb;
        h->pcb = NULL;
        tcp_arg(p, NULL); tcp_recv(p, NULL); tcp_sent(p, NULL); tcp_err(p, NULL);
        if (tcp_close(p) != ERR_OK) tcp_abort(p);
        hc_free(h);
    }
}

static err_t hc_sent(void *arg, struct tcp_pcb *pcb, u16_t len) {
    (void)pcb; (void)len;
    if (arg) hc_send(arg);
    return ERR_OK;
}

static void reply(hconn_t *h, int status, const char *ctype, const char *body, size_t blen) {
    const char *text = status == 200 ? "OK" : status == 204 ? "No Content" : status == 400 ? "Bad Request" :
                       status == 401 ? "Unauthorized" : status == 404 ? "Not Found" : "Error";
    char head[320];
    int hl = snprintf(head, sizeof(head),
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n"
        "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, PUT, PATCH, DELETE, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Authorization, Content-Type\r\n\r\n",
        status, text, ctype, (unsigned long)blen);
    h->resp = pc_alloc((size_t)hl + blen + 1);
    if (!h->resp) { if (h->pcb) tcp_abort(h->pcb); h->pcb = NULL; hc_free(h); return; }
    memcpy(h->resp, head, (size_t)hl);
    if (blen) memcpy(h->resp + hl, body, blen);
    h->rlen = (uint32_t)hl + (uint32_t)blen;
    h->replied = 1;
    hc_send(h);
}

static void dispatch(hconn_t *h, char *hdr_end) {
    char *req = h->req;
    *hdr_end = 0;                                          /* Headers as a string; body follows. */
    char *body = hdr_end + 4;
    size_t blen = h->len - (size_t)(body - req);
    char method[8] = {0}, path[160] = {0};
    const char *sp = strchr(req, ' ');
    if (sp && sp - req < (long)sizeof(method)) {
        memcpy(method, req, (size_t)(sp - req));
        const char *pe = strchr(sp + 1, ' ');
        size_t pl = pe ? (size_t)(pe - sp - 1) : strlen(sp + 1);
        if (pl >= sizeof(path)) pl = sizeof(path) - 1;
        memcpy(path, sp + 1, pl);
    }
    char *q = strchr(path, '?');
    if (q) *q = 0;
    req_query = q ? q + 1 : "";
    n_requests++;
    if (!strcmp(method, "OPTIONS")) { reply(h, 204, "text/plain", "", 0); return; }
    if (cur->cfg->secret[0]) {
        const char *a = header(req, "Authorization");
        size_t sl = strlen(cur->cfg->secret);
        if (!a || strncmp(a, "Bearer ", 7) || strncmp(a + 7, cur->cfg->secret, sl) || (a[7 + sl] != '\r' && a[7 + sl])) {
            reply(h, 401, "application/json", "{\"message\":\"Unauthorized\"}", 26);
            return;
        }
    }
    body[blen] = 0;
    obuf_t o = {0};
    const char *ctype;
    int st = handle(method, path, req, body, blen, &o, &ctype);
    if (o.oom) { st = 500; o.n = 0; }
    reply(h, st, ctype, o.p ? o.p : "", st == 204 ? 0 : o.n);
    pc_free(o.p);
}

static err_t hc_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    hconn_t *h = arg;
    (void)err;
    if (!h) { if (p) { tcp_recved(pcb, p->tot_len); pbuf_free(p); } return ERR_OK; }
    if (!p) {                                              /* Peer closed before a full request. */
        if (!h->replied) { h->pcb = NULL; tcp_arg(pcb, NULL); tcp_recv(pcb, NULL); tcp_sent(pcb, NULL); tcp_err(pcb, NULL);
                           tcp_close(pcb); hc_free(h); }
        return ERR_OK;
    }
    tcp_recved(pcb, p->tot_len);
    if (h->replied || h->len + p->tot_len + 1 > REQ_MAX) { pbuf_free(p); return ERR_OK; }
    if (h->len + p->tot_len + 1 > h->cap) {
        uint32_t nc = h->cap ? h->cap * 2 : 4096;
        while (nc < h->len + p->tot_len + 1) nc *= 2;
        char *n = pc_alloc(nc);
        if (!n) { pbuf_free(p); return ERR_OK; }
        if (h->req) { memcpy(n, h->req, h->len); pc_free(h->req); }
        h->req = n; h->cap = nc;
    }
    pbuf_copy_partial(p, h->req + h->len, p->tot_len, 0);
    h->len += p->tot_len;
    h->req[h->len] = 0;
    pbuf_free(p);
    char *e = strstr(h->req, "\r\n\r\n");
    if (!e) return ERR_OK;
    *e = 0;
    const char *cl = header(h->req, "Content-Length");
    *e = '\r';
    size_t need = (size_t)(e + 4 - h->req) + (cl ? strtoul(cl, NULL, 10) : 0);
    if (need > REQ_MAX) { reply(h, 400, "application/json", "{\"message\":\"too large\"}", 23); return ERR_OK; }
    if (h->len >= need) { h->len = (uint32_t)need; dispatch(h, e); }
    return ERR_OK;
}

static void hc_err(void *arg, err_t err) {
    hconn_t *h = arg;
    (void)err;
    if (h) { h->pcb = NULL; hc_free(h); }
}

static err_t api_accept(void *arg, struct tcp_pcb *npcb, err_t err) {
    (void)arg;
    if (err != ERR_OK || !npcb) return ERR_VAL;
    hconn_t *h = pc_alloc(sizeof(*h));
    if (!h) { tcp_abort(npcb); return ERR_ABRT; }
    memset(h, 0, sizeof(*h));
    h->pcb = npcb;
    tcp_arg(npcb, h);
    tcp_recv(npcb, hc_recv);
    tcp_sent(npcb, hc_sent);
    tcp_err(npcb, hc_err);
    return ERR_OK;
}

int control_start(struct netif *lan) {
    struct tcp_pcb *l = tcp_new();
    if (!l || tcp_bind(l, netif_ip_addr4(lan), API_PORT) != ERR_OK) return -1;
    l = tcp_listen(l);
    if (!l) return -1;
    tcp_accept(l, api_accept);
    printf("control: API on http://%s:%d\n", ip4addr_ntoa(netif_ip4_addr(lan)), API_PORT);
    return 0;
}

void control_stats(void) {
    printf("control: generation %lu (%lu reloads), %lu API requests\n",
        (unsigned long)(cur ? cur->id : 0), (unsigned long)n_reloads, (unsigned long)n_requests);
}
