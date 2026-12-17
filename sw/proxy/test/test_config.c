/* Host test: mihomo-style config parsing, rule routing, SNI/Host sniffing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../core/pc_config.h"
#include "../core/pc_ruledb.h"

int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return 0; }

static int fails;
#define CHECK(c, ...) do { int _ok = (c); printf("%s ", _ok ? "PASS" : "FAIL"); printf(__VA_ARGS__); \
    printf("\n"); if (!_ok) fails++; } while (0)

static const char *conf =
    "# subscription style\n"
    "redir-port: 7892\n"
    "mixed-port: 7890\n"
    "allow-lan: true\n"
    "proxies:\n"
    "  - {name: \"HK 01\", type: ss, server: 1.2.3.4, port: 8388, cipher: chacha20-ietf-poly1305, password: \"p,w#1\", udp: true}\n"
    "  - name: jp\n"
    "    type: ss\n"
    "    server: jp.example.org\n"
    "    port: 443\n"
    "    cipher: chacha20-ietf-poly1305\n"
    "    password: 'secret'   # comment\n"
    "proxy-groups:\n"
    "  - name: auto\n"
    "    type: select\n"
    "    proxies: [jp, \"HK 01\"]\n"
    "rules:\n"
    "  - DOMAIN-SUFFIX,cn,DIRECT\n"
    "  - DOMAIN-KEYWORD,google,HK 01\n"
    "  - DOMAIN,ads.example.com,REJECT\n"
    "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
    "  - GEOIP,CN,DIRECT\n"
    "  - MATCH,auto\n";

static int route(pc_config_t *c, const char *dom, uint32_t ip) {
    pc_match_t m = {dom, ip, 0x0a000001, 443, 0, NULL};
    return pc_route(c, &m, NULL);
}

int main(int argc, char **argv) {
    const char *err; int line;
    pc_config_t *cfg = pc_config_load(conf, &err, &line);
    CHECK(cfg != NULL, "parse (%s at line %d)", err ? err : "ok", line);
    if (!cfg) return 1;
    CHECK(cfg->n_outbounds == 2 && !strcmp(cfg->outbounds[0].name, "HK 01") && cfg->outbounds[0].port == 8388
          && cfg->outbounds[0].udp && !strcmp(cfg->outbounds[1].server, "jp.example.org") && cfg->outbounds[1].port == 443,
          "outbounds (%d)", cfg->n_outbounds);
    CHECK(cfg->n_rules == 6 && cfg->n_skipped == 1 && cfg->redir_port == 7892, "rules (%d, GEOIP without database skipped)", cfg->n_rules);
    CHECK(route(cfg, "www.baidu.cn", 0) == PC_TARGET_DIRECT, "suffix -> DIRECT");
    CHECK(route(cfg, "cn", 0) == PC_TARGET_DIRECT, "suffix exact -> DIRECT");
    CHECK(route(cfg, "xcn.com", 0) == 1, "suffix boundary -> MATCH (auto: jp)");
    CHECK(route(cfg, "WWW.Google.com", 0) == 0, "keyword (case) -> HK 01");
    CHECK(route(cfg, "ads.example.com", 0) == PC_TARGET_REJECT, "domain -> REJECT");
    CHECK(route(cfg, NULL, 0xc0a80105) == PC_TARGET_DIRECT, "ip-cidr -> DIRECT");
    CHECK(route(cfg, NULL, 0x08080808) == 1, "match -> group auto -> jp");
    CHECK(pc_group_select(cfg, "auto", "HK 01") == 0 && route(cfg, NULL, 0x08080808) == 0, "select group member at run time");
    pc_config_free(cfg);

    /* Groups (block lists, nesting), new rule types, first-match order across indexes. */
    const char *c2 =
        "mode: rule\nsecret: abc\n"
        "proxies:\n"
        "  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\n"
        "  - {name: b, type: vmess, server: 2.2.2.2, port: 2, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, alterId: 0, reality-opts: {public-key: k, short-id: s}}\n"
        "proxy-groups:\n"
        "  - name: PROXY\n    type: select\n    proxies:\n      - b\n      - a\n      - DIRECT\n"
        "  - {name: TOP, type: select, proxies: [PROXY, REJECT]}\n"
        "rules:\n"
        "  - DST-PORT,123,DIRECT\n"
        "  - NETWORK,udp,a\n"
        "  - SRC-IP-CIDR,10.0.0.9/32,REJECT\n"
        "  - DOMAIN-SUFFIX,example.org,TOP\n"
        "  - IP-CIDR,1.2.3.0/24,a\n"
        "  - DOMAIN,www.example.org,DIRECT\n"
        "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n"
        "  - MATCH,PROXY\n";
    cfg = pc_config_load(c2, &err, &line);
    CHECK(cfg && cfg->n_groups == 2 && cfg->groups[0].n == 3 && !strcmp(cfg->secret, "abc"), "groups, block list members (%s)", err ? err : "ok");
    if (cfg) {
        pc_match_t m = {"www.example.org", 0x01020304, 0x0a000001, 443, 0, NULL};
        int r = pc_route(cfg, &m, NULL);
        CHECK(r == 1, "suffix (rule 4) before exact (rule 6) and ip (rule 5): TOP -> PROXY -> b (%d)", r);
        m.dst_port = 123;
        CHECK(pc_route(cfg, &m, NULL) == PC_TARGET_DIRECT, "DST-PORT first");
        m.dst_port = 443; m.udp = 1;
        CHECK(pc_route(cfg, &m, NULL) == 0, "NETWORK,udp");
        m.udp = 0; m.src_ip = 0x0a000009;
        CHECK(pc_route(cfg, &m, NULL) == PC_TARGET_REJECT, "SRC-IP-CIDR");
        m.src_ip = 1; m.domain = "other.net";
        CHECK(pc_route(cfg, &m, NULL) == 0, "IP-CIDR when no domain rule matches");
        m.dst_ip = 0x05050505; int rule;
        CHECK(pc_route(cfg, &m, &rule) == 1 && rule == 6, "MATCH -> PROXY -> b (rule %d)", rule);
        CHECK(pc_group_select(cfg, "PROXY", "DIRECT") == 0 && pc_route(cfg, &m, NULL) == PC_TARGET_DIRECT, "PROXY -> DIRECT");
        CHECK(pc_group_select(cfg, "TOP", "nope") < 0 && pc_group_select(cfg, "a", "b") < 0, "bad selections refused");
        CHECK(cfg->n_skipped == 1, "AND rule skipped");
        {   /* SRC-MAC: a LAN device (the router passes the client's MAC when it knows it). */
            const char *c3 = "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\n"
                             "rules:\n  - SRC-MAC,AA:bb:cc:00:11:22,DIRECT\n  - SRC-MAC,aa-bb-cc-00-11-33,a\n"
                             "  - DOMAIN-SUFFIX,example.org,a\n  - MATCH,a\n";
            const char *e3; int l3, r3;
            pc_config_t *k = pc_config_load(c3, &e3, &l3);
            CHECK(k && k->n_srcmac == 2 && k->first_domain_rule == 2, "SRC-MAC parsed (%s)", k ? "ok" : e3);
            if (k) {
                static const uint8_t m1[6] = {0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22}, m2[6] = {0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x33},
                                     m3[6] = {0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x23};
                pc_match_t mm = {"www.example.org", 0x01020304, 0x0a000001, 443, 0, m1};
                CHECK(pc_route(k, &mm, &r3) == PC_TARGET_DIRECT && r3 == 0, "SRC-MAC device -> DIRECT before domain rules");
                mm.src_mac = m2;
                CHECK(pc_route(k, &mm, &r3) == 0 && r3 == 1, "SRC-MAC ('-' separators) -> a");
                mm.src_mac = m3; mm.domain = "x.net";
                CHECK(pc_route(k, &mm, &r3) == 0 && r3 == 3, "other MAC -> the rest of the rules");
                mm.src_mac = NULL;
                CHECK(pc_route(k, &mm, &r3) == 0 && r3 == 3, "MAC not known -> the rest of the rules");
                pc_config_free(k);
            }
            k = pc_config_load("rules:\n  - SRC-MAC,aa:bb:cc:00:11,DIRECT\n", &e3, &l3);
            CHECK(!k, "bad SRC-MAC refused (%s)", k ? "loaded" : e3);
            if (k) pc_config_free(k);
        }
        pc_config_free(cfg);
    }

    /* url-test / fallback groups: options, and selection from the measured delays. */
    {
        const char *t =
            "proxies:\n"
            "  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\n"
            "  - {name: b, type: ss, server: 1.1.1.2, port: 1, cipher: aes-128-gcm, password: x}\n"
            "  - {name: c, type: ss, server: 1.1.1.3, port: 1, cipher: aes-128-gcm, password: x}\n"
            "proxy-groups:\n"
            "  - {name: FAST, type: url-test, proxies: [a, b, c], url: 'http://cp.example.net:8080/gen_204', interval: 120, tolerance: 50}\n"
            "  - name: SAFE\n    type: fallback\n    timeout: 2000\n    proxies: [b, c, DIRECT]\n"
            "  - {name: TOP, type: select, proxies: [FAST, SAFE, a]}\n"
            "  - {name: OUTER, type: fallback, proxies: [FAST, c]}\n"
            "rules:\n  - MATCH,TOP\n";
        cfg = pc_config_load(t, &err, &line);
        CHECK(cfg && cfg->n_groups == 4, "url-test / fallback groups parse (%s)", err ? err : "ok");
        if (cfg) {
            pc_group_t *f = &cfg->groups[0], *sf = &cfg->groups[1], *top = &cfg->groups[2];
            CHECK(f->kind == PC_GROUP_URLTEST && f->interval == 120 && f->tolerance == 50 && f->timeout == 5000 &&
                  !strcmp(f->url, "http://cp.example.net:8080/gen_204"), "url-test options (url with ':' kept)");
            CHECK(sf->kind == PC_GROUP_FALLBACK && sf->timeout == 2000 && sf->interval == 300 &&
                  !strcmp(sf->url, PC_CHECK_URL) && top->kind == PC_GROUP_SELECT, "fallback defaults, select");
            uint16_t d[PC_MAX_OUTBOUNDS] = {0};
            pc_match_t m = {NULL, 0x08080808, 1, 443, 0, NULL};
            CHECK(pc_group_autoselect(cfg, d, NULL) == 0 && pc_route(cfg, &m, NULL) == 0, "nothing measured: unchanged");
            d[0] = 300; d[1] = 120; d[2] = 200;
            int ch = pc_group_autoselect(cfg, d, NULL);
            CHECK(f->selected == 1 && pc_route(cfg, &m, NULL) == 1 && ch == 1, "url-test -> lowest delay b (%d changes)", ch);
            d[1] = 180; d[2] = 140;
            CHECK(pc_group_autoselect(cfg, d, NULL) == 0 && f->selected == 1, "within tolerance: stays on b");
            d[2] = 100;
            CHECK(pc_group_autoselect(cfg, d, NULL) == 1 && f->selected == 2, "c 80 ms faster: switches");
            d[2] = PC_DELAY_DEAD;
            CHECK(pc_group_autoselect(cfg, d, NULL) >= 1 && f->selected == 1 && pc_target_delay(cfg, d, PC_MAX_OUTBOUNDS) == 180,
                  "current dead: next best, group delay = its selection's");
            d[0] = d[1] = d[2] = PC_DELAY_DEAD;
            CHECK(pc_group_autoselect(cfg, d, NULL) == 1 && f->selected == 1 && sf->selected == 2 &&
                  cfg->groups[3].selected == 0, "all dead: url-test unchanged, fallback -> DIRECT, OUTER (all dead) unchanged");
            d[2] = 70;
            CHECK(pc_group_autoselect(cfg, d, NULL) == 2 && cfg->groups[3].selected == 0 && f->selected == 2 && sf->selected == 1,
                  "c back: FAST -> c, SAFE -> c, OUTER stays on FAST (alive again)");
            d[2] = PC_DELAY_DEAD;
            pc_group_autoselect(cfg, d, NULL);
            CHECK(f->selected == 2 && sf->selected == 2 && cfg->groups[3].selected == 0, "dead again: FAST kept (nothing alive)");
            d[1] = 90;
            pc_group_autoselect(cfg, d, NULL);
            CHECK(sf->selected == 0 && cfg->groups[3].selected == 0, "fallback back to the first alive member");
            pc_group_select(cfg, "TOP", "SAFE");
            CHECK(pc_route(cfg, &m, NULL) == 1, "select over fallback -> b");
            pc_config_free(cfg);
        }
    }

    /* Thermal limit (0: the firmware's default). */
    {
        const char *t = "thermal-limit: 75\nrules:\n  - MATCH,DIRECT\n";
        cfg = pc_config_load(t, &err, &line);
        CHECK(cfg && cfg->thermal_limit == 75, "thermal-limit: 75 (%s)", err ? err : "ok");
        if (cfg) pc_config_free(cfg);
        cfg = pc_config_load("rules:\n  - MATCH,DIRECT\n", &err, &line);
        CHECK(cfg && cfg->thermal_limit == 0, "thermal-limit not set -> 0 (firmware default)");
        if (cfg) pc_config_free(cfg);
        cfg = pc_config_load("thermal-limit: 120\nrules:\n  - MATCH,DIRECT\n", &err, &line);
        CHECK(!cfg && err && strstr(err, "thermal-limit"), "thermal-limit: 120 refused (%s)", err ? err : "accepted");
        if (cfg) pc_config_free(cfg);
    }

    /* Many rules: indexed matching keeps the first match, and is fast. */
    {
        size_t cap = 4u << 20; char *big = malloc(cap); size_t n = 0;
        n += (size_t)sprintf(big + n, "proxies:\n  - {name: p, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\nrules:\n");
        for (int i = 0; i < 50000; i++) {
            if (i % 3 == 0) n += (size_t)sprintf(big + n, "  - DOMAIN-SUFFIX,d%d.example%d.com,%s\n", i, i % 7, i % 2 ? "p" : "DIRECT");
            else if (i % 3 == 1) n += (size_t)sprintf(big + n, "  - DOMAIN,host%d.net,%s\n", i, i % 2 ? "p" : "REJECT");
            else n += (size_t)sprintf(big + n, "  - IP-CIDR,%d.%d.%d.0/24,%s\n", 20 + i % 200, (i / 200) % 256, i % 256, i % 2 ? "p" : "DIRECT");
        }
        n += (size_t)sprintf(big + n, "  - DOMAIN-SUFFIX,example3.com,REJECT\n  - MATCH,p\n");
        clock_t t0 = clock();
        cfg = pc_config_load(big, &err, &line);
        double tl = (double)(clock() - t0) / CLOCKS_PER_SEC;
        CHECK(cfg && cfg->n_rules == 50002, "50000 rules loaded in %.0f ms (%s)", tl * 1e3, err ? err : "ok");
        if (cfg) {
            int ok = 1;
            pc_match_t m = {0};
            m.domain = "a.d3.example3.com";  ok &= pc_route(cfg, &m, NULL) == 0;          /* rule 3 (p), before the late REJECT */
            m.domain = "x.example3.com";     ok &= pc_route(cfg, &m, NULL) == PC_TARGET_REJECT;
            m.domain = "host4.net";          ok &= pc_route(cfg, &m, NULL) == PC_TARGET_REJECT;
            m.domain = "host7.net";          ok &= pc_route(cfg, &m, NULL) == 0;
            m.domain = NULL; m.dst_ip = (22u << 24) | (0u << 16) | (2u << 8) | 9; ok &= pc_route(cfg, &m, NULL) == PC_TARGET_DIRECT;
            m.dst_ip = 0x7f000001;           ok &= pc_route(cfg, &m, NULL) == 0;          /* MATCH */
            t0 = clock();
            for (int i = 0; i < 100000; i++) { m.domain = "www.something.example5.org"; m.dst_ip = (uint32_t)i * 2654435761u; pc_route(cfg, &m, NULL); }
            double tr = (double)(clock() - t0) / CLOCKS_PER_SEC;
            CHECK(ok, "first match across 50000 indexed rules; %.2f us per lookup", tr * 1e6 / 100000);
            pc_config_free(cfg);
        }
        free(big);
    }

    /* Rule database (built by scripts/mkruledb.py from test/ruledb/, see run_unit.sh). */
    if (getenv("RULEDB")) {
        FILE *f = fopen(getenv("RULEDB"), "rb");
        static uint8_t db[1 << 20];
        size_t n = f ? fread(db, 1, sizeof(db), f) : 0;
        if (f) fclose(f);
        CHECK(pc_ruledb_attach(db, n) == 0 && pc_ruledb_sections() == 4, "rule database attached (%d sections)", pc_ruledb_sections());
        const char *c3 =
            "proxies:\n  - {name: p, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\n"
            "rule-providers:\n  ads: {type: http, behavior: classical, url: http://x, path: ./ads.yaml}\n"
            "rules:\n  - RULE-SET,ads,REJECT\n  - GEOSITE,sites,DIRECT\n  - GEOIP,TEST,p\n  - GEOIP,nowhere,REJECT\n  - MATCH,DIRECT\n";
        cfg = pc_config_load(c3, &err, &line);
        CHECK(cfg && cfg->n_skipped == 1, "GEOIP / GEOSITE / RULE-SET rules (%s, %d skipped)", err ? err : "ok", cfg ? cfg->n_skipped : -1);
        if (cfg) {
            struct { const char *d; uint32_t ip; int want; } t[] = {
                {"a.b.rs-blocked.test", 1, PC_TARGET_REJECT}, {"rs-blocked.test", 1, PC_TARGET_REJECT},
                {"exact.rs.test", 1, PC_TARGET_REJECT}, {"x.exact.rs.test", 1, PC_TARGET_DIRECT},
                {NULL, 0xc0000205, PC_TARGET_REJECT}, {NULL, 0xcb007150, PC_TARGET_REJECT},   /* ip:ads */
                {"www.example.cn", 1, PC_TARGET_DIRECT}, {"only.example.org", 0xc6336401, PC_TARGET_DIRECT},
                {"x.only.example.org", 0xc6336401, 0}, {"sub.example.net", 1, PC_TARGET_DIRECT},
                {"china.test", 1, PC_TARGET_DIRECT},
                {NULL, 0xc63364ff, 0}, {NULL, 0x64400001, 0}, {NULL, 0x647fffff, 0}, {NULL, 0x64800000, PC_TARGET_DIRECT},
                {NULL, 0xcb0071ff, 0}, {NULL, 0xcb00713f, PC_TARGET_DIRECT}, {NULL, 0x01020304, PC_TARGET_DIRECT},
            };
            int ok = 1;
            for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
                pc_match_t m = {t[i].d, t[i].ip, 0, 80, 0, NULL};
                int r = pc_route(cfg, &m, NULL);
                if (r != t[i].want) { printf("  case %zu (%s %08x): %d, expected %d\n", i, t[i].d ? t[i].d : "-", (unsigned)t[i].ip, r, t[i].want); ok = 0; }
            }
            CHECK(ok, "database lookups: domain sets (suffix/full), merged IP ranges, rule order");
            pc_config_free(cfg);
        }
        pc_ruledb_attach(NULL, 0);
    }

    char host[256];
    const char *http = "GET /x HTTP/1.1\r\nUser-Agent: t\r\nHost: Example.COM:8080\r\n\r\n";
    CHECK(pc_sniff_host((const uint8_t *)http, strlen(http), host, sizeof(host)) == 1 && !strcmp(host, "Example.COM"),
          "http host (%s)", host);
    CHECK(pc_sniff_host((const uint8_t *)http, 10, host, sizeof(host)) == -1, "http partial -> need more");
    CHECK(pc_sniff_host((const uint8_t *)"SSH-2.0-OpenSSH", 15, host, sizeof(host)) == 0, "ssh -> not sniffable");
    if (argc > 1) {
        FILE *f = fopen(argv[1], "rb"); uint8_t ch[4096]; size_t n = fread(ch, 1, sizeof(ch), f); fclose(f);
        CHECK(pc_sniff_host(ch, n, host, sizeof(host)) == 1 && !strcmp(host, "www.google.com"),
              "tls sni (%s, %zu byte ClientHello)", host, n);
        CHECK(pc_sniff_host(ch, 100, host, sizeof(host)) == -1, "tls partial -> need more");
    }
    const char *bad = "proxies:\n  - {name: x, type: vmess9, server: a, port: 1}\n";
    CHECK(pc_config_load(bad, &err, &line) == NULL, "unknown type rejected (%s)", err);
    bad = "rules:\n  - MATCH,nowhere\n";
    CHECK(pc_config_load(bad, &err, &line) == NULL, "unknown rule target rejected (%s)", err);
    {   /* VLESS + REALITY: options, refusals, and the ClientHello it sends (parsed by the sniffer). */
        const char *vl =
            "proxies:\n"
            "  - name: vr\n"
            "    type: vless\n"
            "    server: 1.2.3.4\n"
            "    port: 443\n"
            "    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n"
            "    tls: true\n"
            "    flow: \"\"\n"
            "    servername: www.example.com\n"
            "    client-fingerprint: chrome\n"
            "    reality-opts:\n"
            "      public-key: B4W8Ck_QdPiNirqjbfkHH4RSuouYqq1c-HlbN1b5ch4\n"
            "      short-id: 0123456789abcdef\n"
            "rules:\n  - MATCH,vr\n";
        pc_config_t *v = pc_config_load(vl, &err, &line);
        CHECK(v && v->n_outbounds == 1 && !strcmp(v->outbounds[0].proto->type, "vless"), "vless + reality-opts parse (%s)", v ? "ok" : err);
        if (v) {
            const pc_proto_t *pr = v->outbounds[0].proto;
            void *ss = malloc(pr->sess_size);
            pc_target_t t = {.atyp = PC_ATYP_DOMAIN, .alen = 11, .port = 443};
            memcpy(t.addr, "example.org", 11);
            uint8_t chb[2048], *o2; size_t ol;
            int ok = pr->init(ss, &v->outbounds[0], &t) == 0;
            size_t n = ok ? pr->tx(ss, NULL, 0, chb, sizeof(chb)) : 0;
            int r = n ? pc_sniff_host(chb, n, host, sizeof(host)) : -9;
            CHECK(n > 512 && n < 1024 && chb[0] == 0x16 && r == 1 && !strcmp(host, "www.example.com") && chb[43] == 32,
                  "vless ClientHello: %zu bytes, SNI %s (sniffer %d)", n, r == 1 ? host : "-", r);
            CHECK(pr->tx(ss, NULL, 0, chb, sizeof(chb)) == 0 && pr->tx_max(ss, 4096) == 0 && pr->rx_need(ss) == 5,
                  "vless: one ClientHello, then waits for the server");
            uint8_t sh[5] = {0x16, 3, 3, 0, 10}, body[10] = {2, 0, 0, 6, 3, 3, 0, 0, 0, 0};
            CHECK(pr->rx(ss, sh, 5, &o2, &ol) == 5 && pr->rx(ss, body, 10, &o2, &ol) < 0, "vless: malformed ServerHello refused");
            pc_sess_fini(pr, ss); free(ss);
            pc_config_free(v);
        }
        static const char *const vbad[][2] = {
            {"flow: xtls-rprx-direct", "flow"}, {"servername: www.example.com", "public-key"},
            {"reality-opts: {public-key: abc, short-id: 01}", "public-key"},
            {"reality-opts: {public-key: B4W8Ck_QdPiNirqjbfkHH4RSuouYqq1c-HlbN1b5ch4, short-id: 0g}", "short-id"},
        };
        for (int i = 0; i < 4; i++) {
            char b[512];
            snprintf(b, sizeof(b), "proxies:\n  - {name: vr, type: vless, server: a, port: 1, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, %s}\n", vbad[i][0]);
            pc_config_t *x = pc_config_load(b, &err, &line);
            CHECK(!x && strstr(err, vbad[i][1]), "vless refused: %s (%s)", vbad[i][0], x ? "loaded" : err);
            if (x) pc_config_free(x);
        }
    }
    {   /* dialer-proxy: chained outbounds (one level), the target resolved through its group. */
        const char *ch =
            "proxies:\n"
            "  - {name: jp1, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a}\n"
            "  - {name: jp2, type: ss, server: 1.1.1.2, port: 2, cipher: aes-128-gcm, password: a}\n"
            "  - {name: home, type: ss, server: home.example.org, port: 3, cipher: aes-128-gcm, password: b, dialer-proxy: relay}\n"
            "  - {name: home2, type: ss, server: 2.2.2.2, port: 4, cipher: aes-128-gcm, password: b, underlying-proxy: jp2}\n"
            "proxy-groups:\n"
            "  - {name: relay, type: fallback, proxies: [jp1, jp2]}\n"
            "  - {name: AI, type: select, proxies: [home, REJECT]}\n"
            "rules:\n"
            "  - DOMAIN-SUFFIX,claude.ai,AI\n"
            "  - MATCH,DIRECT\n";
        pc_config_t *c = pc_config_load(ch, &err, &line);
        CHECK(c && c->outbounds[2].dialer == PC_MAX_OUTBOUNDS + 0 + 1 && c->outbounds[3].dialer == 1 + 1 &&
              !c->outbounds[0].dialer && !c->outbounds[1].dialer, "dialer-proxy / underlying-proxy parse (%s)", err ? err : "ok");
        if (c) {
            CHECK(route(c, "claude.ai", 0) == 2, "rule -> AI -> home (the chained outbound)");
            CHECK(pc_target_outbound(c, c->outbounds[2].dialer - 1) == 0, "its dialer target: relay -> jp1");
            CHECK(pc_group_select(c, "relay", "jp2") == 0 && pc_target_outbound(c, c->outbounds[2].dialer - 1) == 1,
                  "relay -> jp2 after a selection");
            pc_config_free(c);
        }
        static const char *bad[] = {
            /* Unknown target, DIRECT, a chained proxy as dialer, a group containing one, itself. */
            "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: nope}\n",
            "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: DIRECT}\n",
            "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a}\n"
            "  - {name: b, type: ss, server: 1.1.1.2, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: a}\n"
            "  - {name: c, type: ss, server: 1.1.1.3, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: b}\n",
            "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: g}\n"
            "proxy-groups:\n  - {name: g, type: select, proxies: [a]}\n",
            "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: a, dialer-proxy: a}\n",
        };
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            pc_config_t *b = pc_config_load(bad[i], &err, &line);
            CHECK(!b, "dialer-proxy refused %u (%s)", i, err ? err : "accepted");
            if (b) pc_config_free(b);
        }
    }
    printf("RESULT: %s\n", fails ? "FAIL" : "ALL PASS");
    return fails != 0;
}
