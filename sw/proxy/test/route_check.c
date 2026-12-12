/* Route names / addresses with the router's rule code: route_check <config.yaml> <ruledb.bin>
 * stdin lines "<name|-> <ipv4|->"; prints "<name> <ip> <rule target> <outbound>" (used by
 * scripts/surge_compare.py). Build on macOS (no getrandom):
 *   printf '#include <stdlib.h>\n#include <sys/types.h>\nstatic inline ssize_t getrandom(void *b, size_t n,
 *     unsigned f) { (void)f; arc4random_buf(b, n); return (ssize_t)n; }\n' > shim.h
 *   (and gen/pc_hw_regs.h as in run_unit.sh), then
 *   cc -O1 -w -include shim.h -Isw/proxy/core -Igen -o route_check sw/proxy/test/route_check.c \
 *     sw/proxy/core/{pc_crypto,pc_aes,pc_hash,pc_aead,proto_ss,proto_vmess,proto_socks,pc_registry,
 *     pc_config,pc_ruledb,pc_x25519}.c */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "pc_config.h"
#include "pc_ruledb.h"
int pc_prefer_hw = 0;
void pc_random(uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
void *pc_alloc(size_t n) { return malloc(n); }
void pc_free(void *p) { free(p); }
int64_t pc_time(void) { return (int64_t)time(NULL); }
static char *slurp(const char *p, size_t *n) {
    FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(1); }
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)l + 1); if (fread(b, 1, (size_t)l, f) != (size_t)l) exit(1); b[l] = 0; fclose(f);
    *n = (size_t)l; return b;
}
int main(int argc, char **argv) {
    size_t n, dn; const char *err; int line;
    char *text = slurp(argv[1], &n), *db = slurp(argv[2], &dn);
    if (pc_ruledb_attach(db, dn) != 0) { fprintf(stderr, "bad ruledb\n"); return 1; }
    pc_config_t *c = pc_config_load(text, &err, &line);
    if (!c) { fprintf(stderr, "config: %s at line %d\n", err, line); return 1; }
    char a[300], b[64];
    while (scanf("%299s %63s", a, b) == 2) {
        struct in_addr ia; uint32_t ip = 0;
        if (strcmp(b, "-") && inet_aton(b, &ia)) ip = ntohl(ia.s_addr);
        pc_match_t m = {strcmp(a, "-") ? a : NULL, ip, 0xc0a80a64, 443, 0};
        int rule; int t = pc_route(c, &m, &rule);
        printf("%s %s %s %s\n", a, b, rule >= 0 ? pc_target_name(c, c->rules[rule].target) : "(none)",
               pc_target_name(c, t));
    }
    return 0;
}
