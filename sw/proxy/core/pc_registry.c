/* proxy-core: compiled-in protocol plug-ins. Add new protocols here. Builds can leave out plug-ins
 * they do not need (the router firmware: PC_NO_SOCKS5 / PC_NO_HTTP / PC_NO_VLESS / PC_NO_TROJAN, see its Makefile). */
#include <string.h>
#include "pc_proto.h"

extern const pc_proto_t pc_proto_ss, pc_proto_vmess, pc_proto_vless, pc_proto_trojan, pc_proto_socks5, pc_proto_http;

static const pc_proto_t *const protocols[] = {
    &pc_proto_ss, &pc_proto_vmess,
#ifndef PC_NO_VLESS
    &pc_proto_vless,
#endif
#ifndef PC_NO_TROJAN
    &pc_proto_trojan,
#endif
#ifndef PC_NO_SOCKS5
    &pc_proto_socks5,
#endif
#ifndef PC_NO_HTTP
    &pc_proto_http,
#endif
};

const pc_proto_t *pc_proto_find(const char *type) {
    for (size_t i = 0; i < sizeof(protocols) / sizeof(protocols[0]); i++)
        if (!strcmp(protocols[i]->type, type)) return protocols[i];
    return NULL;
}

const char *pc_proto_list(void) {
    static char list[64];
    if (!list[0])
        for (size_t i = 0; i < sizeof(protocols) / sizeof(protocols[0]); i++) {
            if (i) strcat(list, ", ");
            strcat(list, protocols[i]->type);
        }
    return list;
}
