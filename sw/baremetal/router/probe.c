/*
 * Health checks of the outbounds of url-test / fallback proxy groups.
 *
 * A check: a TCP connection to the outbound's server and, through the protocol, a request for the
 * group's URL ("GET <path>"; plain HTTP: an https URL is checked on port 80, there is no TLS
 * here). Its delay is the time from the connect to the first byte of the reply the protocol
 * decodes; no reply within the group's `timeout`: dead. A round checks every outbound that such a
 * group can select (also through a group nested in it), PROBES_MAX at a time, every `interval`
 * (the smallest of these groups'), and also soon after a new configuration or a failed proxy
 * connection. pc_group_autoselect() updates the selections at the end of a round, and right after a
 * check that failed (a fallback leaves a dead member at once).
 *
 * Runs from proxy_poll() (main loop, like the connection pumps: the protocol codecs may use the
 * AEAD engines); the lwIP callbacks only keep the bytes received.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "lwip/tcp.h"
#include "router.h"
#include "pc_proto.h"

#define PROBES_MAX     4
#define RB_SIZE        4096          /* Reply bytes kept for decoding (a 204's first chunk fits). */
#define REQ_MAX        320
#ifndef PROBE_FIRST_MS                /* (The simulation, ~1000x slower, makes them shorter.) */
#define PROBE_FIRST_MS 5000
#define PROBE_EARLY_MS 3000
#endif
#define FIRST_MS       PROBE_FIRST_MS /* First round: this long after the WAN is up. */
#define EARLY_MS       PROBE_EARLY_MS /* A round this soon after a new configuration, */
#define KICK_GAP_MS    30000         /* or a failed connection, but not more often than this. */
#define RETRY_MS       30000         /* Some outbound could not be checked: next round. */

typedef struct probe {
    struct tcp_pcb   *pcb;
    void             *sess;
    const pc_proto_t *proto;
    int               ob;
    uint32_t          t0, deadline;
    uint16_t          req_len, sent, have, rb_cap;
    uint8_t           connected, closed, failed, overflow;
    char              req[REQ_MAX];
    uint8_t           rb[];           /* rb_cap bytes: RB_SIZE, or the protocol's largest first step. */
} probe_t;

static probe_t   *slot[PROBES_MAX];
static cfg_gen_t *rgen;                         /* Generation being checked (held); NULL: no round. */
static uint8_t    todo[PC_MAX_OUTBOUNDS];       /* 1 + index of the group whose URL checks it. */
static uint32_t   next_round, last_kick, gen_seen, wan_since;
static int        kicked;
static uint8_t    retry, scheduled;
static uint8_t    enc[1536];
static uint32_t   n_rounds, n_checks, n_ok, n_dead, n_switches;

static int parse_url(const char *u, char *host, size_t cap, uint16_t *port, const char **path) {
    int tls = 0;
    *port = 80;
    if (!strncmp(u, "http://", 7)) u += 7;
    else if (!strncmp(u, "https://", 8)) { u += 8; tls = 1; }
    const char *e = u;
    while (*e && *e != '/' && *e != ':') e++;
    if (e == u || (size_t)(e - u) >= cap) return -1;
    memcpy(host, u, (size_t)(e - u));
    host[e - u] = 0;
    if (*e == ':') {
        uint32_t p = 0;
        for (e++; *e >= '0' && *e <= '9' && p <= 65535; e++) p = p * 10 + (uint32_t)(*e - '0');
        if (!p || p > 65535) return -1;
        if (!tls) *port = (uint16_t)p;
    }
    *path = *e == '/' ? e : "/";
    return 0;
}

static void probe_free(int i) {
    probe_t *p = slot[i];
    if (!p) return;
    if (p->pcb) {
        tcp_arg(p->pcb, NULL); tcp_recv(p->pcb, NULL); tcp_err(p->pcb, NULL); tcp_sent(p->pcb, NULL);
        tcp_abort(p->pcb);
    }
    if (p->sess) { pc_sess_fini(p->proto, p->sess); pc_free(p->sess); }
    pc_free(p);
    slot[i] = NULL;
}

/* lwIP callbacks: only note what happened. */
static err_t p_connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    probe_t *p = arg;
    (void)pcb;
    if (p) { if (err == ERR_OK) p->connected = 1; else p->failed = 1; }
    return ERR_OK;
}

static err_t p_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *b, err_t err) {
    probe_t *p = arg;
    (void)err;
    if (!b) { if (p) p->closed = 1; return ERR_OK; }
    if (p) {
        u16_t n = b->tot_len;
        if (n > p->rb_cap - p->have) { n = (u16_t)(p->rb_cap - p->have); p->overflow = 1; }
        pbuf_copy_partial(b, p->rb + p->have, n, 0);
        p->have = (uint16_t)(p->have + n);
    }
    tcp_recved(pcb, b->tot_len);
    pbuf_free(b);
    return ERR_OK;
}

static void p_err(void *arg, err_t err) {
    probe_t *p = arg;
    (void)err;
    if (p) { p->pcb = NULL; p->failed = 1; }      /* (Freed by lwIP.) */
}

static void switched(const pc_config_t *c, int k, uint16_t d) {
    const pc_group_t *g = &c->groups[k];
    n_switches++;
    printf("probe: %s -> %s (%u ms)\n", g->name, pc_target_name(c, g->members[g->selected]), d);
}

static void finish(int i, int ok) {
    probe_t *p = slot[i];
    uint32_t d = i9_now_ms() - p->t0;
    rgen->ob_delay[p->ob] = ok ? (uint16_t)(d < 1 ? 1 : d > 60000 ? 60000 : d) : PC_DELAY_DEAD;
    n_checks++;
    if (ok) n_ok++; else n_dead++;
    probe_free(i);
    if (!ok) pc_group_autoselect(rgen->cfg, rgen->ob_delay, switched);  /* (Away from it now.) */
}

/* The request, encoded (after the protocol's own bytes, e.g. a handshake, if it has any). */
static int send_more(probe_t *p) {
    while (p->sent < p->req_len && tcp_sndbuf(p->pcb) >= sizeof(enc) && tcp_sndqueuelen(p->pcb) < TCP_SND_QUEUELEN / 2) {
        size_t m = p->proto->tx_max(p->sess, sizeof(enc)), o;
        if (m == PC_PASS) {
            if (tcp_write(p->pcb, p->req + p->sent, p->req_len - p->sent, TCP_WRITE_FLAG_COPY) != ERR_OK) return -1;
            p->sent = p->req_len;
            break;
        }
        if (!m) {
            if (!(o = p->proto->tx(p->sess, NULL, 0, enc, sizeof(enc)))) break;   /* Waits for a reply. */
        } else {
            size_t take = p->req_len - p->sent < m ? p->req_len - p->sent : m;
            if (!(o = p->proto->tx(p->sess, (const uint8_t *)p->req + p->sent, take, enc, sizeof(enc)))) return -1;
            p->sent = (uint16_t)(p->sent + take);
        }
        if (tcp_write(p->pcb, enc, (u16_t)o, TCP_WRITE_FLAG_COPY) != ERR_OK) return -1;
    }
    tcp_output(p->pcb);
    return 0;
}

static void step(int i) {
    probe_t *p = slot[i];
    if (p->failed) { finish(i, 0); return; }
    if (p->connected && p->sent < p->req_len && send_more(p) < 0) { finish(i, 0); return; }
    while (p->have) {
        size_t need = p->proto->rx_need(p->sess);
        if (need == PC_PASS) { finish(i, 1); return; }
        size_t take = need ? need : p->have;
        if (take > p->have) {
            if (need > p->rb_cap || p->overflow) { finish(i, 0); return; }  /* (Not expected.) */
            break;
        }
        uint8_t *out = NULL;
        size_t olen = 0;
        long used = p->proto->rx(p->sess, p->rb, take, &out, &olen);
        if (used < 0) { finish(i, 0); return; }               /* Wrong key, garbled reply. */
        if (olen) { finish(i, 1); return; }                    /* The site's first bytes. */
        if (!used) break;
        memmove(p->rb, p->rb + used, p->have - (size_t)used);
        p->have = (uint16_t)(p->have - used);
        if (p->connected && p->sent < p->req_len && send_more(p) < 0) { finish(i, 0); return; }
    }
    if (p->closed || (int32_t)(i9_now_ms() - p->deadline) >= 0) finish(i, 0);
}

/* 1: started, 0: cannot be checked now (retry later), -1: dead. */
static int start(int i, int ob, int k) {
    const pc_config_t *c = rgen->cfg;
    const pc_outbound_t *o = &c->outbounds[ob];
    const pc_group_t *g = &c->groups[k];
    char host[96];
    uint16_t port;
    const char *path;
    if (!rgen->ob_ok[ob]) return 0;                               /* Server name not resolved yet. */
    if (parse_url(g->url, host, sizeof(host), &port, &path) < 0 &&
        parse_url(PC_CHECK_URL, host, sizeof(host), &port, &path) < 0) return 0;
    size_t cap = o->proto->rx_step_max + 1024 > RB_SIZE ? o->proto->rx_step_max + 1024 : RB_SIZE;
    probe_t *p = pc_alloc(offsetof(probe_t, rb) + cap);
    if (!p) return 0;
    memset(p, 0, offsetof(probe_t, rb));
    p->rb_cap = (uint16_t)cap;
    slot[i] = p;
    p->ob = ob;
    p->proto = o->proto;
    p->sess = pc_alloc(o->proto->sess_size);
    pc_target_t dst;
    memset(&dst, 0, sizeof(dst));
    dst.atyp = PC_ATYP_DOMAIN;
    dst.alen = (uint8_t)strlen(host);
    memcpy(dst.addr, host, dst.alen);
    dst.port = port;
    if (!p->sess || o->proto->init(p->sess, o, &dst) < 0) { probe_free(i); return 0; }  /* (Clock not set.) */
    char hp[8] = "";
    if (port != 80) snprintf(hp, sizeof(hp), ":%u", port);
    int n = snprintf(p->req, REQ_MAX, "GET %s HTTP/1.1\r\nHost: %s%s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                     path, host, hp);
    if (n <= 0 || n >= REQ_MAX) { probe_free(i); return -1; }
    p->req_len = (uint16_t)n;
    if (!(p->pcb = tcp_new())) { probe_free(i); return 0; }
    tcp_arg(p->pcb, p);
    tcp_recv(p->pcb, p_recv);
    tcp_err(p->pcb, p_err);
    tcp_nagle_disable(p->pcb);
    p->t0 = i9_now_ms();
    p->deadline = p->t0 + g->timeout;
    if (tcp_connect(p->pcb, &rgen->ob_ip[ob], o->port, p_connected) != ERR_OK) { probe_free(i); return 0; }
    return 1;
}

static int next_todo(void) {
    for (int t = 0; t < rgen->cfg->n_outbounds; t++) if (todo[t]) return t;
    return -1;
}

static void mark(const pc_config_t *c, int t, int k, int depth) {
    if (t >= 0 && t < c->n_outbounds) {           /* (Chained ones: not checked, "alive".) */
        if (!todo[t] && !c->outbounds[t].dialer) todo[t] = (uint8_t)(k + 1);
        return;
    }
    if (t >= PC_MAX_OUTBOUNDS && depth < 8) {
        const pc_group_t *g = &c->groups[t - PC_MAX_OUTBOUNDS];
        for (int i = 0; i < g->n; i++) mark(c, g->members[i], k, depth + 1);
    }
}

/* Outbounds to check; returns the round interval (s), 0 when no group needs checks. */
static uint32_t plan(const pc_config_t *c) {
    uint32_t iv = 0;
    memset(todo, 0, sizeof(todo));
    for (int k = 0; k < c->n_groups; k++) {
        const pc_group_t *g = &c->groups[k];
        if (g->kind == PC_GROUP_SELECT) continue;
        if (!iv || g->interval < iv) iv = g->interval;
        for (int i = 0; i < g->n; i++) mark(c, g->members[i], k, 0);
    }
    return iv;
}

static void round_end(int aborted) {
    uint32_t now = i9_now_ms();
    for (int i = 0; i < PROBES_MAX; i++) probe_free(i);
    if (!aborted) {
        int alive = 0, dead = 0;
        uint16_t lo = PC_DELAY_DEAD, hi = 0;
        for (int t = 0; t < rgen->cfg->n_outbounds; t++) {
            uint16_t d = rgen->ob_delay[t];
            if (d == PC_DELAY_DEAD) dead++;
            else if (d != PC_DELAY_UNTESTED) { alive++; if (d < lo) lo = d; if (d > hi) hi = d; }
        }
        pc_group_autoselect(rgen->cfg, rgen->ob_delay, switched);       /* With all the round's delays. */
        printf("probe: round %lu: %d alive (%u..%u ms), %d dead%s\n", (unsigned long)n_rounds, alive,
               alive ? lo : 0, hi, dead, retry ? ", some not checked yet" : "");
        if (retry && (int32_t)(next_round - (now + RETRY_MS)) > 0) next_round = now + RETRY_MS;
    }
    cfg_release(rgen);
    rgen = NULL;
}

void probe_poll(int wan_ready) {
    cfg_gen_t *g = cfg_current();
    uint32_t now = i9_now_ms();
    if (rgen && rgen != g) round_end(1);              /* Replaced: check the new one soon. */
    if (!wan_ready) wan_since = 0;
    else if (!wan_since) wan_since = now | 1;
    if (!rgen) {
        if (!g || !wan_since) return;                  /* (Rounds start with the WAN up.) */
        if (g->id != gen_seen) {                       /* New configuration (or the first one). */
            gen_seen = g->id;
            next_round = now - wan_since < FIRST_MS ? wan_since + FIRST_MS : now + EARLY_MS;
            scheduled = 1;
        }
        if (!scheduled || (int32_t)(now - next_round) < 0) return;
        uint32_t iv = plan(g->cfg);
        if (!iv) { scheduled = 0; return; }           /* No url-test / fallback group. */
        rgen = g;
        cfg_hold(g);
        retry = 0;
        n_rounds++;
        next_round = now + iv * 1000;
    }
    int busy = 0;
    for (int i = 0; i < PROBES_MAX; i++) {
        if (slot[i]) step(i);
        while (!slot[i]) {
            int t = next_todo();
            if (t < 0) break;
            int k = todo[t] - 1, r;
            todo[t] = 0;
            if ((r = start(i, t, k)) == 0) retry = 1;
            else if (r < 0) rgen->ob_delay[t] = PC_DELAY_DEAD;
        }
        if (slot[i]) busy = 1;
    }
    if (!busy && next_todo() < 0) round_end(0);
}

/* A proxy connection through an outbound failed: check soon (rate limited). */
void probe_kick(void) {
    uint32_t now = i9_now_ms();
    if (rgen || !scheduled || (kicked && now - last_kick < KICK_GAP_MS)) return;
    last_kick = now;
    kicked = 1;
    if ((int32_t)(next_round - (now + EARLY_MS)) > 0) next_round = now + EARLY_MS;
}

void probe_stats(void) {
    if (!n_rounds) return;
    printf("probe: %lu rounds, %lu checks (%lu ok, %lu dead), %lu switches\n", (unsigned long)n_rounds,
           (unsigned long)n_checks, (unsigned long)n_ok, (unsigned long)n_dead, (unsigned long)n_switches);
}
