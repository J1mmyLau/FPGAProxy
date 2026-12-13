/*
 * Keys SW0-3 of the XI050B4 carrier (CSR keys_in, 1 = pressed; hw/common.py add_keys), polled every
 * KEY_TICK_MS and debounced (KEY_DEBOUNCE equal samples):
 *
 *   SW0  short   mode rule <-> direct (every connection DIRECT; PATCH /configs "mode" likewise)
 *   SW1  short   main proxy group (the select group "PROXY", else the first select group): next member
 *        long    main proxy group: back to its first member
 *   SW2  short   find the ports' roles again (portdet.c)
 *        long    swap the ports by hand (kept until a link comes back or SW2 short)
 *   SW3  long    (KEY_REBOOT_MS) reboot the SoC; held while booting: safe mode (keys_safe_mode(),
 *                the built-in configuration instead of the stored one)
 *
 * A press is short when released before KEY_LONG_MS; a long action fires as soon as the time is
 * reached (a key without one does its short action on release). Each action flashes the blue LEDs
 * (i9_led_ack) and is printed ("keys: ..."). In simulation the keys are a register the control API
 * sets (PUT /keys), for the end-to-end tests.
 */
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include "lwip/timeouts.h"
#include "router.h"
#include <generated/csr.h>

#ifdef CSR_KEYS_BASE

#define KEY_TICK_MS   20
#define KEY_DEBOUNCE  3
#ifndef KEY_LONG_MS
#define KEY_LONG_MS   1500
#endif
#ifndef KEY_REBOOT_MS
#define KEY_REBOOT_MS 3000
#endif

static uint8_t stable, cand, cnt, long_done;
static uint32_t t_down[4], n_events;
static char last[80];

static void note(const char *fmt, const char *a, const char *b) {
    snprintf(last, sizeof(last), fmt, a, b);
    printf("keys: %s\n", last);
    n_events++;
    i9_led_ack();
}

/* The main proxy group: the select group named "proxy" (any case), else the first select group. */
static pc_group_t *main_group(pc_config_t *c) {
    pc_group_t *first = NULL;
    for (int i = 0; i < c->n_groups; i++) {
        pc_group_t *g = &c->groups[i];
        if (g->kind != PC_GROUP_SELECT || !g->n) continue;
        if (!first) first = g;
        const char *p = g->name, *q = "proxy";
        while (*p && *q && tolower((unsigned char)*p) == *q) p++, q++;
        if (!*p && !*q) return g;
    }
    return first;
}

static void group_step(int to_first) {
    cfg_gen_t *gen = cfg_current();
    pc_group_t *g = gen ? main_group(gen->cfg) : NULL;
    if (!g) { note("SW1: no select group%s%s", "", ""); return; }
    g->selected = to_first ? 0 : (uint8_t)((g->selected + 1) % g->n);
    note("SW1: %s -> %s", g->name, pc_target_name(gen->cfg, g->members[g->selected]));
}

static void do_reboot(void *arg) {
    (void)arg;
#ifdef CSR_CTRL_RESET_ADDR
    ctrl_reset_write(1);
#endif
}

static void short_press(int k) {
    switch (k) {
    case 0: {
        cfg_gen_t *gen = cfg_current();
        if (!gen) return;
        gen->cfg->mode_direct ^= 1;
        note("SW0: mode %s%s", gen->cfg->mode_direct ? "direct" : "rule", "");
        break;
    }
    case 1: group_step(0); break;
    case 2: portdet_recheck(); note("SW2: finding the ports' roles again%s%s", "", ""); break;
    default: break;
    }
}

static void long_press(int k) {
    switch (k) {
    case 1: group_step(1); break;
    case 2: portdet_force_swap(); note("SW2: ports swapped by hand (WAN on PHY %s)%s", portdet_swapped() ? "0" : "1", ""); break;
    case 3:
        note("SW3: reboot%s%s", "", "");
        sys_timeout(200, do_reboot, NULL);          /* (The console line out first.) */
        break;
    default: break;
    }
}

static uint32_t long_ms(int k) { return k == 3 ? KEY_REBOOT_MS : k == 0 ? 0 : KEY_LONG_MS; }

static void tick(void *arg) {
    (void)arg;
    uint8_t raw = keys_in_read() & 15;
    uint32_t now = i9_now_ms();
    if (raw != cand) { cand = raw; cnt = 0; }
    else if (cnt < KEY_DEBOUNCE && ++cnt == KEY_DEBOUNCE && cand != stable) {
        uint8_t down = cand & ~stable, up = stable & ~cand;
        stable = cand;
        for (int k = 0; k < 4; k++) {
            uint8_t b = (uint8_t)(1u << k);
            if (down & b) { t_down[k] = now; long_done &= (uint8_t)~b; }
            if ((up & b) && !(long_done & b)) short_press(k);
        }
    }
    for (int k = 0; k < 4; k++) {
        uint8_t b = (uint8_t)(1u << k);
        if ((stable & b) && !(long_done & b) && long_ms(k) && now - t_down[k] >= long_ms(k)) {
            long_done |= b;
            long_press(k);
        }
    }
    sys_timeout(KEY_TICK_MS, tick, NULL);
}

void keys_start(void) {
    stable = cand = keys_in_read() & 15;            /* (Keys held at boot: no press until released.) */
    long_done = stable;
    sys_timeout(KEY_TICK_MS, tick, NULL);
}

/* SW3 held while booting (sampled for 100 ms): use the built-in configuration. */
int keys_safe_mode(void) {
    uint32_t t0 = i9_now_ms();
    while (i9_now_ms() - t0 < 100)
        if (!(keys_in_read() & 8)) return 0;
    return 1;
}

int keys_set_sim(int mask) {
#ifdef CSR_KEYS_SIM_ADDR
    keys_sim_write((uint32_t)mask & 15);
    return 0;
#else
    (void)mask;
    return -1;
#endif
}

size_t keys_json(char *out, size_t cap) {
    char esc[sizeof(last) * 2];
    size_t j = 0;
    for (size_t i = 0; last[i] && j + 2 < sizeof(esc); i++) {
        if (last[i] == '"' || last[i] == '\\') esc[j++] = '\\';
        esc[j++] = last[i];
    }
    esc[j] = 0;
    int n = snprintf(out, cap, "{\"pressed\":%u,\"events\":%lu,\"last\":\"%s\"}",
                     (unsigned)stable, (unsigned long)n_events, esc);
    return n < 0 ? 0 : (size_t)n >= cap ? cap - 1 : (size_t)n;
}

#else   /* No keys. */

void keys_start(void) {}
int keys_safe_mode(void) { return 0; }
int keys_set_sim(int mask) { (void)mask; return -1; }
size_t keys_json(char *out, size_t cap) { int n = snprintf(out, cap, "{\"pressed\":0,\"events\":0,\"last\":\"\"}"); return n < 0 ? 0 : (size_t)n; }

#endif
