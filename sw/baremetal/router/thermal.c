/*
 * Thermal protection: the FPGA's die temperature (XADC, sampled continuously by the hardware).
 *
 * The i9plus's XC7A50T is a commercial grade part (junction 0..85 C). With the configured limit L
 * (router key "thermal-limit", default 80 C):
 *   >= L - 5  warm       reported (log line), no action
 *   >= L      throttled  the main loop runs half of every 20 ms window and sleeps (WFI) the rest
 *   >= L + 5  critical   it runs a fifth of each window
 * Leaving a state takes 5 C below its threshold (hysteresis). While the CPU sleeps, frames wait in
 * the MAC's RX buffers (and are dropped when they fill): TCP senders slow down, the CPU, the crypto
 * engines and the SDRAM work less. The NAT fast path forwards in hardware whatever the state.
 * Readings: statistics line, control API GET /thermal.
 */
#include <stdio.h>
#include <string.h>
#include <generated/csr.h>
#include <generated/soc.h>
#include "router.h"
#include "thermal.h"

#ifdef CSR_XADC_BASE

#define POLL_MS     50          /* Temperature sampling (filtered: about 200 ms time constant). */
#define WINDOW_MS   20          /* Duty cycle window while throttled. */
#define HYST_MC     5000        /* Hysteresis, milli-C. */
#define LIMIT_DEF   80

enum { T_NORMAL, T_WARM, T_THROTTLED, T_CRITICAL };
static const char *const state_name[] = {"normal", "warm", "throttled", "critical"};
static const uint8_t duty_pct[] = {100, 100, 50, 20};

static int      state, have;
static int32_t  mc, mc_max;                  /* Filtered temperature, highest; milli-C. */
static uint32_t last_poll, n_events;
static uint64_t win_t0, slept_cycles;

static int32_t raw_to_mc(uint32_t raw) { return (int32_t)(raw * 503975u / 4096u) - 273150; }
static uint32_t vccint_mv(void) { return xadc_vccint_read() * 3000u / 4096u; }

static int limit_c(void) {
    cfg_gen_t *g = cfg_current();
    int l = g && g->cfg->thermal_limit ? g->cfg->thermal_limit : LIMIT_DEF;
    return l;
}

static void fmt_c(char *b, size_t n, int32_t m) {
    int32_t a = m < 0 ? -m : m;
    snprintf(b, n, "%s%ld.%ld", m < 0 ? "-" : "", (long)(a / 1000), (long)(a % 1000 / 100));
}

/* State for a temperature, from the thresholds (milli-C). */
static int level_of(int32_t t, int lim) {
    int32_t l = lim * 1000;
    if (t >= l + 5000) return T_CRITICAL;
    if (t >= l) return T_THROTTLED;
    if (t >= l - 5000) return T_WARM;
    return T_NORMAL;
}

static void evaluate(void) {
    int lim = limit_c(), up = level_of(mc, lim), down = level_of(mc + HYST_MC, lim), next = state;
    if (up > state) next = up;                       /* Up at once. */
    else if (down < state) next = down;              /* Down: 5 C below the threshold. */
    if (next == state) return;
    if (next >= T_THROTTLED && state < T_THROTTLED) { n_events++; win_t0 = i9_cycles(); }
    char t[16];
    fmt_c(t, sizeof(t), mc);
    printf("thermal: %s C: %s -> %s (limit %d C)\n", t, state_name[state], state_name[next], lim);
    state = next;
}

static void sample(int force) {
    int32_t t = raw_to_mc(xadc_temperature_read());
    if (!have || force) { mc = t; have = 1; }
    else mc += (t - mc) / 4;
    if (mc > mc_max) mc_max = mc;
    evaluate();
}

void thermal_poll(void) {
    uint32_t now = i9_now_ms();
    if (have && now - last_poll < POLL_MS) return;
    last_poll = now;
    sample(0);
}

void thermal_idle(void) {
    if (state < T_THROTTLED) return;
    uint64_t now = i9_cycles(), win = (uint64_t)WINDOW_MS * (CONFIG_CLOCK_FREQUENCY / 1000);
    if (now - win_t0 >= win) { win_t0 = now; return; }                 /* (A new window.) */
    if (now - win_t0 < win * duty_pct[state] / 100) return;           /* Within its active part. */
    uint64_t end = win_t0 + win;
    i9_sleep_until(end);
    slept_cycles += i9_cycles() - now;
    win_t0 = end;
}

void thermal_stats(void) {
    char t[16], x[16];
    fmt_c(t, sizeof(t), mc); fmt_c(x, sizeof(x), mc_max);
    uint32_t mv = vccint_mv();
    printf("thermal: %s C (max %s), VCCINT %lu.%02lu V, %s, limit %d C, throttled %lu times, %lu ms asleep\n",
           t, x, (unsigned long)(mv / 1000), (unsigned long)(mv % 1000 / 10), state_name[state], limit_c(),
           (unsigned long)n_events, (unsigned long)(slept_cycles / (CONFIG_CLOCK_FREQUENCY / 1000)));
}

size_t thermal_json(char *out, size_t cap) {
    char t[16], x[16];
    fmt_c(t, sizeof(t), mc); fmt_c(x, sizeof(x), mc_max);
    uint32_t mv = vccint_mv();
    int n = snprintf(out, cap, "{\"temperature\":%s,\"max\":%s,\"vccint\":%lu.%03lu,\"state\":\"%s\",\"limit\":%d,"
                     "\"throttleEvents\":%lu,\"sleptMs\":%lu}", t, x, (unsigned long)(mv / 1000),
                     (unsigned long)(mv % 1000), state_name[state], limit_c(), (unsigned long)n_events,
                     (unsigned long)(slept_cycles / (CONFIG_CLOCK_FREQUENCY / 1000)));
    return n < 0 ? 0 : (size_t)n >= cap ? cap - 1 : (size_t)n;
}

int thermal_set_sim(int c) {
#ifdef CSR_XADC_SIM_TEMPERATURE_ADDR
    uint32_t k = (uint32_t)(c * 1000 + 273150);      /* milli-K (c: -273..400) */
    xadc_sim_temperature_write((k * 4096u + 503975u / 2) / 503975u);
    sample(1);                                       /* At once, unfiltered. */
    return 0;
#else
    (void)c;
    return -1;
#endif
}

#else   /* No XADC. */

void thermal_poll(void) {}
void thermal_idle(void) {}
void thermal_stats(void) {}
size_t thermal_json(char *out, size_t cap) { return (size_t)snprintf(out, cap, "{}"); }
int thermal_set_sim(int c) { (void)c; return -1; }

#endif
