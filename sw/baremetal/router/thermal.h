/* Thermal protection (thermal.c): FPGA die temperature, main-loop duty cycle when hot. */
#ifndef THERMAL_H
#define THERMAL_H
#include <stddef.h>

void   thermal_poll(void);                    /* Main loop: sample (every 50 ms), update the state. */
void   thermal_idle(void);                    /* Main loop: sleep the throttled part of the window. */
void   thermal_stats(void);                   /* Statistics line. */
size_t thermal_json(char *out, size_t cap);   /* GET /thermal. */
int    thermal_set_sim(int celsius);          /* Simulation builds: set the reported temperature. */

#endif
