#ifndef EVALSYNC_H
#define EVALSYNC_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int evalsync_init(const char* experiment_id, const char* client_id, bool verbose);
int evalsync_init_env();
// Close on the owning thread before _exit; drain pending sends with the
// existing 1000ms socket linger. Idempotent; not a manager acknowledgement.
int evalsync_fini();
int evalsync_ready();
int evalsync_start();
int evalsync_stop();  // Transition to DONE (requires measurement_end)
int evalsync_abort();
int evalsync_wait_for_start();
int evalsync_wait_for_stop();

// Measurement phase API - call these after warmup to enable precise timing
int evalsync_measure_start();  // Transition to MEASURING state (after warmup)
int evalsync_measure_end();    // Transition from MEASURING to MEASURE_DONE

#ifdef __cplusplus
}
#endif

#endif // EVALSYNC_H
