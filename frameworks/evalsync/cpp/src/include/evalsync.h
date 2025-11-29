#ifndef EVALSYNC_H
#define EVALSYNC_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int evalsync_init(const char* experiment_id, const char* client_id, bool verbose);
int evalsync_init_env();
int evalsync_ready();
int evalsync_start();
int evalsync_stop();
int evalsync_abort();
int evalsync_wait_for_start();
int evalsync_wait_for_stop();

#ifdef __cplusplus
}
#endif

#endif // EVALSYNC_H