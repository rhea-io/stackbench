#ifndef H2O_WORKER_H
#define H2O_WORKER_H

#include <stdlib.h>
#include <socket_mux_worker.h>

/* Guards are only for short, nonparking library calls, never mux I/O. */
static inline void h2o_worker_guard_exit(int *token)
{
    mux_worker_critical_exit(*token);
}
#define H2O_WORKER_GUARD int worker_guard __attribute__((cleanup(h2o_worker_guard_exit))) = mux_worker_critical_enter()

static inline void *h2o_worker_local(const void *key, size_t size)
{
    void *p = mux_worker_local(key, size);
    if (p == NULL)
        abort();
    return p;
}
#endif
