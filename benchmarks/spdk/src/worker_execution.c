/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "worker_execution.h"
#include "spdk/event.h"
#include "spdk/thread.h"
#include "spdk/worker.h"
#include <socket_mux_worker.h>
#include <stdatomic.h>

static const char core_key;
struct worker_core {
    uint32_t core;
    bool assigned;
};

static void *worker_local(const void *key, size_t size)
{
    if (!mux_worker_active()) return NULL;
    void *local = mux_worker_local(key, size);
    /* Falling back to kthread TLS on allocation failure corrupts ownership. */
    if (!local) abort();
    return local;
}

static uint32_t worker_current_core(void)
{
    struct worker_core *local = worker_local(&core_key, sizeof(*local));
    if (!local) return UINT32_MAX;
    /* A managed worker must never inherit an unrelated kthread's EAL ID. */
    if (!local->assigned) abort();
    return local->core;
}

static bool worker_active(void)
{
    return mux_worker_active() != 0;
}

struct reactor_job {
    uint32_t core;
    int (*fn)(void *);
    void *arg;
    atomic_int *launch;
    int result;
};

static void reactor_worker(struct mux_worker *worker, void *arg)
{
    struct reactor_job *job = arg;
    struct worker_core *local = worker_local(&core_key, sizeof(*local));
    local->core = job->core;
    local->assigned = true;
    mux_worker_ready(worker);
    int launch;
    while (!(launch = atomic_load_explicit(job->launch, memory_order_acquire)))
        mux_worker_yield();
    /* Check logical identity after a scheduling point, before SPDK owns TLS. */
    if (spdk_env_get_current_core() != job->core || spdk_get_thread() != NULL)
        abort();
    if (launch > 0) job->result = job->fn(job->arg);
    local->assigned = false;
}

static int run_reactors(unsigned count, const uint32_t *cores,
                        int (*fn)(void *), void **args)
{
    struct mux_worker_config *configs = calloc(count, sizeof(*configs));
    struct reactor_job *jobs = calloc(count, sizeof(*jobs));
    struct mux_worker_group *group = NULL;
    atomic_int launch = ATOMIC_VAR_INIT(0);
    if (!configs || !jobs) {
        free(configs);
        free(jobs);
        return -ENOMEM;
    }
    for (unsigned i = 0; i < count; ++i) {
        jobs[i] = (struct reactor_job){.core = cores[i], .fn = fn,
                                      .arg = args[i], .launch = &launch};
        configs[i] = (struct mux_worker_config){.index = i, .cpu = -1,
                                                .arg = &jobs[i]};
    }
    int rc = mux_workers_start(&group, count, configs, reactor_worker);
    /* Partial-start failure must release waiting callbacks before joining. */
    atomic_store_explicit(&launch, rc ? -1 : 1, memory_order_release);
    if (group) {
        int joined = mux_workers_join(group);
        if (!rc) rc = joined;
    }
    for (unsigned i = 0; !rc && i < count; ++i) rc = jobs[i].result;
    free(jobs);
    free(configs);
    return rc;
}

int spdk_mux_worker_register(struct spdk_app_opts *opts)
{
    static const struct spdk_worker_ops ops = {
        .run = run_reactors,
        .current_core = worker_current_core,
        .local = worker_local,
        .active = worker_active,
        .yield = mux_worker_yield,
        .critical_enter = mux_worker_critical_enter,
        .critical_exit = mux_worker_critical_exit,
    };
    if (mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS) return 0;
    if (spdk_interrupt_mode_is_enabled() || opts->tpoint_group_mask) {
        fprintf(stderr, "Worker execution supports poll mode without tracing only\n");
        return -ENOTSUP;
    }
    opts->num_entries = 0;
    return spdk_worker_set_ops(&ops);
}
