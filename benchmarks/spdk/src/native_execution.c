/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "spdk/env.h"
#include "spdk/event.h"
#include "spdk/native_reactor.h"
#include "spdk/thread.h"
#include <socket_mux_worker.h>
#include <stack_exec_backend.h>
#include <rte_lcore.h>
#include <stdatomic.h>

#ifdef SPDK_NATIVE_BATCH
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
    /* Validate real EAL identity, never assign a synthetic core/TLS slot. */
    if (spdk_env_get_current_core() != job->core || spdk_get_thread() != NULL) {
        job->result = -EINVAL;
        return; /* Returning before ready makes batch start fail. */
    }
    mux_worker_ready(worker);
    int launch;
    while (!(launch = atomic_load_explicit(job->launch, memory_order_acquire)))
        mux_worker_yield();
    if (launch > 0) job->result = job->fn(job->arg);
    /* The executor, not SPDK, owns native context init/fini. */
}

static int run_reactors(unsigned count, const uint32_t *cores,
                        int (*fn)(void *), void **args)
{
    if (!count || count != spdk_env_get_core_count()) return -EINVAL;
    struct mux_worker_config *configs = calloc(count, sizeof(*configs));
    struct reactor_job *jobs = calloc(count, sizeof(*jobs));
    struct mux_worker_group *group = NULL;
    atomic_int launch = ATOMIC_VAR_INIT(0);
    int rc = -ENOMEM;
    if (!configs || !jobs) goto out;
    for (unsigned i = 0; i < count; ++i) {
        int index = rte_lcore_index(cores[i]);
        if (index < 0 || (unsigned)index >= count || !rte_lcore_is_enabled(cores[i])) {
            rc = -EINVAL;
            goto out;
        }
        jobs[i] = (struct reactor_job){.core = cores[i], .fn = fn,
                                      .arg = args[i], .launch = &launch};
        configs[i] = (struct mux_worker_config){.index = (unsigned)index, .cpu = -1,
                                                .arg = &jobs[i]};
    }
    /* The executor also validates the complete, unique set of owner indices. */
    rc = mux_workers_start(&group, count, configs, reactor_worker);
    /* Release partial launches before joining, including EAL main. */
    atomic_store_explicit(&launch, rc ? -1 : 1, memory_order_release);
    if (group) {
        int joined = mux_workers_join(group);
        if (!rc) rc = joined;
    }
    for (unsigned i = 0; !rc && i < count; ++i) rc = jobs[i].result;
out:
    free(jobs);
    free(configs);
    return rc;
}
#endif

int spdk_mux_native_register(struct spdk_app_opts *opts)
{
    static const struct spdk_native_reactor_ops ops = {
#ifdef SPDK_NATIVE_BATCH
        .run = run_reactors,
#else
        /* Public provider contract: zero or negative errno, called on owner. */
        .fini = stack_exec_backend_thread_fini,
#endif
    };
    if (!(mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS)) return -ENOTSUP;
#ifdef SPDK_NATIVE_BATCH
    if (!opts->external_dpdk_init || spdk_interrupt_mode_is_enabled()) {
        fprintf(stderr, "Native reactor batches require external EAL and poll mode\n");
        return -ENOTSUP;
    }
#else
    (void)opts;
#endif
    return spdk_native_reactor_set_ops(&ops);
}
