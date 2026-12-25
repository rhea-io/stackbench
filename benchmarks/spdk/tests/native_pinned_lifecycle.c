/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 * Real SPDK/EAL startup, with only the second pinned launch fault-injected.
 * No sockets, packet engine, huge pages, or NIC are used.
 */
#include "spdk/config.h"
#include "spdk/env.h"
#include "spdk/event.h"
#include "spdk/native_reactor.h"
#include "spdk/thread.h"
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <stdatomic.h>

#if !defined(NDEBUG) || defined(SPDK_CONFIG_DEBUG)
#error "Run this regression against release/NDEBUG SPDK"
#endif

/* Unlike assert, these checks remain enabled with NDEBUG. */
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond); \
        _Exit(1); \
    } \
} while (0)

static struct launch {
    thread_start_fn fn;
    void *arg;
    uint32_t core;
    atomic_bool entered, returned;
} launches[2];
static unsigned attempts, joined;
static bool inject_failure;
static atomic_uint callbacks, owner_finis, polls;

int __real_spdk_env_thread_launch_pinned(uint32_t core, thread_start_fn fn, void *arg);
void __real_spdk_env_thread_wait_all(void);
int __real_spdk_thread_poll(struct spdk_thread *thread, uint32_t max_msgs, uint64_t now);

static int observe_worker(void *arg)
{
    struct launch *job = arg;
    CHECK(spdk_env_get_current_core() == job->core);
    CHECK(rte_lcore_id() == job->core);
    CHECK(spdk_get_thread() == NULL);
    atomic_store_explicit(&job->entered, true, memory_order_release);
    /* This is the actual reactor callback supplied by the SPDK library. */
    int rc = job->fn(job->arg);
    CHECK(rc == 0);
    atomic_store_explicit(&job->returned, true, memory_order_release);
    return rc;
}

int __wrap_spdk_env_thread_launch_pinned(uint32_t core, thread_start_fn fn, void *arg)
{
    CHECK(attempts < 2);
    unsigned index = attempts++;
    if (inject_failure && index == 1) {
        while (!atomic_load_explicit(&launches[0].entered, memory_order_acquire))
            spdk_pause();
        /* Give the real first EAL worker time to execute the startup gate. */
        struct timespec delay = {.tv_nsec = 20000000};
        nanosleep(&delay, NULL);
        CHECK(!atomic_load_explicit(&launches[0].returned, memory_order_acquire));
        CHECK(rte_eal_get_lcore_state(launches[0].core) == RUNNING);
        return -EIO;
    }
    launches[index].fn = fn;
    launches[index].arg = arg;
    launches[index].core = core;
    int rc = __real_spdk_env_thread_launch_pinned(core, observe_worker, &launches[index]);
    CHECK(rc == 0);
    return rc;
}

void __wrap_spdk_env_thread_wait_all(void)
{
    __real_spdk_env_thread_wait_all();
    unsigned count = inject_failure ? 1 : 2;
    for (unsigned i = 0; i < count; ++i) {
        CHECK(atomic_load_explicit(&launches[i].returned, memory_order_acquire));
        CHECK(rte_eal_get_lcore_state(launches[i].core) == WAIT);
    }
    ++joined;
}

int __wrap_spdk_thread_poll(struct spdk_thread *thread, uint32_t max_msgs, uint64_t now)
{
    atomic_fetch_add(&polls, 1);
    return __real_spdk_thread_poll(thread, max_msgs, now);
}

static int owner_fini(void)
{
    atomic_fetch_add(&owner_finis, 1);
    return 0;
}

static void app_started(void *arg)
{
    (void)arg;
    atomic_fetch_add(&callbacks, 1);
    spdk_app_stop(0);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    CHECK(!strcmp(argv[2], "fail") || !strcmp(argv[2], "success"));
    inject_failure = !strcmp(argv[2], "fail");
    char *eal[] = {"native-pinned-lifecycle", "--lcores", argv[1],
                   "--no-pci", "--no-huge", "--legacy-mem", "--iova-mode=va",
                   "--no-shconf", "--no-telemetry", "-m", "256", NULL};
    CHECK(rte_eal_init(SPDK_COUNTOF(eal) - 1, eal) >= 0);
    CHECK(spdk_env_get_core_count() == 3);
    static const struct spdk_native_reactor_ops ops = {.fini = owner_fini};
    CHECK(spdk_native_reactor_set_ops(&ops) == 0);
    struct spdk_app_opts opts;
    spdk_app_opts_init(&opts, sizeof(opts));
    opts.name = "native-pinned-lifecycle";
    opts.external_dpdk_init = true;
    opts.disable_signal_handlers = true;
    opts.num_entries = 0;
    opts.rpc_addr = NULL;
    /* Enough for the real app thread without a production-sized message pool. */
    opts.msg_mempool_size = 4095;

    int rc = spdk_app_start(&opts, app_started, NULL);
    CHECK(attempts == 2);
    CHECK(joined == 1); /* Must already be joined, before calling app_fini. */
    CHECK(rc == (inject_failure ? -EIO : 0));
    CHECK(spdk_native_reactor_status() == rc);
    CHECK(atomic_load(&callbacks) == (inject_failure ? 0 : 1));
    CHECK(atomic_load(&owner_finis) == (inject_failure ? 0 : 3));
    if (inject_failure) {
        /* Bootstrap is still queued: it was never polled, even during unwind. */
        CHECK(atomic_load(&polls) == 0);
        CHECK(spdk_thread_get_app_thread() != NULL);
        CHECK(spdk_thread_get_count() == 1);
    } else {
        CHECK(atomic_load(&polls) > 0);
    }
    spdk_app_fini();
    CHECK(spdk_thread_get_app_thread() == NULL);
    CHECK(spdk_thread_get_count() == 0);
    CHECK(atomic_load(&callbacks) == (inject_failure ? 0 : 1));
    CHECK(atomic_load(&owner_finis) == (inject_failure ? 0 : 3));
    if (inject_failure) CHECK(atomic_load(&polls) == 0);
    CHECK(rte_eal_cleanup() == 0);
    printf("PASS %s: launches=2 joined-before-fini=%u callbacks=%u owner-finis=%u "
           "polls=%u threads-after-fini=0 rc=%d (release/NDEBUG, real EAL)\n",
           argv[2], joined, atomic_load(&callbacks), atomic_load(&owner_finis),
           atomic_load(&polls), rc);
    return 0;
}
