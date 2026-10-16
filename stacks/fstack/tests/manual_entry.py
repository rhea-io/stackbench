#!/usr/bin/env python3
"""Offline native lifecycle/once bodies; stub EAL queries and packet iteration."""
from pathlib import Path
import os
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / "lib/ff_dpdk_if.c").read_text()
guards = source[source.index("enum run_state {"):source.index("static struct rte_timer freebsd_clock;")]
once = source[source.index("int\nff_run_once(void)"):source.index("int\nff_run_fini(void)")]
callback = source[source.index("void\nff_dpdk_run("):source.index("void\nff_dpdk_pktmbuf_free(")]
fixture = r'''
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
struct thread { int unused; } owner_context, other_context;
static __thread struct thread *pcurthread;
static unsigned idle_sleep;
static int stop_loop;
static struct { struct { int nb_procs; } dpdk; } ff_global_cfg;
#define RTE_PROC_PRIMARY 0
#define CALL_MAIN 0
static int lcores = 1, process_type, lcore = 3, queries, iterations, inits;
static unsigned rte_lcore_id(void) { ++queries; return lcore; }
static unsigned rte_get_main_lcore(void) { ++queries; return 3; }
static unsigned rte_lcore_count(void) { ++queries; return lcores; }
static int rte_eal_process_type(void) { ++queries; return process_type; }
static int owner_equal(pthread_t a, pthread_t b)
{ ++queries; return pthread_equal(a, b); }
#define pthread_equal owner_equal
'''
fixture += guards
fixture += r'''
typedef int (*loop_func_t)(void *);
struct loop_routine { loop_func_t loop; void *arg; };
struct loop_state { int unused; };
static struct loop_state manual_state;
int ff_run_once(void);
static void loop_state_init(struct loop_state *state)
{ assert(state == &manual_state); ++inits; }
static int loop_iteration(struct loop_state *state, struct loop_routine *lr)
{
    assert(state == &manual_state && !lr->loop && !lr->arg);
    assert(iteration_active && atomic_load(&run_state) == RUN_MANUAL);
    assert(ff_run_once() == -EBUSY);
    ++iterations;
    return 0;
}
'''
fixture += once
fixture += r'''
static int launches, cleanups;
static int main_loop(void *arg) { (void)arg; return 0; }
static void *rte_malloc(const char *type, size_t size, unsigned align)
{ (void)type; (void)align; return malloc(size); }
static void rte_free(void *p) { free(p); }
static void rte_eal_mp_remote_launch(loop_func_t fn, void *arg, int mode)
{
    (void)fn; (void)arg; (void)mode;
    assert(atomic_load(&run_state) == RUN_CALLBACK);
    assert(ff_run_once() == -EBUSY);
    ++launches;
}
static void rte_eal_mp_wait_lcore(void) {}
static int rte_eal_cleanup(void) { ++cleanups; return 0; }
static void ff_log_close(void) {}
'''
fixture += callback
fixture += r'''
static void rejected(int error)
{
    assert(ff_run_once() == -error);
    assert(!iterations && !inits && atomic_load(&run_state) == RUN_READY);
}
static void *wrong_owner(void *unused)
{
    (void)unused;
    pcurthread = &owner_context; /* Same BSD identity cannot bypass owner TLS. */
    assert(ff_run_once() == -EPERM);
    return NULL;
}
static void check_wrong_owner(void)
{
    pthread_t thread;
    assert(pthread_create(&thread, NULL, wrong_owner, NULL) == 0);
    assert(pthread_join(thread, NULL) == 0);
}
int main(void)
{
    assert(ff_run_once() == -ENODEV);
    assert(ff_dpdk_init_begin() == 0);
    assert(ff_run_once() == -ENODEV);
    assert(ff_dpdk_init_begin() == -EALREADY);
    pcurthread = &owner_context;
    ff_dpdk_init_complete(); /* Also models ordinary ff_init: no pre-EAL gate. */
    ff_global_cfg.dpdk.nb_procs = 1;
    check_wrong_owner();
    pcurthread = NULL; rejected(EPERM); pcurthread = &owner_context;
    lcore = 0; rejected(EPERM); lcore = 3;
    lcores = 2; rejected(ENOTSUP); lcores = 1;
    process_type = 1; rejected(ENOTSUP); process_type = RTE_PROC_PRIMARY;
    ff_global_cfg.dpdk.nb_procs = 2; rejected(ENOTSUP);
    ff_global_cfg.dpdk.nb_procs = 1;
    idle_sleep = 1; rejected(EINVAL); idle_sleep = 0;
    iteration_active = 1; rejected(EBUSY); iteration_active = 0;
    stop_loop = 1; rejected(ESHUTDOWN); stop_loop = 0;
    queries = 0;
    assert(ff_run_once() == 0);
    assert(queries == 5 && inits == 1 && iterations == 1);
    check_wrong_owner();
    pcurthread = &other_context;
    assert(ff_run_once() == -EPERM);
    pcurthread = NULL;
    assert(ff_run_once() == -EPERM);
    pcurthread = &owner_context;
    for (int i = 0; i < 10; ++i) assert(ff_run_once() == 0);
    assert(queries == 5 && inits == 1 && iterations == 11);
    ff_dpdk_run(NULL, NULL); /* No switch from manual to callback mode. */
    assert(!launches && atomic_load(&run_state) == RUN_MANUAL);
    ff_dpdk_stop();
    assert(ff_run_once() == -ESHUTDOWN);
    atomic_store(&run_state, RUN_FINALIZED);
    assert(ff_run_once() == -ESHUTDOWN);
    /* Fixture-only reset: legacy callback mode still accepts multiple lcores. */
    atomic_store(&run_state, RUN_READY);
    lcores = 2;
    ff_dpdk_run(NULL, NULL);
    assert(launches == 1 && cleanups == 1);
    assert(ff_run_once() == -ESHUTDOWN);
    puts("PASS: native first-entry eligibility, query-free repeat polls, TLS/context/reentrancy/mode/terminal guards");
}
'''
with tempfile.TemporaryDirectory(prefix="fstack-manual-") as directory:
    c = Path(directory) / "manual.c"
    executable = Path(directory) / "manual"
    c.write_text(fixture)
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra",
                    "-Werror", "-pthread", str(c), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
