/* Pre-runtime contract of per-worker TLS blocks on Caladan: the real executor
 * archive under the socket-mux provider, linked with the Caladan runtime. The
 * runtime is never started (it needs iokerneld and ksched). */
#include <stack_exec.h>
#include <socket_mux.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static void never(struct stack_worker *worker, void *arg)
{
    (void)worker; (void)arg;
    abort();
}

int main(void)
{
    struct stack_worker_config plain = {.cpu = -1};
    struct stack_worker_config tls = {.cpu = -1, .flags = STACK_WORKER_REQUIRE_NATIVE_TLS};
    struct stack_worker_config unknown = {.cpu = -1, .flags = 1u << 31};
    struct stack_worker_config both = {.cpu = -1, .flags = STACK_WORKER_REQUIRE_NATIVE_TLS | 1u << 1};
    struct stack_worker_config mixed[2] = {tls, unknown};
    struct stack_worker_group *group = (void *)&group;
    struct stack_worker *worker = (void *)&worker;

    /* The controller has its own block; only requesting workers get theirs. */
    assert(stack_worker_capabilities() == STACK_WORKER_NATIVE_TLS_ON_REQUEST);
    assert(!stack_worker_errno_location());
    assert(!stack_worker_active());
    assert(!mux_caladan_in_runtime());

    /* Unknown bits are rejected before the runtime is claimed or started. */
    assert(stack_workers_start(&group, 1, &unknown, never) == -EINVAL && !group);
    group = (void *)&group;
    assert(stack_workers_start(&group, 1, &both, never) == -EINVAL && !group);
    group = (void *)&group;
    assert(stack_workers_start(&group, 2, mixed, never) == -EINVAL && !group);

    /* Donors are native threads: spawn cannot honor the flag, in or out of
     * the runtime; plain spawn still needs the runtime. */
    assert(stack_worker_spawn(&worker, &tls, never) == -ENOTSUP && !worker);
    worker = (void *)&worker;
    assert(stack_worker_spawn(&worker, &unknown, never) == -EINVAL && !worker);
    worker = (void *)&worker;
    assert(stack_worker_spawn(&worker, &plain, never) == -EPERM && !worker);

    /* socket-mux keeps refusing native callers. */
    assert(mux_getcpu() == -1 && mux_errno() == EPERM);
    puts("PASS worker_tls_contract: real Caladan executor archive and socket-mux provider, "
         "runtime not started");
    return 0;
}
