/* Worker flags on the native-thread executor (src/stack_exec.c without
 * Caladan) with a provider stub; no network stack. Every worker is a pthread
 * with native TLS of its own, so STACK_WORKER_REQUIRE_NATIVE_TLS is a no-op for
 * groups and spawn; unknown bits fail with -EINVAL. */
#include "stack_exec.h"
#include "stack_exec_backend.h"
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

enum { WORKERS = 2 };
static atomic_int inits, finis, arrived;
static _Thread_local int slot;
static int *slots[WORKERS + 1];

int stack_exec_backend_init(const char *program, int argc, char **argv)
{ (void)program; (void)argc; (void)argv; return 0; }
int stack_exec_backend_errno(void) { return errno; }
int stack_exec_backend_listen(int fd, int ev, const struct stack_worker_config *c)
{ (void)fd; (void)ev; (void)c; return -EIO; }
int stack_exec_backend_thread_init(const struct stack_worker_config *c)
{
    (void)c;
    ++inits;
    return 0;
}
int stack_exec_backend_thread_fini(void) { ++finis; return 0; }

static void never(struct stack_worker *worker, void *arg)
{
    (void)worker; (void)arg;
    abort();
}
static void worker(struct stack_worker *w, void *arg)
{
    unsigned index = *(unsigned *)arg;
    assert(stack_worker_active());
    assert(stack_worker_capabilities() & STACK_WORKER_NATIVE_TLS);
    assert(!stack_worker_errno_location());
    assert(!slot); /* A fresh block. */
    slot = 1;
    slots[index] = &slot;
    stack_worker_ready(w);
    /* Group workers stay alive together, so their blocks cannot be reused. */
    ++arrived;
    while (index < WORKERS && arrived < WORKERS) sched_yield();
}

int main(void)
{
    struct stack_worker_config tls = {.cpu = -1, .flags = STACK_WORKER_REQUIRE_NATIVE_TLS};
    struct stack_worker_config unknown = {.cpu = -1, .flags = 1u << 31};
    struct stack_worker_config both = {.cpu = -1, .flags = STACK_WORKER_REQUIRE_NATIVE_TLS | 1u << 1};
    struct stack_worker_config mixed[2] = {tls, unknown};
    struct stack_worker_group *group = (void *)&group;
    struct stack_worker *spawned = (void *)&spawned;

    unsigned caps = stack_worker_capabilities();
    assert((caps & STACK_WORKER_NATIVE_TLS) && !(caps & STACK_WORKER_NATIVE_TLS_ON_REQUEST));
    assert(!(caps & STACK_WORKER_BUSY_POLL)); /* The kernel or mTCP's engine wakes a worker. */

    assert(stack_workers_start(&group, 1, &unknown, never) == -EINVAL && !group);
    group = (void *)&group;
    assert(stack_workers_start(&group, 1, &both, never) == -EINVAL && !group);
    group = (void *)&group;
    assert(stack_workers_start(&group, 2, mixed, never) == -EINVAL && !group);
    assert(stack_worker_spawn(&spawned, &unknown, never) == -EINVAL && !spawned);
    spawned = (void *)&spawned;
    assert(stack_worker_spawn(&spawned, &both, never) == -EINVAL && !spawned);
    assert(!inits);

    /* One flagged and one plain worker, then a flagged spawn. */
    unsigned index[WORKERS + 1] = {0, 1, 2};
    struct stack_worker_config configs[WORKERS] = {tls, {.cpu = -1}};
    for (unsigned i = 0; i < WORKERS; ++i) {
        configs[i].index = i;
        configs[i].arg = &index[i];
    }
    assert(!stack_workers_start(&group, WORKERS, configs, worker) && group);
    assert(!stack_workers_join(group));
    struct stack_worker_config child = tls;
    child.arg = &index[WORKERS];
    assert(!stack_worker_spawn(&spawned, &child, worker) && spawned);
    assert(!stack_worker_join(spawned));

    assert(inits == WORKERS + 1 && finis == WORKERS + 1);
    assert(slots[0] && slots[1] && slots[2] && slots[0] != slots[1]);
    for (unsigned i = 0; i <= WORKERS; ++i) assert(slots[i] != &slot);
    puts("PASS native_flags (provider stub, no network stack): unknown bits fail with -EINVAL; "
         "STACK_WORKER_REQUIRE_NATIVE_TLS is a no-op for groups and spawn, workers report "
         "STACK_WORKER_NATIVE_TLS on blocks of their own, not STACK_WORKER_BUSY_POLL");
    return 0;
}
