/* Executor-only provider stub; real EAL, no NIC or network engine. */
#define _GNU_SOURCE
#include "stack_exec.h"
#include "stack_exec_backend.h"
#if defined(USE_DEMIKERNEL)
#include "stack_exec_demikernel.h"
#else
#include "stack_exec_fstack.h"
#endif
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rte_eal.h>
#include <rte_lcore.h>

static pthread_t original;
static const char *mode;
static int initialized, cleaned, entered, exited, inits, finis, calls, key;
static int is(const char *s) { return !strcmp(mode, s); }
static void owner(void)
{
    assert(pthread_equal(original, pthread_self()));
    assert(rte_lcore_id() == rte_get_main_lcore());
}
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    assert(pthread_equal(original, pthread_self()));
    if (is("initfail")) { errno = EPERM; return -1; }
    char **args = calloc(argc + 2, sizeof(*args));
    assert(args);
    args[0] = (char *)program;
    memcpy(args + 1, argv, argc * sizeof(*args));
    int ret = rte_eal_init(argc + 1, args);
    free(args);
    assert(ret >= 0);
    initialized = 1;
    owner();
    /* Inject a provider violating the EAL-main identity contract. */
    if (is("wrongmain")) RTE_PER_LCORE(_lcore_id) = LCORE_ID_ANY;
    return 0;
}
int stack_exec_backend_errno(void) { return errno; }
int stack_exec_backend_listen(int fd, int ev, const struct stack_worker_config *c)
{ (void)fd; (void)ev; (void)c; return -EIO; }
int stack_exec_backend_thread_init(const struct stack_worker_config *c)
{
    owner();
    assert(stack_worker_active() && c->index == 0 && c->cpu == -1);
    assert(rte_lcore_count() == 1);
    int *local = stack_worker_local(&key, sizeof(int));
    assert(local && !*local);
    *local = 42;
    ++inits;
    return is("threadfail") || is("partialfinifail") ? -EPERM : 0;
}
int stack_exec_backend_thread_fini(void)
{
    owner();
    assert(stack_worker_active());
    assert(*(int *)stack_worker_local(&key, sizeof(int)) == 42);
    ++finis;
    return is("finifail") || is("partialfinifail") ? -EBUSY : 0;
}
#if defined(USE_DEMIKERNEL)
int stack_exec_demikernel_global_fini(void)
#else
int stack_exec_fstack_global_fini(void)
#endif
{
    if (is("wrongmain")) {
        assert(rte_lcore_id() == LCORE_ID_ANY);
        RTE_PER_LCORE(_lcore_id) = rte_get_main_lcore();
    }
    owner();
    assert(initialized && !cleaned && !stack_worker_active());
    assert(inits == finis && (!entered || exited));
    assert(!rte_eal_cleanup());
    cleaned = 1;
    return is("globalfail") || is("entryfail") ? -EBUSY : 0;
}
static void callback(struct stack_worker *w, void *arg)
{
    (void)arg;
    owner();
    ++calls;
    assert(stack_worker_capabilities() & STACK_WORKER_NATIVE_TLS);
    assert(stack_workers_join(NULL) == -EPERM);
    struct stack_worker_group *g = (void *)1;
    struct stack_worker_config c = {.cpu = -1};
    assert(stack_workers_start(&g, 1, &c, callback) == -EPERM && !g);
    if (is("early")) return;
    if (is("listenfail")) {
        assert(stack_worker_listen_epoll(w, -1, -1) == -EIO);
        return;
    }
    stack_worker_ready(w);
}
static int single_entry(int argc, char **argv)
{
    assert(argc == 2 && !argv[2]);
    owner();
    assert(stack_worker_active());
    ++calls;
    return 23;
}
static void *foreign(void *arg)
{
    struct stack_worker_group *g = (void *)1;
    struct stack_worker_config c = {.cpu = -1};
    assert(!pthread_equal(original, pthread_self()) && !stack_worker_active());
    assert(stack_workers_start(&g, 1, &c, callback) == -EPERM && !g);
    assert(stack_workers_join(arg) == -EPERM);
    return NULL;
}
static int controller(int argc, char **argv)
{
    assert(argc == 2 && !argv[2]);
    assert(!pthread_equal(original, pthread_self()));
    assert(rte_lcore_id() == LCORE_ID_ANY && !stack_worker_active());
    entered = 1;
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, NULL));
    assert(!pthread_join(thread, NULL));
    struct stack_worker_group *g = NULL;
    struct stack_worker_config c[2] = {{.cpu = -1}, {.index = 1, .cpu = -1}};
    assert(stack_workers_start(&g, 2, c, callback) == -EINVAL && !g);
    assert(stack_workers_start(&g, 0, c, callback) == -EINVAL && !g);
    c[0].index = 1;
    assert(stack_workers_start(&g, 1, c, callback) == -EINVAL && !g);
    c[0].index = 0; c[0].cpu = 0;
    assert(stack_workers_start(&g, 1, c, callback) == -ENOTSUP && !g);
    c[0].cpu = -1;
    /* Unknown flag bits fail; the native TLS request is a no-op here. */
    c[0].flags = 1u << 31;
    assert(stack_workers_start(&g, 1, c, callback) == -EINVAL && !g);
    c[0].flags = STACK_WORKER_REQUIRE_NATIVE_TLS | 1u << 1;
    assert(stack_workers_start(&g, 1, c, callback) == -EINVAL && !g);
    c[0].flags = is("nativetls") ? STACK_WORKER_REQUIRE_NATIVE_TLS : 0;
    int ret = stack_workers_start(&g, 1, c, callback);
    assert(g);
    int joined = stack_workers_join(g);
    if (!ret) ret = joined;
    if (is("finifail") || is("partialfinifail"))
        assert(stack_workers_start(&g, 1, c, callback) == -EBUSY && !g);
    exited = 1;
    return is("entryfail") ? -EDOM : ret;
}
int main(int argc, char **argv)
{
    assert(argc > 1);
    mode = argv[1]; original = pthread_self();
    struct stack_worker *w = (void *)1;
    assert(stack_worker_spawn(&w, NULL, callback) == -ENOTSUP && !w);
    struct stack_worker_config c = {.cpu = -1, .flags = STACK_WORKER_REQUIRE_NATIVE_TLS};
    w = (void *)1;
    assert(stack_worker_spawn(&w, &c, callback) == -ENOTSUP && !w);
    c.flags |= 1u << 31;
    w = (void *)1;
    assert(stack_worker_spawn(&w, &c, callback) == -EINVAL && !w);
    assert(stack_worker_join(NULL) == -ENOTSUP);
    /* The checks above need no EAL: the Nix build sandbox runs this mode. */
    if (is("flags")) {
        printf("PASS flags: DPDK executor spawn flags, provider stub, EAL never initialised\n");
        return 0;
    }
    assert(argc > 2);
    int ret = is("single") ? stack_worker_run(argc, argv, single_entry)
                           : stack_controller_run(argc, argv, controller);
    int expected = is("multi") ? -ENOTSUP : is("single") ? 23 :
        is("initfail") || is("threadfail") || is("partialfinifail") || is("wrongmain") ? -EPERM :
        is("finifail") || is("globalfail") ? -EBUSY :
        is("entryfail") ? -EDOM : is("early") ? -ECANCELED :
        is("listenfail") ? -EIO : 0;
    assert(ret == expected);
    assert(cleaned == !is("initfail"));
    assert(entered == !(is("multi") || is("initfail") || is("wrongmain") || is("single")));
    assert(calls == !(is("multi") || is("initfail") || is("wrongmain") || is("threadfail") || is("partialfinifail")));
    assert(stack_controller_run(argc, argv, controller) == -EALREADY);
    printf("PASS %s: DPDK executor, provider stub, real EAL without NIC\n", mode);
}
