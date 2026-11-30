#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "stack_exec.h"
#include "stack_exec_backend.h"
#if defined(USE_FSTACK)
#include "stack_exec_fstack.h"
#elif defined(USE_DEMIKERNEL)
#include "stack_exec_demikernel.h"
#elif defined(USE_IIP)
#include "stack_exec_iip.h"
#else
#error "DPDK executor requires USE_IIP, USE_FSTACK or USE_DEMIKERNEL"
#endif
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_pause.h>

struct worker_local {
    struct worker_local *next;
    const void *key;
    size_t size;
    max_align_t data[];
};
struct stack_worker {
    struct stack_worker_config config;
    stack_worker_fn fn;
    struct worker_local *locals;
    unsigned lcore;
    int ready, done, error, launched;
};
struct stack_worker_group {
    unsigned count;
    int launch_complete, reap, reaped;
    struct stack_worker workers[];
};
static _Thread_local struct stack_worker *current;
static atomic_flag claimed = ATOMIC_FLAG_INIT;
/* Lifecycle only: worker network operations never enter this lock. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_t controller_thread;
static int running, controller_done, poisoned;
static unsigned owner_count, owners[RTE_MAX_LCORE];
static struct stack_worker_group *group;

static void local_free(void *arg)
{
    struct worker_local *p = arg;
    while (p) {
        struct worker_local *next = p->next;
        free(p);
        p = next;
    }
}
static pthread_key_t local_key;
static pthread_once_t local_once = PTHREAD_ONCE_INIT;
static int local_key_error;
static void local_key_init(void) { local_key_error = pthread_key_create(&local_key, local_free); }
void *stack_worker_local(const void *key, size_t size)
{
    int error = 0;
    struct worker_local *head = NULL;
    if (!key || !size) error = EINVAL;
    else if (size > SIZE_MAX - sizeof(struct worker_local)) error = EOVERFLOW;
    if (!error && !current) {
        pthread_once(&local_once, local_key_init);
        error = local_key_error;
        if (!error) head = pthread_getspecific(local_key);
    } else if (current) head = current->locals;
    for (struct worker_local *p = head; !error && p; p = p->next)
        if (p->key == key) {
            if (p->size == size) return p->data;
            error = EINVAL;
        }
    if (!error) {
        struct worker_local *p = calloc(1, sizeof(*p) + size);
        error = p ? 0 : ENOMEM;
        if (p) {
            p->key = key; p->size = size; p->next = head;
            if (current) current->locals = p;
            else error = pthread_setspecific(local_key, p);
            if (error) free(p);
        }
        if (!error) return p->data;
    }
    errno = error;
    return NULL;
}
unsigned stack_worker_capabilities(void)
{
    return STACK_WORKER_BLOCKING_CALLS | STACK_WORKER_NATIVE_TLS | STACK_WORKER_BUSY_POLL;
}
int stack_worker_active(void) { return current != NULL; }
int *stack_worker_errno_location(void) { return NULL; }
int stack_worker_set_affinity(int cpu) { (void)cpu; return -ENOTSUP; }
/* Owners busy-poll their own lcore: the next stack call makes progress, and
 * usleep(1) costs ~55 us. The controller shares the main lcore's CPU with
 * its owner, so it gives the CPU up: sched_yield, not usleep(1), which
 * sleeps ~55 us (timer slack). */
void stack_worker_yield(void)
{
    if (current) rte_pause();
    else sched_yield();
}
void stack_worker_ready(struct stack_worker *w)
{
    if (!w || current != w) return;
    pthread_mutex_lock(&lock);
    if (!w->ready) w->ready = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
}
int stack_worker_listen_epoll(struct stack_worker *w, int listenfd, int epollfd)
{
    if (!w || current != w) return -EPERM;
    int ret = stack_exec_backend_listen(listenfd, epollfd, &w->config);
    if (ret) {
        ret = ret == -1 ? -stack_exec_backend_errno() : ret;
        if (ret >= 0) ret = -EIO;
        pthread_mutex_lock(&lock);
        w->error = ret;
        if (!w->ready) w->ready = ret;
        pthread_cond_broadcast(&changed);
        pthread_mutex_unlock(&lock);
    }
    return ret;
}
static int worker_entry(void *arg)
{
    struct stack_worker *w = arg;
    current = w;
    int ret = stack_exec_backend_thread_init(&w->config);
    if (!ret) w->fn(w, w->config.arg);
    /* Membership and locals remain valid even after partial init/failed fini. */
    int cleanup = stack_exec_backend_thread_fini();
    local_free(w->locals);
    w->locals = NULL;
    current = NULL;
    pthread_mutex_lock(&lock);
    if (cleanup) poisoned = 1;
    if (ret) w->error = ret;
    else if (cleanup) w->error = cleanup;
    if (!w->ready) w->ready = w->error ? w->error : -ECANCELED;
    w->done = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    return 0;
}
static int is_controller(void)
{
    return running && pthread_equal(pthread_self(), controller_thread);
}
int stack_workers_start(struct stack_worker_group **out, unsigned count,
                        const struct stack_worker_config *configs, stack_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = NULL;
    pthread_mutex_lock(&lock);
    int ret = 0;
    if (!is_controller()) ret = -EPERM;
    else if (group || poisoned) ret = -EBUSY;
    else if (!configs || !fn || count != owner_count) ret = -EINVAL;
    unsigned char seen[RTE_MAX_LCORE] = {0};
    for (unsigned i = 0; !ret && i < count; ++i) {
        unsigned index = configs[i].index;
        if (index >= owner_count || seen[index] || configs[i].batch_depth > INT_MAX ||
            (configs[i].flags & ~STACK_WORKER_REQUIRE_NATIVE_TLS))
            ret = -EINVAL;
        else if (configs[i].cpu != -1) ret = -ENOTSUP;
        else seen[index] = 1;
    }
    if (ret) { pthread_mutex_unlock(&lock); return ret; }
    struct stack_worker_group *g = calloc(1, sizeof(*g) + count * sizeof(g->workers[0]));
    if (!g) { pthread_mutex_unlock(&lock); return -ENOMEM; }
    g->count = count;
    for (unsigned i = 0; i < count; ++i) {
        g->workers[i].config = configs[i];
        g->workers[i].fn = fn;
        g->workers[i].lcore = owners[configs[i].index];
    }
    *out = group = g;
    pthread_cond_broadcast(&changed);
    for (;;) {
        unsigned ready = 0;
        if (g->launch_complete) {
            for (unsigned i = 0; i < count; ++i) {
                struct stack_worker *w = &g->workers[i];
                if (w->ready < 0) { ret = w->ready; break; }
                ready += w->ready == 1;
            }
            if (ret || ready == count) break;
        }
        pthread_cond_wait(&changed, &lock);
    }
    pthread_mutex_unlock(&lock);
    return ret;
}
static int all_done(struct stack_worker_group *g)
{
    for (unsigned i = 0; i < g->count; ++i)
        if (!g->workers[i].done) return 0;
    return 1;
}
int stack_workers_join(struct stack_worker_group *g)
{
    pthread_mutex_lock(&lock);
    if (!is_controller()) { pthread_mutex_unlock(&lock); return -EPERM; }
    if (!g || g != group) { pthread_mutex_unlock(&lock); return -EINVAL; }
    while (!g->launch_complete || !all_done(g)) pthread_cond_wait(&changed, &lock);
    g->reap = 1;
    pthread_cond_broadcast(&changed);
    while (!g->reaped) pthread_cond_wait(&changed, &lock);
    int ret = 0;
    for (unsigned i = 0; i < g->count; ++i) {
        struct stack_worker *w = &g->workers[i];
        if (!ret) ret = w->error ? w->error : w->ready < 0 ? w->ready : 0;
    }
    group = NULL;
    free(g);
    pthread_mutex_unlock(&lock);
    return ret;
}
int stack_worker_spawn(struct stack_worker **out, const struct stack_worker_config *c,
                       stack_worker_fn fn)
{
    (void)fn;
    if (out) *out = NULL;
    return c && (c->flags & ~STACK_WORKER_REQUIRE_NATIVE_TLS) ? -EINVAL : -ENOTSUP;
}
int stack_worker_join(struct stack_worker *w) { (void)w; return -ENOTSUP; }
struct entry_args { int argc; char **argv; int (*fn)(int, char **); int single, status; };
static void root_run(struct stack_worker *w, void *arg)
{
    struct entry_args *a = arg;
    stack_worker_ready(w);
    a->status = a->fn(a->argc, a->argv);
}
static void *controller_entry(void *arg)
{
    struct entry_args *a = arg;
    /* Wait until pthread_create has published controller_thread. */
    pthread_mutex_lock(&lock);
    pthread_mutex_unlock(&lock);
    if (a->single) {
        struct stack_worker_config c = {.index = 0, .cpu = -1, .arg = a};
        struct stack_worker_group *g = NULL;
        int ret = owner_count == 1 ? stack_workers_start(&g, 1, &c, root_run) : -ENOTSUP;
        if (g) { int joined = stack_workers_join(g); if (!ret) ret = joined; }
        if (ret) a->status = ret;
    } else a->status = a->fn(a->argc, a->argv);
    pthread_mutex_lock(&lock);
    controller_done = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    return NULL;
}
/* Only the original EAL-main thread executes these launch/reap operations. */
static void launch_group(struct stack_worker_group *g)
{
    struct stack_worker *main_worker = NULL;
    for (unsigned i = 0; i < g->count; ++i) {
        struct stack_worker *w = &g->workers[i];
        if (w->lcore == rte_get_main_lcore()) { main_worker = w; continue; }
        int ret = rte_eal_remote_launch(worker_entry, w, w->lcore);
        pthread_mutex_lock(&lock);
        if (ret) { w->error = w->ready = ret; w->done = 1; }
        else w->launched = 1;
        pthread_mutex_unlock(&lock);
    }
    pthread_mutex_lock(&lock);
    g->launch_complete = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    worker_entry(main_worker);
}
static void reap_group(struct stack_worker_group *g)
{
    for (unsigned i = 0; i < g->count; ++i)
        if (g->workers[i].launched) rte_eal_wait_lcore(g->workers[i].lcore);
}
static int run_entry(int argc, char **argv, int (*entry)(int, char **), int single)
{
    if (argc < 1 || !argv || !argv[0] || !entry) return -EINVAL;
    if (atomic_flag_test_and_set(&claimed)) return -EALREADY;
    int split = 1;
    while (split < argc && strcmp(argv[split], "--")) ++split;
    char **app_argv = calloc((size_t)split + 1, sizeof(*app_argv));
    if (!app_argv) return -ENOMEM;
    memcpy(app_argv, argv, split * sizeof(*argv));
    int ret = stack_exec_backend_init(argv[0], split < argc ? argc - split - 1 : 0,
                                     split < argc ? argv + split + 1 : NULL);
    if (ret) {
        if (ret == -1) ret = -stack_exec_backend_errno();
        free(app_argv);
        return ret < 0 ? ret : -EIO;
    }
    if (rte_lcore_id() != rte_get_main_lcore()) { ret = -EPERM; goto cleanup; }
    owner_count = rte_lcore_count();
    if (!owner_count || owner_count > RTE_MAX_LCORE) { ret = -EINVAL; goto cleanup; }
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL)
    if (owner_count != 1) { ret = -ENOTSUP; goto cleanup; }
#endif
    unsigned lcore;
    RTE_LCORE_FOREACH(lcore) {
        int index = rte_lcore_index(lcore);
        if (index < 0 || (unsigned)index >= owner_count) { ret = -EINVAL; goto cleanup; }
        owners[index] = lcore;
    }
    /* Fresh application argv: discard backend getopt state, including glibc's
     * unfinished short-option cursor, before publishing it to another thread. */
    optind = 0;
    struct entry_args a = {split, app_argv, entry, single, 0};
    pthread_mutex_lock(&lock);
    running = 1;
    ret = pthread_create(&controller_thread, NULL, controller_entry, &a);
    if (ret) { running = 0; pthread_mutex_unlock(&lock); ret = -ret; goto cleanup; }
    for (;;) {
        struct stack_worker_group *g = group;
        if (g && !g->launch_complete) {
            pthread_mutex_unlock(&lock);
            launch_group(g);
            pthread_mutex_lock(&lock);
        } else if (g && !g->reaped && (g->reap || controller_done)) {
            pthread_mutex_unlock(&lock);
            reap_group(g);
            pthread_mutex_lock(&lock);
            g->reaped = 1; /* Last main-thread access before join may free. */
            pthread_cond_broadcast(&changed);
        } else if (controller_done) break;
        else pthread_cond_wait(&changed, &lock);
    }
    running = 0;
    pthread_mutex_unlock(&lock);
    pthread_join(controller_thread, NULL);
    ret = a.status;
    /* Returning with an unjoined group violates the controller contract. */
    if (group) { free(group); group = NULL; if (!ret) ret = -ECANCELED; }
cleanup:
    {
#if defined(USE_FSTACK)
        int fini = stack_exec_fstack_global_fini();
#elif defined(USE_DEMIKERNEL)
        int fini = stack_exec_demikernel_global_fini();
#else
        int fini = stack_exec_iip_global_fini();
#endif
        if (!ret) ret = fini;
    }
    free(app_argv);
    return ret;
}
int stack_controller_run(int argc, char **argv, int (*entry)(int, char **))
{ return run_entry(argc, argv, entry, 0); }
int stack_worker_run(int argc, char **argv, int (*entry)(int, char **))
{ return run_entry(argc, argv, entry, 1); }
