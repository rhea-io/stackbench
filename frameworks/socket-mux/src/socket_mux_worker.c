#include "socket_mux.h"
#include "socket_mux_worker.h"
#include "backend_context.h"
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stddef.h>
#if defined(USE_CALADAN)
#include <runtime/thread.h>
#endif

struct worker_local {
    struct worker_local *next;
    const void *key;
    size_t size;
    max_align_t data[];
};
struct mux_worker {
    struct mux_worker_config config;
    BACKEND_THREAD_INITIALIZER initializer;
    mux_worker_fn fn;
    pthread_t thread;
    atomic_int ready; /* 0 pending, 1 ready, negative errno */
    atomic_int done;
    int error;
    int libc_error;
    int standalone;
    struct worker_local *locals;
};
struct mux_worker_group {
    unsigned count;
    atomic_int spawned;
    struct mux_worker workers[];
};
#if defined(USE_CALADAN)
extern void *mux_caladan_execution_worker(void);
extern void mux_caladan_set_execution_worker(void *);
extern int mux_caladan_error(int);
static atomic_flag runtime_claimed = ATOMIC_FLAG_INIT;
#else
static _Thread_local struct mux_worker *current;
#endif

static struct mux_worker *current_worker(void)
{
#if defined(USE_CALADAN)
    return mux_caladan_execution_worker();
#else
    return current;
#endif
}
int *mux_worker_errno_location(void)
{
    if (mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS) return NULL;
    struct mux_worker *w = current_worker();
    return w ? &w->libc_error : NULL;
}

static void local_free(void *arg)
{
    struct worker_local *p = arg;
    int guard = mux_worker_critical_enter();
    while (p) {
        struct worker_local *next = p->next;
        free(p);
        p = next;
    }
    mux_worker_critical_exit(guard);
}
static pthread_key_t local_key;
static pthread_once_t local_once = PTHREAD_ONCE_INIT;
static int local_key_error;
static void local_key_init(void) { local_key_error = pthread_key_create(&local_key, local_free); }
void *mux_worker_local(const void *key, size_t size)
{
    int error = 0;
    struct mux_worker *w = current_worker();
    struct worker_local *head = NULL;
    if (!key || !size) error = EINVAL;
    else if (size > SIZE_MAX - sizeof(struct worker_local)) error = EOVERFLOW;
#if defined(USE_CALADAN)
    else if (mux_caladan_in_runtime() && !w) error = EPERM;
#endif
    if (!error && !w) {
        pthread_once(&local_once, local_key_init);
        error = local_key_error;
        if (!error) head = pthread_getspecific(local_key);
    } else if (w) head = w->locals;
    for (struct worker_local *p = head; !error && p; p = p->next)
        if (p->key == key) {
            if (p->size == size) return p->data;
            error = EINVAL;
        }
    if (!error) {
        int guard = mux_worker_critical_enter();
        struct worker_local *p = calloc(1, sizeof(*p) + size);
        error = p ? 0 : ENOMEM;
        if (p) {
            p->key = key; p->size = size; p->next = head;
            if (w) w->locals = p;
            else error = pthread_setspecific(local_key, p);
            if (error) free(p);
        }
        mux_worker_critical_exit(guard);
        if (!error) return p->data;
    }
#if defined(USE_CALADAN)
    mux_caladan_error(error);
#else
    errno = error;
#endif
    return NULL;
}

unsigned mux_worker_capabilities(void)
{
#if defined(USE_CALADAN)
    return 0;
#else
    return MUX_WORKER_BLOCKING_CALLS | MUX_WORKER_NATIVE_TLS
#if defined(USE_LINUX) || defined(USE_TAS) || defined(USE_EPOLL_URING)
        | MUX_WORKER_THREAD_AFFINITY
#endif
#if defined(USE_LINUX) || defined(USE_EPOLL_URING)
        | MUX_WORKER_FORK | MUX_WORKER_NATIVE_SOCKETS
#endif
#if defined(USE_IX) || defined(USE_MTCP) || defined(USE_TAS)
        | MUX_WORKER_BUSY_POLL
#endif
        ;
#endif
}
int mux_worker_active(void)
{
#if defined(USE_CALADAN)
    return mux_caladan_in_runtime();
#else
    return current != NULL;
#endif
}
#if defined(USE_CALADAN)
int mux_worker_critical_enter(void)
{
    if (!mux_caladan_in_runtime()) return 0;
    preempt_disable();
    return 1;
}
void mux_worker_critical_exit(int token)
{
    if (token) preempt_enable();
}
#endif
int mux_worker_set_affinity(int cpu)
{
    if (!(mux_worker_capabilities() & MUX_WORKER_THREAD_AFFINITY))
        return -ENOTSUP;
    if (cpu == -1) return 0;
    if (cpu < 0 || cpu >= CPU_SETSIZE) return -EINVAL;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) ? -errno : 0;
}
void mux_worker_yield(void)
{
#if defined(USE_CALADAN)
    if (mux_caladan_in_runtime()) { thread_yield(); return; }
#endif
    usleep(1);
}
static int owns(struct mux_worker *w) { return w && current_worker() == w; }
void mux_worker_ready(struct mux_worker *w)
{
    if (!owns(w)) return;
    int pending = 0;
    atomic_compare_exchange_strong(&w->ready, &pending, 1);
}
int mux_worker_listen_epoll(struct mux_worker *w, int listenfd, int epollfd)
{
    if (!owns(w)) return -EPERM;
    int ret = mux_listen_epoll_postprocess(listenfd, epollfd, &w->initializer);
    if (ret) {
        ret = ret == -1 ? -mux_errno() : ret;
        if (ret >= 0) ret = -EIO;
        w->error = ret;
        int pending = 0;
        atomic_compare_exchange_strong(&w->ready, &pending, ret);
    }
    return ret;
}
static void worker_entry(void *arg)
{
    struct mux_worker *w = arg;
#if !defined(USE_CALADAN)
    current = w;
#endif
    int ret = 0;
    if (w->config.cpu != -1) ret = mux_worker_set_affinity(w->config.cpu);
    if (!ret) {
        ret = mux_thread_init(&w->initializer);
#if !defined(USE_CALADAN)
        if (ret == -1) ret = errno ? -errno : -EIO;
#endif
        if (ret > 0) ret = -ret;
    }
    if (!ret) {
#if defined(USE_CALADAN)
        mux_caladan_set_execution_worker(w);
#endif
        w->fn(w, w->config.arg);
        local_free(w->locals);
        w->locals = NULL;
#if defined(USE_TAS)
        /* Publish FIN updates queued after the final event-loop batch.
         * ponytail: one poll; backpressured shutdown needs a native drain. */
        mux_sync();
#endif
#if defined(USE_CALADAN)
        mux_caladan_set_execution_worker(NULL);
        if (mux_caladan_worker_fini()) ret = -mux_errno();
#endif
    }
#if defined(USE_IX) || defined(USE_MTCP)
    if (mux_context_fini() && !ret) ret = errno ? -errno : -EIO;
#endif
    if (ret) w->error = ret;
    int pending = 0;
    atomic_compare_exchange_strong(&w->ready, &pending,
                                   w->error ? w->error : -ECANCELED);
#if !defined(USE_CALADAN)
    current = NULL;
#endif
    /* Last access: control may free the group immediately after this store. */
    atomic_store_explicit(&w->done, 1, memory_order_release);
}
#if defined(USE_CALADAN)
static void runtime_main(void *arg)
{
    struct mux_worker_group *g = arg;
    for (unsigned i = 0; i < g->count; ++i)
        if (thread_spawn(worker_entry, &g->workers[i])) abort();
    atomic_store_explicit(&g->spawned, 1, memory_order_release);
    /* No group access after publishing spawned. The runtime outlives groups. */
    for (;;) { preempt_disable(); thread_park_and_preempt_enable(); }
}
static void *bootstrap(void *arg)
{
    mux_caladan_run(runtime_main, arg);
    /* Runtime initialization can leave live kthreads even on failure. */
    abort();
}
#else
static void *native_entry(void *arg) { worker_entry(arg); return NULL; }
#endif

int mux_workers_start(struct mux_worker_group **out, unsigned count,
                      const struct mux_worker_config *configs, mux_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if (mux_worker_active()) return -EPERM;
    if (!count || !configs || !fn) return -EINVAL;
    for (unsigned i = 0; i < count; ++i) {
        if (configs[i].index > INT_MAX || configs[i].batch_depth > INT_MAX ||
            configs[i].cpu < -1 || configs[i].cpu >= CPU_SETSIZE) return -EINVAL;
        if (configs[i].cpu != -1 &&
            !(mux_worker_capabilities() & MUX_WORKER_THREAD_AFFINITY)) return -ENOTSUP;
    }
    if (sizeof(struct mux_worker) > (SIZE_MAX - sizeof(struct mux_worker_group)) / count)
        return -EOVERFLOW;
    struct mux_worker_group *g = calloc(1, sizeof(*g) + count * sizeof(g->workers[0]));
    if (!g) return -ENOMEM;
    atomic_init(&g->spawned, 0);
    for (unsigned i = 0; i < count; ++i) {
        struct mux_worker *w = &g->workers[i];
        w->config = configs[i];
        w->fn = fn;
        atomic_init(&w->ready, 0);
        atomic_init(&w->done, 0);
#if defined(USE_TAS)
        w->initializer.context_opaque = NULL;
#else
        w->initializer.index = configs[i].index;
#endif
#if defined(USE_IX)
        w->initializer.batch_depth = configs[i].batch_depth ? configs[i].batch_depth : 1024;
#endif
    }
#if defined(USE_CALADAN)
    if (atomic_flag_test_and_set(&runtime_claimed)) { free(g); return -EALREADY; }
    g->count = count;
    pthread_t thread;
    int ret = pthread_create(&thread, NULL, bootstrap, g);
    if (ret) { atomic_flag_clear(&runtime_claimed); free(g); return -ret; }
    pthread_detach(thread); /* No supported runtime shutdown. */
    *out = g;
    for (;;) {
        unsigned ready = 0;
        for (unsigned i = 0; i < count; ++i) {
            ret = atomic_load_explicit(&g->workers[i].ready, memory_order_acquire);
            if (ret < 0) return ret;
            ready += ret == 1;
        }
        if (ready == count) return 0;
        usleep(1);
    }
#else
    int ret;
    for (unsigned i = 0; i < count; ++i) {
        ret = pthread_create(&g->workers[i].thread, NULL, native_entry, &g->workers[i]);
        if (ret) {
            if (!g->count) free(g);
            return -ret;
        }
        ++g->count;
        *out = g;
        while (!(ret = atomic_load_explicit(&g->workers[i].ready, memory_order_acquire)))
            usleep(1);
        if (ret < 0) return ret;
    }
    return 0;
#endif
}
int mux_workers_join(struct mux_worker_group *g)
{
    if (mux_worker_active()) return -EPERM;
    if (!g) return -EINVAL;
    int error = 0;
#if defined(USE_CALADAN)
    while (!atomic_load_explicit(&g->spawned, memory_order_acquire)) usleep(1);
#endif
    for (unsigned i = 0; i < g->count; ++i) {
        struct mux_worker *w = &g->workers[i];
#if defined(USE_CALADAN)
        while (!atomic_load_explicit(&w->done, memory_order_acquire)) usleep(1);
#else
        int ret = pthread_join(w->thread, NULL);
        if (ret) return -ret;
#endif
        int ready = atomic_load(&w->ready);
        if (!error) error = w->error ? w->error : ready < 0 ? ready : 0;
    }
    free(g);
    return error;
}

static int child_configure(struct mux_worker *w, const struct mux_worker_config *c,
                           mux_worker_fn fn)
{
    if (!c || !fn || c->index > INT_MAX || c->batch_depth > INT_MAX ||
        c->cpu < -1 || c->cpu >= CPU_SETSIZE) return -EINVAL;
    if (c->cpu != -1 && !(mux_worker_capabilities() & MUX_WORKER_THREAD_AFFINITY))
        return -ENOTSUP;
    w->config = *c;
    w->fn = fn;
    w->standalone = 1;
    atomic_init(&w->ready, 0);
    atomic_init(&w->done, 0);
#if defined(USE_TAS)
    w->initializer.context_opaque = NULL;
#else
    w->initializer.index = c->index;
#endif
#if defined(USE_IX)
    w->initializer.batch_depth = c->batch_depth ? c->batch_depth : 1024;
#endif
    return 0;
}
int mux_worker_spawn(struct mux_worker **out, const struct mux_worker_config *config,
                     mux_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = NULL;
#if defined(USE_CALADAN)
    if (!mux_caladan_in_runtime()) return -EPERM;
#endif
    int guard = mux_worker_critical_enter();
    struct mux_worker *w = calloc(1, sizeof(*w));
    mux_worker_critical_exit(guard);
    if (!w) return -ENOMEM;
    int ret = child_configure(w, config, fn);
    if (!ret) {
#if defined(USE_CALADAN)
        ret = thread_spawn(worker_entry, w);
#else
        ret = -pthread_create(&w->thread, NULL, native_entry, w);
#endif
    }
    if (ret) {
        guard = mux_worker_critical_enter(); free(w); mux_worker_critical_exit(guard);
        return ret;
    }
    *out = w;
    return 0;
}
int mux_worker_join(struct mux_worker *w)
{
    if (!w || !w->standalone) return -EINVAL;
    if (owns(w)) return -EDEADLK;
#if defined(USE_CALADAN)
    while (!atomic_load_explicit(&w->done, memory_order_acquire)) mux_worker_yield();
#else
    int ret = pthread_join(w->thread, NULL);
    if (ret) return -ret;
#endif
    int ready = atomic_load(&w->ready);
    int error = w->error ? w->error : ready < 0 ? ready : 0;
    int guard = mux_worker_critical_enter(); free(w); mux_worker_critical_exit(guard);
    return error;
}
struct root_entry { int argc; char **argv; int (*fn)(int, char **); int status; };
static void root_run(struct mux_worker *worker, void *arg)
{
    struct root_entry *root = arg;
    mux_worker_ready(worker);
    root->status = root->fn(root->argc, root->argv);
}
static int run_entry(int argc, char **argv, int (*entry)(int, char **), int controller)
{
    if (mux_worker_active()) return -EPERM;
    if (argc < 1 || !argv || !argv[0] || !entry) return -EINVAL;
    int split = 1;
    while (split < argc && strcmp(argv[split], "--")) ++split;
    struct mux_initializer init = {.program = argv[0]};
    if (split < argc) {
        init.argc = argc - split - 1; init.argv = argv + split + 1;
    }
    int ret = mux_init(&init);
    if (ret < 0) return ret == -1 ? -mux_errno() : ret;
    int app_argc = split;
    char **app_argv = calloc((size_t)app_argc + 1, sizeof(*app_argv));
    if (!app_argv) return -ENOMEM;
    app_argv[0] = argv[0];
    for (int i = 1; i < app_argc; ++i) app_argv[i] = argv[i];
    if (controller) {
        ret = entry(app_argc, app_argv);
        free(app_argv);
        return ret;
    }
    struct root_entry root = {app_argc, app_argv, entry, 0};
    struct mux_worker_config cfg = {.cpu = -1, .arg = &root};
    struct mux_worker_group *g = NULL;
    ret = mux_workers_start(&g, 1, &cfg, root_run);
    if (g) {
        int joined = mux_workers_join(g);
        if (!ret) ret = joined;
    }
    free(app_argv);
    return ret ? ret : root.status;
}

int mux_worker_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, 0);
}

int mux_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, 1);
}
