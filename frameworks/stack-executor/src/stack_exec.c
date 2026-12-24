#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "stack_exec.h"
#include "stack_exec_backend.h"
#include <errno.h>
#include <stdint.h>
#include <sched.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stddef.h>
#if defined(USE_CALADAN)
#include <linux/futex.h>
#include <sys/syscall.h>
#include <runtime/thread.h>
#include "worker_tls.h"
#endif

struct worker_local {
    struct worker_local *next;
    const void *key;
    size_t size;
    max_align_t data[];
};
struct stack_worker {
    struct stack_worker_config config;
    stack_worker_fn fn;
    pthread_t thread;
    atomic_int ready; /* 0 pending, 1 ready, negative errno */
    atomic_int done;
    int error;
    int libc_error;
    int standalone;
    struct worker_local *locals;
#if defined(USE_CALADAN)
    struct worker_tls tls; /* with STACK_WORKER_REQUIRE_NATIVE_TLS only */
#endif
};
struct stack_worker_group {
    unsigned count;
    atomic_int spawned;
    struct stack_worker workers[];
};
#if defined(USE_CALADAN)
static atomic_flag runtime_claimed = ATOMIC_FLAG_INIT;

/* The controller sleeps until a worker is done, as in pthread_join: it often
 * shares the worker's CPU. */
static void done_wait(atomic_int *done)
{
    while (!atomic_load_explicit(done, memory_order_acquire))
        syscall(SYS_futex, done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
}
/* The store is the last access: control may free the group and the worker's TLS
 * block right after it. The wake only names the address, and it is no libc
 * call, which could touch errno in that block. */
static inline __attribute__((always_inline)) void done_set(atomic_int *done)
{
    long ret;
    atomic_store_explicit(done, 1, memory_order_release);
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"((long)SYS_futex), "D"(done), "S"((long)FUTEX_WAKE_PRIVATE), "d"(1L)
                     : "rcx", "r11", "memory");
    (void)ret;
}
#else
static _Thread_local struct stack_worker *current;
#endif

static struct stack_worker *current_worker(void)
{
#if defined(USE_CALADAN)
    return stack_exec_backend_current_worker();
#else
    return current;
#endif
}
static const unsigned known_flags = STACK_WORKER_REQUIRE_NATIVE_TLS;
#if defined(USE_CALADAN)
static int own_tls(struct stack_worker *w)
{
    return w && (w->config.flags & STACK_WORKER_REQUIRE_NATIVE_TLS);
}
#endif
int *stack_worker_errno_location(void)
{
#if defined(USE_CALADAN)
    /* One backend lookup; workers with their own block use its errno. */
    struct stack_worker *w = current_worker();
    return w && !own_tls(w) ? &w->libc_error : NULL;
#else
    if (stack_worker_capabilities() & STACK_WORKER_NATIVE_TLS) return NULL;
    struct stack_worker *w = current_worker();
    return w ? &w->libc_error : NULL;
#endif
}

static void local_free(void *arg)
{
    struct worker_local *p = arg;
    int guard = stack_worker_critical_enter();
    while (p) {
        struct worker_local *next = p->next;
        free(p);
        p = next;
    }
    stack_worker_critical_exit(guard);
}
static pthread_key_t local_key;
static pthread_once_t local_once = PTHREAD_ONCE_INIT;
static int local_key_error;
static void local_key_init(void) { local_key_error = pthread_key_create(&local_key, local_free); }
void *stack_worker_local(const void *key, size_t size)
{
    int error = 0;
    struct stack_worker *w = current_worker();
    struct worker_local *head = NULL;
    if (!key || !size) error = EINVAL;
    else if (size > SIZE_MAX - sizeof(struct worker_local)) error = EOVERFLOW;
#if defined(USE_CALADAN)
    else if (stack_exec_backend_in_runtime() && !w) error = EPERM;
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
        int guard = stack_worker_critical_enter();
        struct worker_local *p = calloc(1, sizeof(*p) + size);
        error = p ? 0 : ENOMEM;
        if (p) {
            p->key = key; p->size = size; p->next = head;
            if (w) w->locals = p;
            else error = pthread_setspecific(local_key, p);
            if (error) free(p);
        }
        stack_worker_critical_exit(guard);
        if (!error) return p->data;
    }
#if defined(USE_CALADAN)
    stack_exec_backend_error(error);
#else
    errno = error;
#endif
    return NULL;
}

unsigned stack_worker_capabilities(void)
{
#if defined(USE_CALADAN)
    /* Other workers share their kthread's block, the controller its own. */
    return STACK_WORKER_NATIVE_TLS_ON_REQUEST |
        (own_tls(current_worker()) ? STACK_WORKER_NATIVE_TLS : 0);
#else
    return STACK_WORKER_BLOCKING_CALLS | STACK_WORKER_NATIVE_TLS
#if defined(USE_LINUX) || defined(USE_TAS) || defined(USE_EPOLL_URING) || defined(USE_VPP) || defined(USE_GVISOR) \
    || defined(USE_RDMA)
        | STACK_WORKER_THREAD_AFFINITY
#endif
#if defined(USE_LINUX) || defined(USE_EPOLL_URING)
        | STACK_WORKER_FORK | STACK_WORKER_NATIVE_SOCKETS
#endif
#if defined(USE_IX) || defined(USE_TAS) || defined(USE_VPP) || defined(USE_NTCP) || defined(USE_RDMA)
        | STACK_WORKER_BUSY_POLL
#endif
        ;
#endif
}
int stack_worker_active(void)
{
#if defined(USE_CALADAN)
    return stack_exec_backend_in_runtime();
#else
    return current != NULL;
#endif
}
#if defined(USE_CALADAN)
int stack_worker_critical_enter(void)
{
    if (!stack_exec_backend_in_runtime()) return 0;
    preempt_disable();
    return 1;
}
void stack_worker_critical_exit(int token)
{
    if (token) preempt_enable();
}
#endif
int stack_worker_set_affinity(int cpu)
{
    if (!(stack_worker_capabilities() & STACK_WORKER_THREAD_AFFINITY))
        return -ENOTSUP;
    if (cpu == -1) return 0;
    if (cpu < 0 || cpu >= CPU_SETSIZE) return -EINVAL;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) ? -errno : 0;
}
void stack_worker_yield(void)
{
#if defined(USE_CALADAN)
    if (stack_exec_backend_in_runtime()) { thread_yield(); return; }
#elif defined(USE_IX) || defined(USE_TAS) || defined(USE_VPP) || defined(USE_NTCP) || defined(USE_RDMA)
    /* Busy-poll owners: the next stack call makes progress, and usleep(1)
     * costs ~55 us. */
    if (current) {
#if defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#elif defined(__aarch64__)
        __asm__ volatile("yield");
#else
#error "no CPU pause for this architecture"
#endif
        return;
    }
#elif defined(USE_MTCP)
    /* mTCP's network thread shares the owner's core: hand it the CPU.
     * sched_yield, not usleep(1), which sleeps ~55 us (timer slack). */
    if (current) { sched_yield(); return; }
#endif
    usleep(1);
}
static int owns(struct stack_worker *w) { return w && current_worker() == w; }
void stack_worker_ready(struct stack_worker *w)
{
    if (!owns(w)) return;
    int pending = 0;
    atomic_compare_exchange_strong(&w->ready, &pending, 1);
}
int stack_worker_listen_epoll(struct stack_worker *w, int listenfd, int epollfd)
{
    if (!owns(w)) return -EPERM;
    int ret = stack_exec_backend_listen(listenfd, epollfd, &w->config);
    if (ret) {
        ret = ret == -1 ? -stack_exec_backend_errno() : ret;
        if (ret >= 0) ret = -EIO;
        w->error = ret;
        int pending = 0;
        atomic_compare_exchange_strong(&w->ready, &pending, ret);
    }
    return ret;
}
/* Everything a worker does before publishing done; ret is an earlier error. */
static __attribute__((noinline)) void worker_run(struct stack_worker *w, int ret)
{
#if !defined(USE_CALADAN)
    current = w;
#endif
    if (!ret && w->config.cpu != -1) ret = stack_worker_set_affinity(w->config.cpu);
    if (!ret) {
        ret = stack_exec_backend_thread_init(&w->config);
#if !defined(USE_CALADAN)
        if (ret == -1) ret = errno ? -errno : -EIO;
#endif
        if (ret > 0) ret = -ret;
    }
    if (!ret) {
#if defined(USE_CALADAN)
        stack_exec_backend_set_worker(w);
#endif
        w->fn(w, w->config.arg);
        local_free(w->locals);
        w->locals = NULL;
#if !defined(USE_IX) && !defined(USE_MTCP)
        ret = stack_exec_backend_thread_fini();
#endif
    }
#if defined(USE_IX) || defined(USE_MTCP)
    int cleanup = stack_exec_backend_thread_fini();
    if (cleanup && !ret) ret = cleanup;
#endif
    if (ret) w->error = ret;
    int pending = 0;
    atomic_compare_exchange_strong(&w->ready, &pending,
                                   w->error ? w->error : -ECANCELED);
#if !defined(USE_CALADAN)
    current = NULL;
#endif
}
static void worker_entry(void *arg)
{
    struct stack_worker *w = arg;
    worker_run(w, 0);
#if defined(USE_CALADAN)
    done_set(&w->done);
#else
    /* Last access: control may free the group immediately after this store. */
    atomic_store_explicit(&w->done, 1, memory_order_release);
#endif
}
#if defined(USE_CALADAN)
/* First function of a worker with its own block. It must not read thread-local
 * state itself: compilers keep the thread pointer and errno address across the
 * switch within a function. Hence noinline callees and no canary. After done
 * the joiner frees the block; thread_exit then restores the kthread's base. */
static __attribute__((noinline, no_stack_protector)) void worker_tls_entry(void *arg)
{
    struct stack_worker *w = arg;
    /* thread_set_fsbase stores fsbase before has_fsbase: a migration between
     * the two would leave the worker on another kthread's block. */
    preempt_disable();
    thread_set_fsbase(thread_self(), worker_tls_pointer(&w->tls));
    preempt_enable();
    worker_run(w, stack_exec_backend_tls_attach());
    stack_exec_backend_tls_detach();
    done_set(&w->done);
}
static void runtime_main(void *arg)
{
    struct stack_worker_group *g = arg;
    for (unsigned i = 0; i < g->count; ++i) {
        struct stack_worker *w = &g->workers[i];
        if (thread_spawn(own_tls(w) ? worker_tls_entry : worker_entry, w)) abort();
    }
    atomic_store_explicit(&g->spawned, 1, memory_order_release);
    /* No group access after publishing spawned. The runtime outlives groups. */
    for (;;) { preempt_disable(); thread_park_and_preempt_enable(); }
}
static void *bootstrap(void *arg)
{
    stack_exec_backend_run(runtime_main, arg);
    /* Runtime initialization can leave live kthreads even on failure. */
    abort();
}
#else
static void *native_entry(void *arg) { worker_entry(arg); return NULL; }
#endif

int stack_workers_start(struct stack_worker_group **out, unsigned count,
                      const struct stack_worker_config *configs, stack_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if (stack_worker_active()) return -EPERM;
    if (!count || !configs || !fn) return -EINVAL;
    for (unsigned i = 0; i < count; ++i) {
        if (configs[i].index > INT_MAX || configs[i].batch_depth > INT_MAX ||
            configs[i].cpu < -1 || configs[i].cpu >= CPU_SETSIZE ||
            (configs[i].flags & ~known_flags)) return -EINVAL;
        if (configs[i].cpu != -1 &&
            !(stack_worker_capabilities() & STACK_WORKER_THREAD_AFFINITY)) return -ENOTSUP;
    }
#if defined(USE_NTCP) || defined(USE_RDMA)
    /* No stack thread: each worker drives its own owner, every configured one. */
    int owners = stack_exec_backend_owners(count);
    if (owners) return owners;
#endif
    if (sizeof(struct stack_worker) > (SIZE_MAX - sizeof(struct stack_worker_group)) / count)
        return -EOVERFLOW;
    struct stack_worker_group *g = calloc(1, sizeof(*g) + count * sizeof(g->workers[0]));
    if (!g) return -ENOMEM;
    atomic_init(&g->spawned, 0);
    for (unsigned i = 0; i < count; ++i) {
        struct stack_worker *w = &g->workers[i];
        w->config = configs[i];
        w->fn = fn;
        atomic_init(&w->ready, 0);
        atomic_init(&w->done, 0);
    }
#if defined(USE_CALADAN)
    if (atomic_flag_test_and_set(&runtime_claimed)) { free(g); return -EALREADY; }
    g->count = count;
    /* Donors first: workers run as soon as the runtime starts. */
    int ret = 0;
    unsigned lent = 0;
    for (; lent < count; ++lent)
        if (own_tls(&g->workers[lent]) && (ret = worker_tls_create(&g->workers[lent].tls)))
            break;
    pthread_t thread;
    if (!ret) ret = -pthread_create(&thread, NULL, bootstrap, g);
    if (ret) {
        while (lent--)
            if (own_tls(&g->workers[lent])) worker_tls_release(&g->workers[lent].tls);
        atomic_flag_clear(&runtime_claimed);
        free(g);
        return ret;
    }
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
int stack_workers_join(struct stack_worker_group *g)
{
    if (stack_worker_active()) return -EPERM;
    if (!g) return -EINVAL;
    int error = 0;
#if defined(USE_CALADAN)
    while (!atomic_load_explicit(&g->spawned, memory_order_acquire)) usleep(1);
#endif
    for (unsigned i = 0; i < g->count; ++i) {
        struct stack_worker *w = &g->workers[i];
#if defined(USE_CALADAN)
        done_wait(&w->done);
        if (own_tls(w)) worker_tls_release(&w->tls);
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

static int child_configure(struct stack_worker *w, const struct stack_worker_config *c,
                           stack_worker_fn fn)
{
    if (!c || !fn || c->index > INT_MAX || c->batch_depth > INT_MAX ||
        c->cpu < -1 || c->cpu >= CPU_SETSIZE || (c->flags & ~known_flags)) return -EINVAL;
    if (c->cpu != -1 && !(stack_worker_capabilities() & STACK_WORKER_THREAD_AFFINITY))
        return -ENOTSUP;
    w->config = *c;
    w->fn = fn;
    w->standalone = 1;
    atomic_init(&w->ready, 0);
    atomic_init(&w->done, 0);
    return 0;
}
int stack_worker_spawn(struct stack_worker **out, const struct stack_worker_config *config,
                     stack_worker_fn fn)
{
    if (!out) return -EINVAL;
    *out = NULL;
#if defined(USE_CALADAN)
    /* Donors are native threads; spawn runs on a kthread. */
    if (config && (config->flags & ~known_flags)) return -EINVAL;
    if (config && config->flags) return -ENOTSUP;
    if (!stack_exec_backend_in_runtime()) return -EPERM;
#endif
    int guard = stack_worker_critical_enter();
    struct stack_worker *w = calloc(1, sizeof(*w));
    stack_worker_critical_exit(guard);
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
        guard = stack_worker_critical_enter(); free(w); stack_worker_critical_exit(guard);
        return ret;
    }
    *out = w;
    return 0;
}
int stack_worker_join(struct stack_worker *w)
{
    if (!w || !w->standalone) return -EINVAL;
    if (owns(w)) return -EDEADLK;
#if defined(USE_CALADAN)
    while (!atomic_load_explicit(&w->done, memory_order_acquire)) stack_worker_yield();
#else
    int ret = pthread_join(w->thread, NULL);
    if (ret) return -ret;
#endif
    int ready = atomic_load(&w->ready);
    int error = w->error ? w->error : ready < 0 ? ready : 0;
    int guard = stack_worker_critical_enter(); free(w); stack_worker_critical_exit(guard);
    return error;
}
struct root_entry { int argc; char **argv; int (*fn)(int, char **); int status; };
static void root_run(struct stack_worker *worker, void *arg)
{
    struct root_entry *root = arg;
    stack_worker_ready(worker);
    root->status = root->fn(root->argc, root->argv);
}
/* As in stack_exec_dpdk.c, a failed cleanup fails a run that succeeded. */
static int run_end(int ret)
{
#if defined(USE_GVISOR)
    int fini = stack_exec_backend_global_fini ? stack_exec_backend_global_fini() : 0;
    if (!ret) ret = fini;
#endif
    return ret;
}
static int run_entry(int argc, char **argv, int (*entry)(int, char **), int controller)
{
    if (stack_worker_active()) return -EPERM;
    if (argc < 1 || !argv || !argv[0] || !entry) return -EINVAL;
    int split = 1;
    while (split < argc && strcmp(argv[split], "--")) ++split;
    int backend_argc = split < argc ? argc - split - 1 : 0;
    char **backend_argv = split < argc ? argv + split + 1 : NULL;
    int ret = stack_exec_backend_init(argv[0], backend_argc, backend_argv);
    if (ret < 0) return ret == -1 ? -stack_exec_backend_errno() : ret;
    int app_argc = split;
    char **app_argv = calloc((size_t)app_argc + 1, sizeof(*app_argv));
    if (!app_argv) return run_end(-ENOMEM);
    app_argv[0] = argv[0];
    for (int i = 1; i < app_argc; ++i) app_argv[i] = argv[i];
    if (controller) {
        ret = entry(app_argc, app_argv);
        free(app_argv);
        return run_end(ret);
    }
    struct root_entry root = {app_argc, app_argv, entry, 0};
    struct stack_worker_config cfg = {.cpu = -1, .arg = &root};
    struct stack_worker_group *g = NULL;
    ret = stack_workers_start(&g, 1, &cfg, root_run);
    if (g) {
        int joined = stack_workers_join(g);
        if (!ret) ret = joined;
    }
    free(app_argv);
    return run_end(ret ? ret : root.status);
}

int stack_worker_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, 0);
}

int stack_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
    return run_entry(argc, argv, entry, 1);
}
