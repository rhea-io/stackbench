/* LIVE probe of per-worker TLS blocks on a real Caladan runtime, through the
 * socket-mux provider. Built with the checks, never run in the build sandbox:
 * it needs iokerneld, ksched and a runtime config with at least two kthreads.
 *   worker-tls-probe [borrowers [migrations [wakers [seconds]]]] -- --config <file>
 * Borrowers request STACK_WORKER_REQUIRE_NATIVE_TLS and park; plain workers
 * ("wakers") ready them only from another kthread, since thread_ready queues
 * on the waker's kthread. After every wake a borrower checks %fs:0, its TLS
 * values and addresses, errno, TSD and getcpu. After join, every donor must
 * have run the borrower's destructors on the borrower's block and be gone. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stack_exec.h>
#include <socket_mux.h>
#include <errno.h>
#include <immintrin.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <runtime/sync.h>
#include <runtime/thread.h>

enum { MAX_BORROWERS = 64 };

/* The libstdc++ thread_local destructor mechanism. */
extern int __cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso);
extern void *__dso_handle;

struct borrower {
    spinlock_t lock;
    thread_t *thread;
    bool parked;
    unsigned kthread;
    unsigned wakes, migrations, kthreads, stale_rseq;
    unsigned failures;
    char failure[160];
    atomic_int key_tid, atexit_tid, atexit_saw_borrower;
};
static struct borrower borrowers[MAX_BORROWERS];
static unsigned borrower_count = 2, migrations_wanted = 16, waker_count = 4, seconds = 60;
static atomic_uint finished, waker_failures;
static atomic_bool timed_out;
static pthread_key_t key;
static __thread struct borrower *owner;
static __thread unsigned long counter;

static void failed(struct borrower *b, int line, const char *what)
{
    if (!b->failures++) snprintf(b->failure, sizeof(b->failure), "line %d: %s", line, what);
}
#define EXPECT(b, cond) do { if (!(cond)) failed(b, __LINE__, #cond); } while (0)

static uint64_t fs0(void)
{
    uint64_t value;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(value));
    return value;
}
static uint64_t kthread_base(void)
{
    preempt_disable();
    uint64_t base = perthread_read(runtime_fsbase);
    preempt_enable();
    return base;
}

static void key_destructor(void *arg)
{
    struct borrower *b = arg;
    free(malloc(32)); /* Wrapped: must not enter the runtime on the donor. */
    atomic_store(&b->key_tid, (int)gettid());
}
static void atexit_destructor(void *arg)
{
    struct borrower *b = arg;
    atomic_store(&b->atexit_saw_borrower, owner == b && counter == b->wakes);
    atomic_store(&b->atexit_tid, (int)gettid());
}

/* vDSO getcpu and mux_getcpu against the raw syscall on one kthread;
 * sched_getcpu reads the donor's rseq area and is only counted. */
static void check_cpu(struct borrower *b)
{
    for (int tries = 0; tries < 3; ++tries) {
        unsigned before = ~0u, after = ~0u, vdso = ~0u;
        preempt_disable();
        syscall(SYS_getcpu, &before, NULL, NULL);
        int ret = getcpu(&vdso, NULL);
        int mux = mux_getcpu();
        int rseq = sched_getcpu();
        syscall(SYS_getcpu, &after, NULL, NULL);
        preempt_enable();
        if (before != after) continue; /* The kernel moved the kthread. */
        EXPECT(b, !ret && vdso == before && mux == (int)before);
        b->stale_rseq += rseq != (int)before;
        return;
    }
    failed(b, __LINE__, "kthread kept changing CPUs");
}

static void borrow(struct stack_worker *self, struct borrower *b)
{
    uint64_t tp = fs0();
    EXPECT(b, _readfsbase_u64() == tp && tp != kthread_base());
    EXPECT(b, stack_worker_capabilities() & STACK_WORKER_NATIVE_TLS);
    EXPECT(b, !stack_worker_errno_location() && mux_caladan_in_runtime());
    EXPECT(b, !owner && !counter); /* A fresh block. */
    owner = b;
    unsigned long *counter_at = &counter;
    int *errno_at = &errno;
    EXPECT(b, !pthread_setspecific(key, b));
    EXPECT(b, !__cxa_thread_atexit_impl(atexit_destructor, b, &__dso_handle));
    stack_worker_ready(self);
    uint64_t visited = 0;
    while (b->migrations < migrations_wanted && !atomic_load(&timed_out)) {
        int expected = (int)(10000 * (b - borrowers + 1) + b->wakes);
        errno = expected;
        ++counter;
        spin_lock_np(&b->lock);
        unsigned before = get_current_affinity();
        b->kthread = before;
        b->thread = thread_self();
        b->parked = true;
        thread_park_and_unlock_np(&b->lock);
        preempt_disable();
        unsigned after = get_current_affinity();
        preempt_enable();
        ++b->wakes;
        b->migrations += after != before;
        visited |= 1ull << (after % 64);
        EXPECT(b, fs0() == tp && _readfsbase_u64() == tp && tp != kthread_base());
        EXPECT(b, &counter == counter_at && counter == b->wakes && owner == b);
        EXPECT(b, &errno == errno_at && errno == expected);
        EXPECT(b, pthread_getspecific(key) == b);
        check_cpu(b);
    }
    b->kthreads = (unsigned)__builtin_popcountll(visited);
    atomic_fetch_add(&finished, 1);
}

static void wake(struct stack_worker *self)
{
    unsigned caps = stack_worker_capabilities();
    if ((caps & STACK_WORKER_NATIVE_TLS) || !(caps & STACK_WORKER_NATIVE_TLS_ON_REQUEST))
        atomic_fetch_add(&waker_failures, 1);
    stack_worker_ready(self);
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (atomic_load(&finished) < borrower_count) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        bool late = now.tv_sec - start.tv_sec > (time_t)seconds;
        if (late) atomic_store(&timed_out, true);
        for (unsigned i = 0; i < borrower_count; ++i) {
            struct borrower *b = &borrowers[i];
            spin_lock_np(&b->lock);
            if (b->parked && (late || b->kthread != get_current_affinity())) {
                b->parked = false;
                thread_ready(b->thread);
            }
            spin_unlock_np(&b->lock);
        }
        thread_yield();
    }
}

static void run(struct stack_worker *self, void *arg)
{
    unsigned index = (unsigned)(uintptr_t)arg;
    if (index < borrower_count) borrow(self, &borrowers[index]);
    else wake(self);
}

static int task_exists(int tid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d", tid);
    return access(path, F_OK) == 0;
}
static unsigned argument(int argc, char **argv, int i, unsigned fallback)
{
    return argc > i ? (unsigned)strtoul(argv[i], NULL, 10) : fallback;
}

static int probe(int argc, char **argv)
{
    borrower_count = argument(argc, argv, 1, borrower_count);
    migrations_wanted = argument(argc, argv, 2, migrations_wanted);
    waker_count = argument(argc, argv, 3, waker_count);
    seconds = argument(argc, argv, 4, seconds);
    if (!borrower_count || borrower_count > MAX_BORROWERS || migrations_wanted < 8 ||
        !waker_count || !seconds) {
        fprintf(stderr, "usage: %s [borrowers 1-%d [migrations >= 8 [wakers >= 1 [seconds]]]] "
                "-- --config <file>\n", argv[0], MAX_BORROWERS);
        return 2;
    }
    printf("LIVE: %u borrowers with their own TLS blocks, %u wakers, %u forced migrations "
           "each (deadline %us)\n", borrower_count, waker_count, migrations_wanted, seconds);
    if (stack_worker_capabilities() != STACK_WORKER_NATIVE_TLS_ON_REQUEST) {
        fprintf(stderr, "FAIL: controller capabilities %#x\n", stack_worker_capabilities());
        return 1;
    }
    if (pthread_key_create(&key, key_destructor)) return 1;
    unsigned count = borrower_count + waker_count;
    struct stack_worker_config *configs = calloc(count, sizeof(*configs));
    if (!configs) return 1;
    for (unsigned i = 0; i < count; ++i) {
        configs[i] = (struct stack_worker_config){
            .index = i, .cpu = -1, .arg = (void *)(uintptr_t)i,
            .flags = i < borrower_count ? STACK_WORKER_REQUIRE_NATIVE_TLS : 0};
        if (i < borrower_count) spin_lock_init(&borrowers[i].lock);
    }
    struct stack_worker_group *group = NULL;
    int ret = stack_workers_start(&group, count, configs, run);
    int joined = group ? stack_workers_join(group) : 0;
    free(configs);
    if (ret || joined) {
        fprintf(stderr, "FAIL: start %d, join %d\n", ret, joined);
        return 1;
    }
    int failures = atomic_load(&timed_out) || atomic_load(&waker_failures);
    for (unsigned i = 0; i < borrower_count; ++i) {
        struct borrower *b = &borrowers[i];
        int tid = atomic_load(&b->key_tid);
        struct timespec pause = {0, 1000000};
        for (int waited = 0; tid > 0 && task_exists(tid) && waited < 5000; ++waited)
            nanosleep(&pause, NULL);
        bool released = tid > 0 && tid != gettid() && atomic_load(&b->atexit_tid) == tid &&
            atomic_load(&b->atexit_saw_borrower) && !task_exists(tid);
        bool ok = !b->failures && b->migrations >= migrations_wanted && b->kthreads >= 2 &&
            released;
        failures += !ok;
        printf("borrower %u: %u wakes, %u migrations over %u kthreads, %u stale sched_getcpu, "
               "donor %d %s%s%s\n", i, b->wakes, b->migrations, b->kthreads, b->stale_rseq, tid,
               released ? "released after join" : "NOT released", b->failures ? ", " : "",
               b->failure);
    }
    if (atomic_load(&timed_out)) fprintf(stderr, "FAIL: deadline reached\n");
    if (atomic_load(&waker_failures)) fprintf(stderr, "FAIL: waker capabilities\n");
    printf("%s worker-tls-probe\n", failures ? "FAIL (LIVE)" : "PASS (LIVE)");
    return failures ? 1 : 0;
}

int main(int argc, char **argv)
{
    int ret = stack_controller_run(argc, argv, probe);
    if (ret < 0) fprintf(stderr, "FAIL: stack_controller_run: %d\n", ret);
    fflush(NULL);
    /* The Caladan runtime has no shutdown; leave without exit handlers. */
    _exit(ret ? 1 : 0);
}
