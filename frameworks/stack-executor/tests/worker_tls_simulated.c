/* SIMULATED: the Caladan executor's donor module (src/worker_tls.c) on native
 * pthreads; no Caladan runtime. Carrier threads stand in for kthreads: each
 * installs a worker's lent block with _writefsbase_u64, the instruction behind
 * Caladan's set_fsbase, resumes the worker's own stack there, and restores its
 * own block when the worker switches back. Every switch moves the worker to
 * the other carrier. Fails, never skips, without FSGSBASE. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "worker_tls.h"
#include <errno.h>
#include <immintrin.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef HWCAP2_FSGSBASE
#define HWCAP2_FSGSBASE (1 << 1)
#endif
enum { WORKERS = 3, CARRIERS = 2, STEPS = 16, STACK_SIZE = 256 << 10 };

/* The libstdc++ thread_local destructor mechanism. */
extern int __cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso);
extern void *__dso_handle;

struct worker {
    unsigned index;
    struct worker_tls tls;
    ucontext_t context;
    ucontext_t *carrier;
    atomic_int next; /* carrier to resume on, -1 once done */
    int done;
    unsigned moves;
    unsigned long *counter;
    int *error;
    atomic_int key_tid, atexit_tid, atexit_saw_worker;
};
struct carrier {
    unsigned index;
    pthread_t thread;
    ucontext_t self;
    uint64_t canary, guard;
};
static struct worker workers[WORKERS];
static struct carrier carriers[CARRIERS];
static atomic_int remaining = WORKERS;
static pthread_key_t key;
static uint64_t canary, guard;
static __thread unsigned long counter;
static __thread struct worker *owner;
static __thread char text[64];

static _Noreturn void fail(int line, const char *what)
{
    fprintf(stderr, "FAIL (SIMULATED) worker_tls_simulated.c:%d: %s\n", line, what);
    _exit(1);
}
#define CHECK(cond) do { if (!(cond)) fail(__LINE__, #cond); } while (0)

static uint64_t fs_word(unsigned offset)
{
    uint64_t value;
    __asm__ volatile("mov %%fs:(%1), %0" : "=r"(value) : "r"((uint64_t)offset));
    return value;
}

static void key_destructor(void *arg)
{
    struct worker *w = arg;
    free(malloc(32)); /* The donor's allocator state is intact. */
    atomic_store(&w->key_tid, gettid());
}
static void atexit_destructor(void *arg)
{
    struct worker *w = arg;
    /* Runs on the donor, in the very block the worker wrote. */
    atomic_store(&w->atexit_saw_worker, owner == w && counter == STEPS);
    atomic_store(&w->atexit_tid, gettid());
}

static void yield(struct worker *w) { swapcontext(&w->context, w->carrier); }
static void worker_main(int index)
{
    struct worker *w = &workers[index];
    uint64_t tp = worker_tls_pointer(&w->tls);
    CHECK(fs_word(0) == tp && _readfsbase_u64() == tp);
    CHECK(pthread_equal(pthread_self(), w->tls.thread));
    CHECK(!owner && !counter); /* A fresh block. */
    owner = w;
    w->counter = &counter;
    w->error = &errno;
    CHECK(!pthread_setspecific(key, w));
    CHECK(!__cxa_thread_atexit_impl(atexit_destructor, w, &__dso_handle));
    char *carried = NULL;
    for (unsigned step = 0; step < STEPS; ++step) {
        char *p = malloc(64 + step);
        CHECK(p);
        snprintf(p, 64, "worker %u step %u %.1f", w->index, step, step / 2.0);
        free(carried); /* Allocated on the other carrier. */
        carried = p;
        snprintf(text, sizeof(text), "%u:%u", w->index, step);
        ++counter;
        errno = (int)(1000 + 100 * w->index + step);
        pid_t before = gettid();
        yield(w);
        w->moves += gettid() != before;
        CHECK(fs_word(0) == tp && _readfsbase_u64() == tp);
        CHECK(&counter == w->counter && counter == step + 1);
        CHECK(&errno == w->error && errno == (int)(1000 + 100 * w->index + step));
        CHECK(owner == w && pthread_getspecific(key) == w);
        CHECK(fs_word(0x28) == canary && fs_word(0x30) == guard);
        char expected[64];
        snprintf(expected, sizeof(expected), "worker %u step %u %.1f", w->index, step, step / 2.0);
        CHECK(!strcmp(carried, expected));
        snprintf(expected, sizeof(expected), "%u:%u", w->index, step);
        CHECK(!strcmp(text, expected));
    }
    free(carried);
    w->done = 1;
    yield(w);
    fail(__LINE__, "a finished worker was resumed");
}

/* Like Caladan's jmp_thread/jmp_runtime: no thread-local access in between. */
static __attribute__((noinline)) void resume(struct carrier *c, struct worker *w, uint64_t own)
{
    w->carrier = &c->self;
    _writefsbase_u64(worker_tls_pointer(&w->tls));
    swapcontext(&c->self, &w->context);
    _writefsbase_u64(own);
}
static void *carrier_main(void *arg)
{
    struct carrier *c = arg;
    uint64_t own = _readfsbase_u64();
    c->canary = fs_word(0x28);
    c->guard = fs_word(0x30);
    while (atomic_load(&remaining)) {
        for (unsigned i = 0; i < WORKERS; ++i) {
            struct worker *w = &workers[i];
            if (atomic_load_explicit(&w->next, memory_order_acquire) != (int)c->index) continue;
            resume(c, w, own);
            CHECK(_readfsbase_u64() == own && fs_word(0) == own);
            if (w->done) {
                atomic_store_explicit(&w->next, -1, memory_order_release);
                atomic_fetch_sub(&remaining, 1);
            } else {
                atomic_store_explicit(&w->next, (int)((c->index + 1) % CARRIERS),
                                      memory_order_release);
            }
        }
        sched_yield();
    }
    return NULL;
}

/* Every signal but SIGKILL and SIGSTOP, glibc's internal SIGCANCEL (32) and
 * SIGSETXID (33) included. */
static void check_blocked(int tid)
{
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/self/task/%d/status", tid);
    FILE *f = fopen(path, "r");
    CHECK(f);
    unsigned long long blocked = 0;
    int found = 0;
    while (!found && fgets(line, sizeof(line), f))
        found = sscanf(line, "SigBlk: %llx", &blocked) == 1;
    fclose(f);
    CHECK(found);
    printf("donor %d SigBlk %016llx\n", tid, blocked);
    for (int sig = 1; sig <= 64; ++sig) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        if (!(blocked >> (sig - 1) & 1)) {
            fprintf(stderr, "signal %d is not blocked on donor %d\n", sig, tid);
            fail(__LINE__, "donor signal mask");
        }
    }
}
static int task_exists(int tid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/task/%d", tid);
    return access(path, F_OK) == 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("SIMULATED: donor module on native pthreads, %d carrier threads standing in "
           "for Caladan kthreads; not real-backend evidence\n", CARRIERS);
    if (!(getauxval(AT_HWCAP2) & HWCAP2_FSGSBASE))
        fail(__LINE__, "FSGSBASE is not enabled; Caladan workers need it");
    canary = fs_word(0x28);
    guard = fs_word(0x30);
    CHECK(!pthread_key_create(&key, key_destructor));
    for (unsigned i = 0; i < WORKERS; ++i) {
        struct worker *w = &workers[i];
        w->index = i;
        CHECK(!worker_tls_create(&w->tls));
        uint64_t tp = worker_tls_pointer(&w->tls);
        CHECK(tp && tp != _readfsbase_u64() && w->tls.tid > 0);
        for (unsigned j = 0; j < i; ++j) CHECK(tp != worker_tls_pointer(&workers[j].tls));
        check_blocked(w->tls.tid);
        CHECK(!getcontext(&w->context));
        w->context.uc_stack.ss_sp = malloc(STACK_SIZE);
        w->context.uc_stack.ss_size = STACK_SIZE;
        w->context.uc_link = NULL;
        CHECK(w->context.uc_stack.ss_sp);
        makecontext(&w->context, (void (*)(void))worker_main, 1, (int)i);
        atomic_init(&w->next, (int)(i % CARRIERS));
    }
    for (unsigned i = 0; i < CARRIERS; ++i) {
        carriers[i].index = i;
        CHECK(!pthread_create(&carriers[i].thread, NULL, carrier_main, &carriers[i]));
    }
    for (unsigned i = 0; i < CARRIERS; ++i) {
        CHECK(!pthread_join(carriers[i].thread, NULL));
        CHECK(carriers[i].canary == canary && carriers[i].guard == guard);
    }
    for (unsigned i = 0; i < WORKERS; ++i) {
        struct worker *w = &workers[i];
        CHECK(w->done && w->moves == STEPS);
        printf("worker %u: %u carrier switches, TLS, errno, TSD, malloc/free, snprintf, "
               "canary and pointer guard intact\n", i, w->moves);
        CHECK(task_exists(w->tls.tid));
        CHECK(!atomic_load(&w->key_tid) && !atomic_load(&w->atexit_tid));
        int tid = w->tls.tid;
        worker_tls_release(&w->tls);
        CHECK(atomic_load(&w->key_tid) == tid && atomic_load(&w->atexit_tid) == tid);
        CHECK(atomic_load(&w->atexit_saw_worker));
        struct timespec pause = {0, 1000000};
        for (int waited = 0; task_exists(tid) && waited < 5000; ++waited) nanosleep(&pause, NULL);
        CHECK(!task_exists(tid));
        printf("worker %u: donor %d ran TSD and thread_local destructors on the worker's "
               "block and is gone after join\n", i, tid);
        free(w->context.uc_stack.ss_sp);
    }
    printf("PASS (SIMULATED) worker_tls_simulated: %d workers x %d switches across %d carriers\n",
           WORKERS, STEPS, CARRIERS);
    return 0;
}
