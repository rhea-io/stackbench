#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "worker_tls.h"
#include <linux/futex.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { DONOR_STARTING, DONOR_PARKED, DONOR_RELEASED };

/* Raw syscalls: libc's syscall() would write errno into the lent block. */
static long raw_syscall(long nr, long a, long b, long c, long d)
{
    register long r10 __asm__("r10") = d;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}
static long futex(atomic_int *word, int op, int value)
{
    return raw_syscall(SYS_futex, (long)word, op, value, 0);
}
static void *donor(void *arg)
{
    struct worker_tls *tls = arg;
    /* glibc keeps its SIGCANCEL (32) and SIGSETXID (33) out of every mask it
     * sets, so their handlers could run on the donor; the kernel blocks them.
     * Valid arguments: this cannot fail. */
    uint64_t internal = 1ull << (32 - 1) | 1ull << (33 - 1);
    raw_syscall(SYS_rt_sigprocmask, SIG_BLOCK, (long)&internal, 0, sizeof(internal));
    uintptr_t tp;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(tp));
    tls->tid = gettid();
    atomic_store_explicit(&tls->tp, tp, memory_order_relaxed);
    atomic_store_explicit(&tls->state, DONOR_PARKED, memory_order_release);
    futex(&tls->state, FUTEX_WAKE_PRIVATE, 1);
    /* Lent from here on: plain memory and raw syscalls only, no cancellation. */
    while (atomic_load_explicit(&tls->state, memory_order_acquire) != DONOR_RELEASED)
        futex(&tls->state, FUTEX_WAIT_PRIVATE, DONOR_PARKED);
    return NULL;
}

int worker_tls_create(struct worker_tls *tls)
{
    atomic_init(&tls->tp, 0);
    atomic_init(&tls->state, DONOR_STARTING);
    pthread_attr_t attr;
    int ret = pthread_attr_init(&attr);
    if (ret) return -ret;
    sigset_t all;
    sigfillset(&all);
    ret = pthread_attr_setsigmask_np(&attr, &all);
    if (!ret) ret = pthread_create(&tls->thread, &attr, donor, tls);
    pthread_attr_destroy(&attr);
    if (ret) return -ret;
    while (atomic_load_explicit(&tls->state, memory_order_acquire) == DONOR_STARTING)
        futex(&tls->state, FUTEX_WAIT_PRIVATE, DONOR_STARTING);
    return 0;
}

void worker_tls_release(struct worker_tls *tls)
{
    atomic_store_explicit(&tls->state, DONOR_RELEASED, memory_order_release);
    futex(&tls->state, FUTEX_WAKE_PRIVATE, 1);
    pthread_join(tls->thread, NULL);
}
