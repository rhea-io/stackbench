#ifndef STACK_EXEC_WORKER_TLS_H
#define STACK_EXEC_WORKER_TLS_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

/* A parked native thread ("donor") lending its complete glibc thread block:
 * static TLS, errno, TSD, malloc cache, canary and pointer guard. The borrower
 * installs worker_tls_pointer() as its FS base. Once created, the donor reads
 * and writes no thread-local state until released; release runs its TSD and
 * thread_local destructors and frees the block. No dependency on Caladan. */
struct worker_tls {
    pthread_t thread;
    atomic_uintptr_t tp; /* the donor's thread pointer, %fs:0 */
    atomic_int state; /* futex word */
    int tid;
};
/* Native threads only. Zero or negative errno; on success the donor is parked
 * with every signal blocked, glibc's internal SIGCANCEL and SIGSETXID too: no
 * signal handler runs on the donor itself, but handlers delivered to the thread
 * carrying the borrower still run on the lent block, and a setuid-family call
 * made while a donor exists waits for it forever. */
int worker_tls_create(struct worker_tls *tls);
static inline uintptr_t worker_tls_pointer(struct worker_tls *tls)
{
    return atomic_load_explicit(&tls->tp, memory_order_relaxed);
}
/* Only after the borrower's last access to the block, ordered before this call.
 * Returns after the donor has exited. */
void worker_tls_release(struct worker_tls *tls);

#endif
