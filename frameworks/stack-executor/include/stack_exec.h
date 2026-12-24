#ifndef STACK_EXEC_H
#define STACK_EXEC_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>

struct stack_worker;
struct stack_worker_group;
struct stack_worker_config {
    unsigned index;
    int cpu; /* -1: backend default; explicit affinity requires capability */
    unsigned batch_depth; /* 0 selects 1024 */
    void *arg;
    unsigned flags; /* STACK_WORKER_REQUIRE_*; unknown bits fail with -EINVAL */
};
enum {
    /* The worker runs on a native thread-local storage block of its own for
     * its whole life. A no-op where STACK_WORKER_NATIVE_TLS is unconditional.
     * Caladan honors it for groups only (STACK_WORKER_NATIVE_TLS_ON_REQUEST);
     * Caladan spawn and Seastar return -ENOTSUP. */
    STACK_WORKER_REQUIRE_NATIVE_TLS = 1u << 0
};
typedef void (*stack_worker_fn)(struct stack_worker *, void *);
enum {
    STACK_WORKER_BLOCKING_CALLS = 1u << 0,
    STACK_WORKER_THREAD_AFFINITY = 1u << 1,
    STACK_WORKER_NATIVE_TLS = 1u << 2,
    /* Backend initialization permits subsequent process fork/daemonization. */
    STACK_WORKER_FORK = 1u << 3,
    /* Network descriptors may be passed to native socket syscalls/sendfile. */
    STACK_WORKER_NATIVE_SOCKETS = 1u << 4,
    /* Native busy-poll network execution (not control-plane notifications):
     * poll without waiting. The engine runs inside the worker's own calls (IX,
     * ntcp, rdma, the DPDK executors) or on cores of its own (TAS, VPP). Not mTCP:
     * its engine's thread shares the worker's core and wakes it from a wait. */
    STACK_WORKER_BUSY_POLL = 1u << 5,
    /* stack_workers_start honors STACK_WORKER_REQUIRE_NATIVE_TLS; such workers
     * also report STACK_WORKER_NATIVE_TLS. Caladan lends each one the block of
     * a parked native thread created by start, with every signal blocked
     * (glibc's internal SIGCANCEL and SIGSETXID too), and joined by
     * stack_workers_join after the worker exits (running its TSD and
     * thread_local destructors). The mask keeps handlers off the parked
     * thread only: a handler delivered to the Caladan kthread carrying the
     * worker still runs on the lent block. pthread_self() and sched_getcpu()
     * describe that parked thread. No setuid-family call may run while any
     * block is lent: glibc's broadcast to every thread cannot complete then. */
    STACK_WORKER_NATIVE_TLS_ON_REQUEST = 1u << 6
};
/* Native control threads only. Configs are copied, args remain caller-owned.
 * On partial failure *out is joinable: stop callbacks before joining.
 * Returning before ready reports -ECANCELED. Ready marks callback-defined
 * initialization; callers must gate advertised service readiness separately
 * when listener setup is performed in a subsequent control-plane phase.
 * IX/mTCP context indices cannot be reused or shared by native threads.
 * Seastar requires an active run() lifecycle on this native controller;
 * indices name distinct shards, cpu must be -1. See stack_exec_seastar.h.
 * USE_IIP: batch-only, exactly all enabled EAL owners once per group; index is
 * rte_lcore_index(lcore_id), cpu must be -1. Only the controller entry pthread
 * may start/join; one outstanding group, including completed unjoined groups.
 * EAL main is an owner, not the controller. Failed fini prevents owner reuse.
 * Stop live callbacks and join before returning; no forced cancellation. */
int stack_workers_start(struct stack_worker_group **out, unsigned count,
                      const struct stack_worker_config *configs, stack_worker_fn fn);
void stack_worker_ready(struct stack_worker *worker);
/* Incremental, immediately returning spawn. Child must call ready; init/early
 * exit errors are returned by join. Single joiner, no use after join.
 * Caladan spawn requires a running runtime; join cooperatively yields there.
 * Seastar spawn requires an unused shard; occupied shards return -EBUSY.
 * Its managed join yields cooperatively (never blocks the reactor).
 * Errors are negative errno; joining self returns -EDEADLK.
 * USE_IIP: spawn and individual join return -ENOTSUP (spawn clears *out). */
int stack_worker_spawn(struct stack_worker **out, const struct stack_worker_config *config,
                     stack_worker_fn fn);
int stack_worker_join(struct stack_worker *worker);
/* Native-control entrypoint. Before first standalone --: entry arguments;
 * after it: backend initialization arguments. Without --: all args to entry.
 * Root readiness means execution entry, NOT listener readiness. Returns entry
 * status, or negative errno for launch/cleanup failures.
 * USE_IIP: worker_run requires exactly one enabled EAL owner. */
int stack_worker_run(int argc, char **argv, int (*entry)(int, char **));
/* Same argument split and global initialization, but entry runs on the native
 * controller without consuming a stack context. Entry owns group start/join;
 * N network executors use indices 0..N-1. Controller I/O must remain native.
 * USE_IIP: one lifecycle per process, init on original/EAL-main thread, entry
 * on a separate native pthread. Native TLS/blocking capability promises neither
 * incremental spawn nor network progress while an owner blocks. */
int stack_controller_run(int argc, char **argv, int (*entry)(int, char **));
/* Stable, max_align_t-aligned, zeroed storage per static-object key. Repeated
 * requests must use the same size. USE_IIP storage remains valid through provider
 * fini. Freed at worker exit; native nonworkers use
 * pthread-local storage freed at thread exit. Returns NULL on error. */
void *stack_worker_local(const void *key, size_t size);
int stack_workers_join(struct stack_worker_group *group);
int stack_worker_listen_epoll(struct stack_worker *worker, int listenfd, int epollfd);
unsigned stack_worker_capabilities(void);
int stack_worker_set_affinity(int cpu);
void stack_worker_yield(void);
int stack_worker_active(void);
/* Allocation-free logical libc errno slot; NULL outside managed non-native-TLS
 * workers. Separate from backend errno; libc bridging requires linking
 * StackExecutor::workers_errno instead of StackExecutor::workers. */
int *stack_worker_errno_location(void);
#if defined(USE_CALADAN)
int stack_worker_critical_enter(void);
void stack_worker_critical_exit(int token);
#else
/* Seastar has no preemptive worker scheduling to disable. These guards do NOT
 * prevent cooperative yields or future waits; never hold a non-yield-safe
 * invariant across such operations. */
static inline int stack_worker_critical_enter(void) { return 0; }
static inline void stack_worker_critical_exit(int token) { (void)token; }
#endif

#ifdef __cplusplus
}
class stack_worker_guard {
    int token_;
public:
    stack_worker_guard() : token_(stack_worker_critical_enter()) {}
    ~stack_worker_guard() { stack_worker_critical_exit(token_); }
    stack_worker_guard(const stack_worker_guard&) = delete;
    stack_worker_guard& operator=(const stack_worker_guard&) = delete;
};
#endif
#endif
