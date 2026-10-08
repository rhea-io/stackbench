#ifndef SOCKET_MUX_WORKER_H
#define SOCKET_MUX_WORKER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>

struct mux_worker;
struct mux_worker_group;
struct mux_worker_config {
    unsigned index;
    int cpu; /* -1: backend default; explicit affinity requires capability */
    unsigned batch_depth; /* 0 selects 1024 */
    void *arg;
};
typedef void (*mux_worker_fn)(struct mux_worker *, void *);
enum {
    MUX_WORKER_BLOCKING_CALLS = 1u << 0,
    MUX_WORKER_THREAD_AFFINITY = 1u << 1,
    MUX_WORKER_NATIVE_TLS = 1u << 2,
    /* Backend initialization permits subsequent process fork/daemonization. */
    MUX_WORKER_FORK = 1u << 3,
    /* Network descriptors may be passed to native socket syscalls/sendfile. */
    MUX_WORKER_NATIVE_SOCKETS = 1u << 4,
    /* Native busy-poll network execution (not control-plane notifications). */
    MUX_WORKER_BUSY_POLL = 1u << 5
};
/* Native control threads only. Configs are copied, args remain caller-owned.
 * On partial failure *out is joinable: stop callbacks before joining.
 * Returning before ready reports -ECANCELED. Ready marks callback-defined
 * initialization; callers must gate advertised service readiness separately
 * when listener setup is performed in a subsequent control-plane phase.
 * IX/mTCP context indices cannot be reused or shared by native threads. */
int mux_workers_start(struct mux_worker_group **out, unsigned count,
                      const struct mux_worker_config *configs, mux_worker_fn fn);
void mux_worker_ready(struct mux_worker *worker);
/* Incremental, immediately returning spawn. Child must call ready; init/early
 * exit errors are returned by join. Single joiner, no use after join.
 * Caladan spawn requires a running runtime; join cooperatively yields there.
 * Errors are negative errno; joining self returns -EDEADLK. */
int mux_worker_spawn(struct mux_worker **out, const struct mux_worker_config *config,
                     mux_worker_fn fn);
int mux_worker_join(struct mux_worker *worker);
/* Native-control entrypoint. Before first standalone --: entry arguments;
 * after it: mux_init arguments. Without --: all args to entry.
 * Root readiness means execution entry, NOT listener readiness. Returns entry
 * status, or negative errno for launch/cleanup failures. */
int mux_worker_run(int argc, char **argv, int (*entry)(int, char **));
/* Same argument split and global initialization, but entry runs on the native
 * controller without consuming a stack context. Entry owns group start/join;
 * N network executors use indices 0..N-1. Controller I/O must remain native. */
int mux_controller_run(int argc, char **argv, int (*entry)(int, char **));
/* Stable, max_align_t-aligned, zeroed storage per static-object key. Repeated
 * requests must use the same size. Freed at worker exit; native nonworkers use
 * pthread-local storage freed at thread exit. Returns NULL on error. */
void *mux_worker_local(const void *key, size_t size);
int mux_workers_join(struct mux_worker_group *group);
int mux_worker_listen_epoll(struct mux_worker *worker, int listenfd, int epollfd);
unsigned mux_worker_capabilities(void);
int mux_worker_set_affinity(int cpu);
void mux_worker_yield(void);
int mux_worker_active(void);
/* Allocation-free logical libc errno slot; NULL outside managed non-native-TLS
 * workers. Separate from mux_errno(); libc bridging requires linking
 * socket_mux_workers_errno instead of socket_mux_workers. */
int *mux_worker_errno_location(void);
#if defined(USE_CALADAN)
int mux_worker_critical_enter(void);
void mux_worker_critical_exit(int token);
#else
static inline int mux_worker_critical_enter(void) { return 0; }
static inline void mux_worker_critical_exit(int token) { (void)token; }
#endif

#ifdef __cplusplus
}
class mux_worker_guard {
    int token_;
public:
    mux_worker_guard() : token_(mux_worker_critical_enter()) {}
    ~mux_worker_guard() { mux_worker_critical_exit(token_); }
    mux_worker_guard(const mux_worker_guard&) = delete;
    mux_worker_guard& operator=(const mux_worker_guard&) = delete;
};
#endif
#endif
