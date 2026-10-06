#ifndef SOCKET_MUX_CALADAN_H
#define SOCKET_MUX_CALADAN_H

/* mux_init only copies {argc=2, argv={"--config", path}}. Call run once from
 * the application's chosen bootstrap pthread (or main); native success never
 * returns. Initializer hooks must be unused. No hidden network sidecar. */
int mux_caladan_run(void (*main_fn)(void *), void *arg);
/* Safe even on unrelated native pthreads; does not imply worker initialization. */
int mux_caladan_in_runtime(void);

/* Call inside each application green worker, and fini before that worker exits.
 * The runtime uthread-specific slot is reserved; do not link the full shim or
 * replace the slot. Workers/handles may migrate freely between kthreads.
 * mux_thread_init returns 0 or NEGATIVE errno, including allocation failures;
 * no worker error channel exists until it succeeds. Afterward use mux_errno()
 * for failed socket operations, never libc errno. Before init mux_errno() falls
 * back to libc errno and is not a reliable green-task error channel. */
struct caladan_thread_initializer {
    unsigned int index; /* application logical index, not a CPU assignment */
};
int mux_caladan_worker_fini(void);
#define BACKEND_THREAD_INITIALIZER struct caladan_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event

#endif
