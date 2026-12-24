#ifndef STACK_EXEC_BACKEND_H
#define STACK_EXEC_BACKEND_H

#include "stack_exec.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One frontend provider per executable; resolved directly at link time.
 * Seastar: init runs on the native controller before executor-owned runtime
 * startup. Do not start app_template here; argv is forwarded by the executor.
 * Seastar thread_init/fini return negative errno directly (including -EPERM),
 * not syscall-style -1 plus errno. Init/listen retain syscall-style support.
 * IIP follows the same direct-error convention for thread_init/fini; init
 * establishes EAL on its calling thread, which must remain the main lcore.
 * The executor alone launches/reaps lcores. See stack_exec_iip.h for cleanup. */
int stack_exec_backend_init(const char *program, int argc, char **argv);
int stack_exec_backend_thread_init(const struct stack_worker_config *config);
/* Return zero or negative errno. IX/mTCP also clean up after failed init;
 * Caladan clears current-worker membership before releasing its task context.
 * Seastar calls fini even after failed init, inside its managed worker; drain
 * owned futures here. Worker-local storage is freed only after fini returns. */
int stack_exec_backend_thread_fini(void);
int stack_exec_backend_listen(int listenfd, int eventfd,
                              const struct stack_worker_config *config);
int stack_exec_backend_errno(void);
#if defined(USE_NTCP) || defined(USE_RDMA)
/* Zero, or -ENOTSUP when a group of count workers is not one owner per
 * configured address (rdma: one worker); stack_workers_start refuses such
 * groups. */
int stack_exec_backend_owners(unsigned count);
#endif
#if defined(USE_GVISOR)
/* Ends what init began: called on init's thread once the entry returned, also
 * when starting the entry failed. Zero, also if nothing is left to end, or
 * negative errno. Weak: libevent-mux has none and ends it at exit(). */
int stack_exec_backend_global_fini(void) __attribute__((weak));
#endif
#if defined(USE_CALADAN)
int stack_exec_backend_in_runtime(void);
void *stack_exec_backend_current_worker(void);
void stack_exec_backend_set_worker(void *worker);
int stack_exec_backend_error(int error);
int stack_exec_backend_run(void (*fn)(void *), void *arg);
/* Workers with their own native TLS block (STACK_WORKER_REQUIRE_NATIVE_TLS)
 * start without runtime membership in it. Attach runs on the worker right after
 * the block is installed, before thread_init; zero or negative errno. Detach
 * runs last, after thread_fini, so the block's native owner never reads GS
 * while running its destructors. Neither may park. */
int stack_exec_backend_tls_attach(void);
void stack_exec_backend_tls_detach(void);
#endif

#ifdef __cplusplus
}
#endif
#endif
