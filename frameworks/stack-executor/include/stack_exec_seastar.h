#ifndef STACK_EXEC_SEASTAR_H
#define STACK_EXEC_SEASTAR_H
#include "stack_exec.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Executor-owned bridge, shared by independent frontend providers.
 * Runtime membership includes reactor continuations; current_worker does not.
 * Only a non-NULL current_worker may synchronously wait on native futures.
 * Capture frontend state explicitly in continuations, never use shard TLS as
 * logical worker identity. No network operations are dispatched by this API. */
int stack_exec_seastar_in_runtime(void);
struct stack_worker *stack_exec_seastar_current_worker(void);
void stack_exec_seastar_yield(void);
/* Lifecycle/start/spawn use stack_controller_run/stack_worker_run and the
 * existing stack_workers_start/stack_worker_spawn ABI. index is a shard ID;
 * cpu must be -1: configure reactor affinity with Seastar --cpuset/--smp.
 * One live/unjoined worker per shard. Runtime starts once per process.
 * Backend init runs on the native controller; backend thread init/fini run
 * inside the worker. Fini must handle partial init and drain all owned futures
 * before returning. Worker-local storage remains valid throughout fini.
 * Critical guards do NOT forbid scheduling: native future waits and explicit
 * yields always remain cooperative scheduling points. */
#ifdef __cplusplus
}
#endif
#endif
