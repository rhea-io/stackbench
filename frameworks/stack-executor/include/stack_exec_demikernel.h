#ifndef STACK_EXEC_DEMIKERNEL_H
#define STACK_EXEC_DEMIKERNEL_H
#ifdef __cplusplus
extern "C" {
#endif
/* USE_DEMIKERNEL: one lifecycle per process, exactly one actual EAL lcore.
 * The provider initializes Catnip (and thus EAL); the executor never initializes
 * EAL itself or links Catnip. All native operations stay on this owner.
 * Init runs on the original/EAL-main thread; the controller is a separate
 * native pthread. Batch groups require count=1, index=0, cpu=-1. Incremental
 * spawn/individual join are unsupported. The callback runs on EAL main.
 * Stop and join the group before returning from the controller.
 * Provider hook: original EAL-main thread, after controller exit and lcore reap.
 * Return zero or negative errno directly. Refuse unsafe cleanup (e.g. -EBUSY);
 * do not force-free live native resources. Init owns its failure rollback.
 * thread_init/fini also return negative errno directly, including -EPERM.
 * Fini runs after partial init, with worker membership and locals still valid.
 * Never retain worker/config/local pointers after fini, even on failure:
 * surviving busy native resources must have independent provider ownership. */
int stack_exec_demikernel_global_fini(void);
#ifdef __cplusplus
}
#endif
#endif
