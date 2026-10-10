#ifndef STACK_EXEC_IIP_H
#define STACK_EXEC_IIP_H
#ifdef __cplusplus
extern "C" {
#endif
/* Provider hook: original EAL-main thread, after controller exit and lcore reap.
 * Return zero or negative errno directly. Refuse unsafe cleanup (e.g. -EBUSY);
 * do not force-free live native resources. Init owns its failure rollback.
 * thread_init/fini also return negative errno directly, including -EPERM.
 * Fini runs after partial init, with worker membership and locals still valid.
 * Never retain worker/config/local pointers after fini, even on failure:
 * surviving busy native resources must have independent provider ownership. */
int stack_exec_iip_global_fini(void);
#ifdef __cplusplus
}
#endif
#endif
