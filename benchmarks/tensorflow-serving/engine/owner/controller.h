#ifndef TFS_CONTROLLER_H
#define TFS_CONTROLLER_H

/* Between owner.c and backend.c only; not part of tfs_owner.h.
 *
 * tfs_backend_run's controller (the thread stack_controller_run gives entry)
 * keeps every owner lifecycle step: some executors start and join workers on
 * it only (DPDK's, Seastar's), some backends end themselves on it only (VPP,
 * gVisor). The application runs on a thread of its own meanwhile. */

/* Runs fn(arg) on the controller and returns its result: directly on the
 * controller or outside tfs_backend_run, else handed over and waited for.
 * After a stop signal the controller takes no more calls: the caller waits
 * until the process exits. */
int tfs_controller_call(int (*fn)(void *), void *arg);

/* On the controller, after a stop signal: ends the owners of the net that is
 * live (created and not destroyed), as tfs_net_destroy does, but frees
 * nothing, since the application's threads still hold it. 0 without one. */
int tfs_owner_halt(void);

#endif
