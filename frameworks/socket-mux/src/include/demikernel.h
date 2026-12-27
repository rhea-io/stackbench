#ifndef SOCKET_MUX_DEMIKERNEL_H
#define SOCKET_MUX_DEMIKERNEL_H
#include <sys/epoll.h>
struct demikernel_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct demikernel_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* One native Catnip/EAL-main owner; qds unchanged, always nonblocking.
 * Native close errors propagate. A close never waits: the record goes, and its
 * qd may come back, once native has reported the end of the close and of every
 * operation. There is no reset, so no enabled linger. Terminal hooks forbid
 * reuse and leave native resources alive until process exit. */
int mux_demikernel_worker_fini(void);
int stack_exec_demikernel_global_fini(void);
#endif
