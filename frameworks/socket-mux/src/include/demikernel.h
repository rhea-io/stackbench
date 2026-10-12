#ifndef SOCKET_MUX_DEMIKERNEL_H
#define SOCKET_MUX_DEMIKERNEL_H
#include <sys/epoll.h>
struct demikernel_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct demikernel_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* One native Catnip/EAL-main owner; qds unchanged, always nonblocking.
 * Original native close errors propagate; closed qds are retained, not reused.
 * No cancellation/reclamation or enabled linger. Terminal hooks forbid reuse
 * and leave native resources alive until process exit. */
int mux_demikernel_worker_fini(void);
int stack_exec_demikernel_global_fini(void);
#endif
