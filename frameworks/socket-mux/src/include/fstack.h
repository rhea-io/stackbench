#ifndef SOCKET_MUX_FSTACK_H
#define SOCKET_MUX_FSTACK_H
#include <sys/epoll.h>
struct fstack_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct fstack_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* Single init/EAL-main pthread, index 0; network handles are engine-local.
 * All sockets remain nonblocking. Close sockets/epolls before worker fini.
 * Cleanup is terminal EAL/log cleanup, not a FreeBSD destructor or TCP drain. */
int mux_fstack_worker_fini(void);
/* Original owner after controller exit; direct negative errno. */
int stack_exec_fstack_global_fini(void);
#endif
