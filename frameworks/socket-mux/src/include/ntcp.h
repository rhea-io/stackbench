#ifndef SOCKET_MUX_NTCP_H
#define SOCKET_MUX_NTCP_H
#include <sys/epoll.h>
/* One owner per address of the configuration NTCP_MUX_CONFIG names: index i
 * is owner i, which pins itself to cpus[i] when the configuration names CPUs.
 * Descriptors are ntcp's, local to the owner thread; every call drives that
 * owner's Network only, on that thread (no stack thread). */
struct ntcp_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct ntcp_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* 0, or -1 with errno ENOTSUP unless count is the configured address count:
 * ntcp serves one owner per configured address. */
int mux_ntcp_owners(unsigned count);
/* Drop the calling thread's owner after its last call; 0 or -1 with errno. */
int mux_ntcp_worker_fini(void);
#endif
