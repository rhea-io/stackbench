#ifndef SOCKET_MUX_IIP_H
#define SOCKET_MUX_IIP_H
#if defined(USE_IIP)
#include <sys/epoll.h>
struct iip_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct iip_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* Owner-only POSIX result; provider translates errno for stack-executor. */
int mux_iip_worker_fini(void);
/* EAL main after all owners joined; returns direct negative errno. */
int stack_exec_iip_global_fini(void);
#endif
#endif
