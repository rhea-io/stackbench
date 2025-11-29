#ifndef SOCKET_MUX_MTCP_H
#define SOCKET_MUX_MTCP_H

#if defined (USE_MTCP)
#include <mtcp_api.h>
#include <mtcp_epoll.h>

extern __thread mctx_t mtcp_context;

struct mtcp_thread_initializer {
    int index;
};

#define EPOLL_EVENT_TYPE struct mtcp_epoll_event
#define BACKEND_THREAD_INITIALIZER struct mtcp_thread_initializer
#endif

#endif
