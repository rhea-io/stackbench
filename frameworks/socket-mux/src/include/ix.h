#ifndef SOCKET_MUX_IX_H
#define SOCKET_MUX_IX_H

#if defined (USE_IX)

#include <stdint.h>

struct ix_thread_initializer {
    int index;
    int batch_depth;
};

#define BACKEND_THREAD_INITIALIZER struct ix_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event

#endif
#endif
