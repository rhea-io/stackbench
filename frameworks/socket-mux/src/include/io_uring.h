#ifndef SOCKET_MUX_IO_URING_H
#define SOCKET_MUX_IO_URING_H

#if defined(USE_IO_URING)

#include <sys/epoll.h>

struct io_uring_thread_initializer {
    int index;
};

#define BACKEND_THREAD_INITIALIZER struct io_uring_thread_initializer

#define EPOLL_EVENT_TYPE struct epoll_event

#endif

#endif
