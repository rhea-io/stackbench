#ifndef SOCKET_MUX_EPOLL_URING_H
#define SOCKET_MUX_EPOLL_URING_H

#if defined(USE_EPOLL_URING)

#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <net/if.h>

struct epoll_uring_thread_initializer {
    int index;
};

#define BACKEND_THREAD_INITIALIZER struct epoll_uring_thread_initializer

#define EPOLL_EVENT_TYPE struct epoll_event

#define SO_LYCO_BIND 98

#define FIOLYCO	_IOW('f', 96, int)

struct lyco_bind_request {
	int 		ifindex;	/* index of interface lyco capsule is created */
	int 		rx_queue;	/* rx queue index moved into lyco capsule */
	int			tx_queue;	/* tx queue index moved into lyco capsule */
};

#endif

#endif
