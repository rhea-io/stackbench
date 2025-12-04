#ifndef SOCKET_MUX_LYCO_H
#define SOCKET_MUX_LYCO_H

#if defined(USE_LYCO)

#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <net/if.h>

struct lyco_thread_initializer {
    int index;
};

#define BACKEND_THREAD_INITIALIZER struct lyco_thread_initializer

#define EPOLL_EVENT_TYPE struct epoll_event

/* Lyco kernel module socket options and ioctls */
#define SO_LYCO_BIND 98
#define FIOLYCO _IOW('f', 96, int)

struct lyco_bind_request {
    int ifindex;    /* index of interface lyco capsule is created */
    int rx_queue;   /* rx queue index moved into lyco capsule */
    int tx_queue;   /* tx queue index moved into lyco capsule */
};

#endif /* USE_LYCO */

#endif /* SOCKET_MUX_LYCO_H */
