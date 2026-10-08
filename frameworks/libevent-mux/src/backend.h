#ifndef LEM_BACKEND_H
#define LEM_BACKEND_H

#include "event2/util.h"
#include "libevent_mux.h"

/* Called only for managed userspace-stack workers. init returns base->evbase.
 * add/del use libevent EV_READ/EV_WRITE masks (old = previous interests).
 * dispatch reports readiness with evmap_io_active_(base, fd, EV_*).
 * No Linux control descriptors or synthetic epoll handles enter this API.
 * Implementations own their state and must reject cross-worker access. */
void *lem_backend_init(struct event_base *base);
int lem_backend_add(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo);
int lem_backend_del(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo);
int lem_backend_dispatch(struct event_base *base, struct timeval *timeout);
void lem_backend_dealloc(struct event_base *base);
/* Attach the real raw listener, using stack_worker_listen_epoll for worker
 * failure propagation. Caladan may pass -1: it has no epoll descriptor. */
int lem_backend_listener(struct event_base *base, int fd,
                         struct stack_worker *worker);

#endif
