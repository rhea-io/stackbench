#include "event2/event-config.h"
#include "event-internal.h"
#include "backend.h"
#include <errno.h>

int lem_use_backend(void)
{
    return stack_worker_active() &&
        !(stack_worker_capabilities() & STACK_WORKER_NATIVE_SOCKETS);
}

#if !defined(USE_LINUX)
static int no_signals(struct event_base *base, evutil_socket_t fd,
                      short old, short events, void *info)
{
    (void)base; (void)fd; (void)old; (void)events; (void)info;
    errno = ENOTSUP;
    return -1;
}
static const struct eventop no_signal_ops = {
    .name = "raw-stack-no-signals", .add = no_signals, .del = no_signals
};
#endif
static void *raw_init(struct event_base *base)
{
#if defined(USE_LINUX)
    (void)base;
    return NULL;
#else
    if (!lem_use_backend()) return NULL;
    /* Notifications and signals are controller-owned Linux fds. */
    base->flags |= EVENT_BASE_FLAG_NOLOCK;
    base->evsigsel = &no_signal_ops;
    return lem_backend_init(base);
#endif
}
const struct eventop lem_eventops = {
    .name = "raw-stack",
    .init = raw_init,
#if !defined(USE_LINUX)
    .add = lem_backend_add,
    .del = lem_backend_del,
    .dispatch = lem_backend_dispatch,
    .dealloc = lem_backend_dealloc,
#endif
    .need_reinit = 1,
    /* No ET, arbitrary-fd, early-close, or complexity guarantees. */
    .features = 0,
    .fdinfo_len = 0
};
int event_base_mux_listener(struct event_base *base, int fd,
                            struct stack_worker *worker)
{
    if (!base || !worker) return -EINVAL;
#if !defined(USE_LINUX)
    if (base->evsel == &lem_eventops)
        return lem_backend_listener(base, fd, worker);
    if (lem_use_backend()) return -EXDEV;
#endif
    return stack_worker_listen_epoll(worker, fd, -1);
}

#if defined(USE_SEASTAR)
/* Keep libevent's private C structs out of the native C++ adapter. */
#include "evmap-internal.h"
void *lem_seastar_base_state(struct event_base *base) { return base->evbase; }
void lem_seastar_base_clear(struct event_base *base) { base->evbase = NULL; }
void lem_seastar_activate(struct event_base *base, int fd, short events)
{ evmap_io_active_(base, fd, events); }
#endif
