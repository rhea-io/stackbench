#define _GNU_SOURCE
#include "event2/event-config.h"
#include "event-internal.h"
#include "evmap-internal.h"
#include "backend.h"
#include "native.h"
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>

#if defined(USE_VPP)
/* VCL pending events and level-triggered lists belong to the worker, not epoll. */
static _Thread_local int vpp_base_claimed;
#endif

/* Events per wait; what is ready beyond them takes another dispatch. The array is
 * left uninitialised, and no stack clears or copies more than the events it finds. */
enum { LEM_MAX_EVENTS = 512 };
struct raw_base {
    int epfd;
    int context;
    pthread_t owner;
#if defined(USE_MTCP)
    int reported[LEM_MAX_EVENTS], reported_count;
#endif
};
#if defined(USE_MTCP)
_Thread_local struct lem_interest *lem_interests;
_Thread_local int lem_interest_count;
static int ask_again(struct raw_base *state)
{
    int count = state->reported_count;
    state->reported_count = 0;
    for (int i = 0; i < count; ++i) {
        int fd = state->reported[i];
        struct lem_interest *interest = &lem_interests[fd];
        if (!interest->unused) continue;
        interest->unused = 0;
        struct mtcp_epoll_event event = { .events = interest->events, .data.u64 = (uint64_t)fd };
        if (mtcp_epoll_ctl(lem_mctx, state->epfd, MTCP_EPOLL_CTL_MOD, fd, &event)) return -1;
    }
    return 0;
}
#endif
static int owned(struct raw_base *state)
{
    if (!state || !stack_worker_active() || !pthread_equal(state->owner, pthread_self())) {
        errno = EPERM;
        return 0;
    }
#if defined(USE_IX) || defined(USE_MTCP)
    if (state->context != lem_context_index()) { errno = EXDEV; return 0; }
#endif
#if defined(USE_VPP)
    if (lem_vpp_owner(state->epfd)) return 0;
#endif
#if defined(USE_GVISOR)
    if (lem_gvisor_owner()) return 0;
#endif
#if defined(USE_FSTACK)
    if (lem_fstack_owner()) return 0;
#endif
#if defined(USE_NTCP)
    if (lem_ntcp_owner()) return 0;
#endif
    return 1;
}
void *lem_backend_init(struct event_base *base)
{
    (void)base;
#if defined(USE_VPP)
    if (!stack_worker_active() || vppcom_worker_index() < 0) { errno = EPERM; return NULL; }
    if (vpp_base_claimed) { errno = EOPNOTSUPP; return NULL; }
#endif
#if defined(USE_FSTACK)
    if (lem_fstack_owner()) return NULL;
    if (!stack_worker_active()) { errno = EPERM; return NULL; }
#endif
#if defined(USE_GVISOR)
    if (!stack_worker_active()) { errno = EPERM; return NULL; }
    if (lem_gvisor_owner()) return NULL;
#endif
#if defined(USE_NTCP)
    if (!stack_worker_active() || lem_ntcp_owner()) { errno = EPERM; return NULL; }
#endif
    struct raw_base *state = calloc(1, sizeof(*state));
    if (!state) return NULL;
    state->owner = pthread_self();
#if defined(USE_IX) || defined(USE_MTCP)
    state->context = lem_context_index();
    if (state->context < 0) { free(state); errno = EPERM; return NULL; }
#endif
#if defined(USE_GVISOR)
    state->epfd = lem_gvisor_result(gvisor_epoll_create(0));
#elif defined(USE_IX)
    state->epfd = ix_epoll_create(1024);
#elif defined(USE_MTCP)
    if (lem_network_epoll >= 0) { free(state); errno = EOPNOTSUPP; return NULL; }
    struct mtcp_conf conf;
    if (mtcp_getconf(&conf)) { free(state); return NULL; }
    if (conf.max_concurrency <= 0 || conf.max_concurrency > INT_MAX / 3) {
        free(state); errno = EINVAL; return NULL;
    }
    lem_interests = calloc((size_t)conf.max_concurrency, sizeof(*lem_interests));
    if (!lem_interests) { free(state); return NULL; }
    state->epfd = mtcp_epoll_create(lem_mctx, conf.max_concurrency * 3);
    if (state->epfd >= 0) {
        lem_network_epoll = state->epfd;
        lem_interest_count = conf.max_concurrency;
    } else { free(lem_interests); lem_interests = NULL; }
#elif defined(USE_VPP)
    state->epfd = lem_vpp_result(vppcom_epoll_create());
    /* Claim only after success, so failed initialization can be retried. */
    if (state->epfd >= 0) vpp_base_claimed = 1;
#elif defined(USE_FSTACK)
    state->epfd = ff_epoll_create(1024);
#elif defined(USE_TAS)
    state->epfd = tas_epoll_create(1024);
#elif defined(USE_NTCP)
    state->epfd = lem_ntcp_result(ntcp_mux_epoll_create());
#endif
    if (state->epfd < 0) { free(state); return NULL; }
    return state;
}
static int control(struct raw_base *state, int op, int fd, short mask)
{
    /* Carry the complete event userdata union, never cast event layouts. */
#if defined(USE_MTCP)
    struct mtcp_epoll_event event = {0};
#else
    struct epoll_event event = {0};
#endif
    event.data.u64 = (uint64_t)fd;
    if (mask & EV_READ) event.events |= EPOLLIN;
    if (mask & EV_WRITE) event.events |= EPOLLOUT;
#if defined(USE_GVISOR)
    return lem_gvisor_result(gvisor_epoll_ctl(state->epfd, op, fd, &event));
#elif defined(USE_IX)
    return ix_epoll_ctl(state->epfd, op, fd, &event);
#elif defined(USE_MTCP)
    int rc = mtcp_epoll_ctl(lem_mctx, state->epfd, op, fd, &event);
    if (!rc) lem_interests[fd] = (struct lem_interest){ .events = event.events };
    return rc;
#elif defined(USE_VPP)
    if (lem_vpp_owner(fd)) return -1;
    return lem_vpp_result(vppcom_epoll_ctl(state->epfd, op, fd, &event));
#elif defined(USE_FSTACK)
    return ff_epoll_ctl(state->epfd, op, fd, &event);
#elif defined(USE_TAS)
    return tas_epoll_ctl(state->epfd, op, fd, &event);
#elif defined(USE_NTCP)
    return lem_ntcp_result(ntcp_mux_epoll_ctl(state->epfd, op, fd, &event));
#endif
}
static int update(struct event_base *base, int fd, short old, short mask)
{
    struct raw_base *state = base->evbase;
    if (!owned(state)) return -1;
    int op = !mask ? EPOLL_CTL_DEL : !old ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    if (!control(state, op, fd, mask)) return 0;
    int error = lem_errno();
    if (op == EPOLL_CTL_ADD && error == EEXIST)
        return control(state, EPOLL_CTL_MOD, fd, mask);
    if (op == EPOLL_CTL_MOD && error == ENOENT)
        return control(state, EPOLL_CTL_ADD, fd, mask);
    if (op == EPOLL_CTL_DEL && (error == ENOENT || error == EBADF)) return 0;
    return -1;
}
int lem_backend_add(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *info)
{
    (void)info;
    if (events & ~(EV_READ | EV_WRITE)) { errno = ENOTSUP; return -1; }
    return update(base, fd, old & (EV_READ | EV_WRITE), (old | events) & (EV_READ | EV_WRITE));
}
int lem_backend_del(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *info)
{
    (void)info;
    return update(base, fd, old & (EV_READ | EV_WRITE), (old & ~events) & (EV_READ | EV_WRITE));
}
int lem_backend_dispatch(struct event_base *base, struct timeval *timeout)
{
    (void)timeout;
    struct raw_base *state = base->evbase;
    if (!owned(state)) return -1;
    /* Preserve each engine's native busy-poll execution model. */
#if defined(USE_GVISOR)
    int ms = 10;
    if (timeout && timeout->tv_sec == 0 && timeout->tv_usec < 10000)
        ms = (timeout->tv_usec + 999) / 1000;
    struct epoll_event events[LEM_MAX_EVENTS];
    /* C signals cannot interrupt cgo waits; bound them to revisit shutdown/control planes. */
    int n = lem_gvisor_result(gvisor_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, ms));
#elif defined(USE_MTCP)
    /* The engine's thread shares this core and never sleeps: block, so that it runs. */
    int ms = 10;
    if (timeout && timeout->tv_sec == 0 && timeout->tv_usec < 10000)
        ms = (timeout->tv_usec + 999) / 1000;
    struct mtcp_epoll_event events[LEM_MAX_EVENTS];
    if (ask_again(state)) return -1;
    /* It wakes this wait for its events only; bound it to revisit shutdown/control planes. */
    int n = mtcp_epoll_wait(lem_mctx, state->epfd, events, LEM_MAX_EVENTS, ms);
#elif defined(USE_IX)
    struct epoll_event events[LEM_MAX_EVENTS];
    int n = ix_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, 0);
#elif defined(USE_VPP)
    struct epoll_event events[LEM_MAX_EVENTS];
    int n = lem_vpp_result(vppcom_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, 0));
#elif defined(USE_FSTACK)
    int rc = ff_run_once();
    if (rc < 0) { errno = -rc; return -1; }
    struct epoll_event events[LEM_MAX_EVENTS];
    int n = ff_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, 0);
#elif defined(USE_TAS)
    struct epoll_event events[LEM_MAX_EVENTS];
    int n = tas_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, 0);
#elif defined(USE_NTCP)
    /* One pass: flush this owner's pending writes, then drive its Network. */
    struct epoll_event events[LEM_MAX_EVENTS];
    int n = lem_ntcp_result(ntcp_mux_epoll_wait(state->epfd, events, LEM_MAX_EVENTS, 0));
#endif
    if (n < 0) return lem_errno() == EINTR ? 0 : -1;
    for (int i = 0; i < n; ++i) {
        short active = 0;
#if defined(USE_MTCP)
        state->reported[i] = (int)events[i].data.u64;
        lem_interests[state->reported[i]].unused |= events[i].events & (EPOLLIN | EPOLLOUT);
#endif
        if (events[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) active |= EV_READ;
        if (events[i].events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) active |= EV_WRITE;
        evmap_io_active_(base, (int)events[i].data.u64, active);
    }
#if defined(USE_MTCP)
    state->reported_count = n;
#endif
    return 0;
}
void lem_backend_dealloc(struct event_base *base)
{
    struct raw_base *state = base->evbase;
    if (!owned(state)) return;
#if defined(USE_VPP)
    if (lem_close(state->epfd) < 0) return;
    vpp_base_claimed = 0;
    base->evbase = NULL;
#elif defined(USE_FSTACK) || defined(USE_GVISOR) || defined(USE_NTCP)
    if (lem_close(state->epfd) < 0) return;
    base->evbase = NULL;
#else
    lem_close(state->epfd);
#endif
    free(state);
}
int lem_backend_listener(struct event_base *base, int fd, struct stack_worker *worker)
{
    struct raw_base *state = base->evbase;
    if (!owned(state)) return -lem_errno();
    return stack_worker_listen_epoll(worker, fd, state->epfd);
}

#if defined(USE_MTCP)
_Static_assert(EPOLL_CTL_ADD == MTCP_EPOLL_CTL_ADD &&
    EPOLL_CTL_MOD == MTCP_EPOLL_CTL_MOD && EPOLL_CTL_DEL == MTCP_EPOLL_CTL_DEL &&
    EPOLLIN == MTCP_EPOLLIN && EPOLLOUT == MTCP_EPOLLOUT &&
    EPOLLERR == MTCP_EPOLLERR && EPOLLHUP == MTCP_EPOLLHUP,
    "mTCP event constants must match the native eventop");
#endif
