/* Offline regression: link against the real mTCP LibeventMux static library.
 * cc -UNDEBUG $(pkg-config --cflags libevent_core) \
 *   -I frameworks/libevent-mux/include -I frameworks/stack-executor/include \
 *   -I "$MTCP_PREFIX/include" frameworks/libevent-mux/tests/mtcp-epoll-wait.c \
 *   $(pkg-config --libs libevent_core) -pthread -o /tmp/mtcp-epoll-wait
 * /tmp/mtcp-epoll-wait
 * Only the worker/epoll boundary is fake; no engine or network is used.
 */
#define _GNU_SOURCE
#include "libevent_mux.h"
#include <event2/event.h>
#include <mtcp_api.h>
#include <mtcp_epoll.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { EPOLL = 3, SOCKET = 1, FIRST = 10, MANY = 256, DESCRIPTORS = 512 };
/* What native_event.c takes from execution.c and transport.c. */
_Thread_local mctx_t lem_mctx;
_Thread_local int lem_network_epoll = -1;
int lem_context_index(void) { return 0; }
int lem_errno(void) { return errno; }
int lem_close(int fd) { assert(fd == EPOLL); lem_network_epoll = -1; return 0; }
int lem_fcntl(int fd, int cmd, ...) { (void)fd; (void)cmd; assert(0); return -1; }
int stack_worker_active(void) { return 1; }
unsigned stack_worker_capabilities(void) { return 0; }
int stack_worker_listen_epoll(struct stack_worker *w, int fd, int epfd)
{ (void)w; (void)fd; (void)epfd; assert(0); return -1; }

static struct mtcp_epoll_event interest, many[MANY];
static unsigned waits, asked; /* asked: EPOLL_CTL_MOD without a change */
static int waited, ready_after = -1; /* the wait that finds SOCKET readable */
static int many_ready = MANY; /* the next of many[] to report; MANY: none is ready */
int mtcp_getconf(struct mtcp_conf *conf)
{ memset(conf, 0, sizeof(*conf)); conf->max_concurrency = DESCRIPTORS; return 0; }
int mtcp_epoll_create(mctx_t mctx, int size) { (void)mctx; assert(size == DESCRIPTORS * 3); return EPOLL; }
int mtcp_epoll_ctl(mctx_t mctx, int epfd, int op, int fd, struct mtcp_epoll_event *event)
{
    (void)mctx;
    assert(epfd == EPOLL && event);
    assert(fd == SOCKET || (fd >= FIRST && fd < FIRST + MANY));
    struct mtcp_epoll_event *slot = fd == SOCKET ? &interest : &many[fd - FIRST];
    if (op == MTCP_EPOLL_CTL_MOD) {
        assert(slot->events == event->events && slot->data.u64 == event->data.u64);
        ++asked;
    }
    *slot = *event;
    if (op == MTCP_EPOLL_CTL_DEL) slot->events = 0;
    return 0;
}
/* As the engine's: it sleeps out its timeout unless an event is there. */
int mtcp_epoll_wait(mctx_t mctx, int epfd, struct mtcp_epoll_event *events, int maxevents, int timeout)
{
    (void)mctx;
    assert(epfd == EPOLL && maxevents > 0);
    assert(timeout >= 0); /* The control plane doesn't wake it. */
    waited = timeout;
    int n = 0;
    while (n < maxevents && many_ready < MANY) events[n++] = many[many_ready++];
    if (n) { ++waits; return n; }
    if ((int)waits++ == ready_after) { events[0] = interest; return 1; }
    struct timespec ts = { .tv_nsec = timeout * 1000000L };
    nanosleep(&ts, NULL);
    return 0;
}
static void called(evutil_socket_t fd, short events, void *arg)
{ (void)fd; (void)events; ++*(unsigned *)arg; }

int main(void)
{
    alarm(10);
    unsigned reads = 0, ticks = 0;
    struct event_base *base = event_base_new();
    assert(base && !strcmp(event_base_get_method(base), "raw-stack"));
    struct event *read = event_new(base, SOCKET, EV_READ | EV_PERSIST, called, &reads);
    struct event *timer = event_new(base, -1, 0, called, &ticks);
    assert(read && timer && event_add(read, NULL) == 0);

    /* Idle: every wait leaves the core to the engine, for 10 ms at most. */
    ready_after = 2;
    assert(event_base_loop(base, EVLOOP_ONCE) == 0);
    assert(reads == 1 && waits == 3 && waited == 10 && !asked);

    /* A timer beyond the bound doesn't extend it, one before it ends the wait. */
    assert(event_add(timer, &(struct timeval){ .tv_sec = 5 }) == 0);
    ready_after = (int)waits;
    assert(event_base_loop(base, EVLOOP_ONCE) == 0 && reads == 2 && waited == 10);
    assert(event_add(timer, &(struct timeval){ .tv_usec = 2500 }) == 0);
    unsigned before = waits;
    assert(event_base_loop(base, EVLOOP_ONCE) == 0 && ticks == 1);
    assert(waits == before + 1 && waited > 0 && waited <= 3);
    /* mTCP reports data once. called() reads nothing, so the dispatch after each
     * of the two events has asked for that socket again. */
    assert(asked == 2);

    /* A due timer, an active event and a non-blocking loop don't wait. */
    assert(event_add(timer, &(struct timeval){ 0 }) == 0);
    assert(event_base_loop(base, EVLOOP_ONCE) == 0 && ticks == 2 && waited == 0);
    event_active(timer, EV_TIMEOUT, 0);
    waited = -1;
    assert(event_base_loop(base, EVLOOP_ONCE) == 0 && ticks == 3 && waited == 0);
    waited = -1;
    assert(event_base_loop(base, EVLOOP_NONBLOCK) == 0 && reads == 2 && waited == 0);
    assert(asked == 2); /* nothing was reported since */

    /* All that is ready at once comes with one wait. */
    struct event *each[MANY];
    unsigned calls[MANY] = { 0 };
    for (int i = 0; i < MANY; ++i) {
        each[i] = event_new(base, FIRST + i, EV_READ | EV_PERSIST, called, &calls[i]);
        assert(each[i] && event_add(each[i], NULL) == 0);
    }
    before = waits;
    many_ready = 0;
    assert(event_base_loop(base, EVLOOP_ONCE) == 0);
    unsigned served = 0;
    for (int i = 0; i < MANY; ++i) { assert(calls[i] <= 1); served += calls[i]; }
    if (served != MANY || waits != before + 1)
        fprintf(stderr, "%u of %d ready connections served by %u wait(s)\n", served, MANY, waits - before);
    assert(served == MANY && waits == before + 1);
    for (int i = 0; i < MANY; ++i) event_free(each[i]);

    event_free(read);
    event_free(timer);
    event_base_free(base);
    puts("mTCP Libevent waits passed");
    return 0;
}
