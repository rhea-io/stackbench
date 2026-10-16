/* Offline regression: link against the real VPP LibeventMux static library.
 * cc -UNDEBUG $(pkg-config --cflags libevent_core) \
 *   -I frameworks/libevent-mux/include -I frameworks/stack-executor/include \
 *   -I stacks/vpp/src frameworks/libevent-mux/tests/vpp-sparse-events.c \
 *   $(pkg-config --static --libs libevent_core) -L "$VPP_PREFIX/lib" \
 *   -Wl,-rpath,"$VPP_PREFIX/lib" -lvppcom -pthread -o /tmp/vpp-sparse-events
 * /tmp/vpp-sparse-events
 * Only the worker/epoll boundary is fake; no daemon or network is used.
 */
#define _GNU_SOURCE
#include "libevent_mux.h"
#include <event2/event.h>
#include <vcl/vppcom.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <unistd.h>

static int worker = -1, epoll_open;
static unsigned creates, adds, mods, dels, closes, waits;
static struct {
    int present;
    struct epoll_event event;
} slots[2];
static uint32_t handle(unsigned index) { return ((uint32_t)worker << 24) | index; }
int stack_worker_active(void) { return worker >= 0; }
unsigned stack_worker_capabilities(void) { return 0; }
int stack_worker_listen_epoll(struct stack_worker *w, int fd, int epfd)
{ (void)w; (void)fd; (void)epfd; assert(0); return -1; }
int vppcom_worker_index(void) { return worker; }
int vppcom_epoll_create(void)
{
    assert(worker >= 0 && !epoll_open);
    epoll_open = 1;
    ++creates;
    return handle(3);
}
int vppcom_epoll_ctl(uint32_t epfd, int op, uint32_t fd, struct epoll_event *ev)
{
    assert(worker >= 0 && epoll_open && epfd == handle(3));
    assert(fd == handle(1) || fd == handle(2));
    unsigned i = (fd & 0xffffff) - 1;
    /* Check the complete union, including zero high bits, not just data.fd. */
    assert(ev && ev->data.u64 == (uint64_t)fd);
    if (op == EPOLL_CTL_ADD) {
        assert(!slots[i].present);
        slots[i].present = 1;
        ++adds;
    } else if (op == EPOLL_CTL_MOD) {
        assert(slots[i].present);
        ++mods;
    } else {
        assert(op == EPOLL_CTL_DEL && slots[i].present);
        slots[i].present = 0;
        ++dels;
    }
    slots[i].event = *ev;
    return 0;
}
int vppcom_epoll_wait(uint32_t epfd, struct epoll_event *events, int maxevents, double timeout)
{
    assert(worker >= 0 && epoll_open && epfd == handle(3));
    assert(maxevents >= 2 && timeout == 0);
    ++waits;
    int n = 0;
    for (unsigned i = 0; i < 2; ++i)
        if (slots[i].present) events[n++] = slots[i].event;
    return n;
}
int vppcom_session_close(uint32_t fd)
{
    assert(worker >= 0 && epoll_open);
    assert(fd == handle(1) || fd == handle(2) || fd == handle(3));
    if (fd == handle(3)) {
        assert(!slots[0].present && !slots[1].present);
        epoll_open = 0;
    } else assert(!slots[(fd & 0xffffff) - 1].present);
    ++closes;
    return 0;
}
struct delivery { int fd; short mask; unsigned calls; };
static void ready(evutil_socket_t fd, short events, void *arg)
{
    struct delivery *d = arg;
    assert(fd == d->fd && events == d->mask);
    ++d->calls;
}
static void native_events(int index)
{
    worker = index;
    struct event_base *base = event_base_new();
    assert(base && !strcmp(event_base_get_method(base), "raw-stack"));
    struct delivery r = {handle(1), EV_READ, 0};
    struct delivery w = {handle(1), EV_WRITE, 0};
    struct delivery other = {handle(2), EV_READ, 0};
    struct event *read = event_new(base, r.fd, EV_READ | EV_PERSIST, ready, &r);
    struct event *write = event_new(base, w.fd, EV_WRITE | EV_PERSIST, ready, &w);
    struct event *second = event_new(base, other.fd, EV_READ | EV_PERSIST, ready, &other);
    assert(read && write && second);
    assert(event_add(read, NULL) == 0);
    assert(event_add(write, NULL) == 0); /* Native MOD, preserving read interest. */
    assert(event_add(second, NULL) == 0);
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 0);
    assert(r.calls == 1 && w.calls == 1 && other.calls == 1);
    assert(event_del(write) == 0); /* Native MOD back to read only. */
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 0);
    assert(r.calls == 2 && w.calls == 1 && other.calls == 2);
    assert(event_del(read) == 0 && event_del(second) == 0);
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 1);
    assert(event_add(read, NULL) == 0);
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) == 0 && r.calls == 3);
    event_free(read);
    event_free(write);
    event_free(second);
    assert(lem_close(r.fd) == 0 && lem_close(other.fd) == 0);
    event_base_free(base); /* Native epoll close releases the owner claim. */
    assert(!epoll_open);
    worker = -1;
}
static void controller_events(void)
{
    unsigned before = creates + adds + mods + dels + closes + waits;
    int pipefd[2];
    assert(pipe(pipefd) == 0);
    struct event_base *base = event_base_new();
    assert(base && strcmp(event_base_get_method(base), "raw-stack"));
    struct delivery d = {pipefd[0], EV_READ, 0};
    struct event *ev = event_new(base, d.fd, EV_READ, ready, &d);
    assert(ev && event_add(ev, NULL) == 0);
    assert(write(pipefd[1], "x", 1) == 1);
    assert(event_base_loop(base, EVLOOP_ONCE | EVLOOP_NONBLOCK) >= 0 && d.calls == 1);
    event_free(ev);
    event_base_free(base);
    assert(close(pipefd[0]) == 0 && close(pipefd[1]) == 0);
    assert(before == creates + adds + mods + dels + closes + waits);
}
int main(void)
{
    /* Dense maps must fail promptly rather than allocating gigabytes. */
    struct rlimit limit = {256 * 1024 * 1024, 256 * 1024 * 1024};
    assert(setrlimit(RLIMIT_AS, &limit) == 0);
    alarm(10);
    controller_events();
    const int workers[] = {1, 4, 127}; /* Overlapping low indices, full native fds. */
    for (unsigned i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i)
        native_events(workers[i]);
    controller_events();
    assert(creates == 3 && adds == 9 && mods == 6 && dels == 9 && closes == 9 && waits == 9);
    puts("VPP sparse native Libevent events passed");
    return 0;
}
