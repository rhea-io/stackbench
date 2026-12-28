/* SIMULATED ready lists of the two Caladan adapters, not Caladan, DPDK or NIC
 * evidence. Compiles the real adapter source against doubles of the runtime:
 * a worker is a thread, a connection a lock, its native poll mask and a byte
 * count. As in stacks/caladan/runtime/net/tcp.c the callbacks run under the
 * connection's lock, on any thread, also while the worker waits.
 * CTest runs it on ../src/caladan.c, without and with NETSTACKBENCH_FIXED. For
 * libevent-mux's, with LIBEVENT the patched source tree of libevent-mux and
 * CALADAN the installed headers:
 * cc -std=gnu11 -O2 -UNDEBUG -DTEST_LIBEVENT_MUX -DUSE_CALADAN -mxsavec -mfsgsbase \
 *   -I frameworks/libevent-mux/include -I frameworks/stack-executor/include \
 *   -I "$LIBEVENT" -I "$LIBEVENT/include" -I "$LIBEVENT/build/include" \
 *   -isystem "$CALADAN/include/caladan" \
 *   frameworks/socket-mux/tests/caladan_ready_simulated.c -pthread */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define STACKBENCH_USEFUL_CPU
#ifdef TEST_LIBEVENT_MUX
#include "event2/event-config.h"
#include "event-internal.h"
#undef LIST_HEAD
#endif
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <time.h>
#include <runtime/poll.h>
#include <runtime/preempt.h>
#include <runtime/runtime.h>
#include <runtime/tcp.h>
#include <runtime/thread.h>
#include <runtime/timer.h>

/* ---- the runtime ----------------------------------------------------------- */
static _Thread_local uint64_t specific;
static thread_t *sim_self(void) { return (thread_t *)&specific; }
#define thread_self sim_self
#define get_uthread_specific() specific
#define set_uthread_specific(v) (specific = (v))
#define preempt_disable() ((void)0)
#define preempt_enable() ((void)0)
/* Counts what the adapter has allocated: none is left when a worker has ended. */
static atomic_long allocated;
static _Thread_local struct handle *reuse; /* keep this handle's storage for the next accept */
static void *sim_calloc(size_t n, size_t size);
static void *sim_reallocarray(void *p, size_t n, size_t size)
{ if (!p) ++allocated; return reallocarray(p, n, size); }
static void sim_free(void *p) { if (p && p != reuse) { --allocated; free(p); } }
#define calloc sim_calloc
#define reallocarray sim_reallocarray
#define free sim_free
#ifdef TEST_LIBEVENT_MUX
#include "../../libevent-mux/src/caladan.c"
#else
#include "../src/caladan.c"
int mux_backend;
#endif
#undef calloc
#undef reallocarray
#undef free

static void *sim_calloc(size_t n, size_t size)
{
    if (reuse && n == 1 && size == sizeof(*reuse)) {
        struct handle *h = reuse;
        reuse = NULL;
        return memset(h, 0, size);
    }
    ++allocated;
    return calloc(n, size);
}

#define CHECK(x) do { if (!(x)) { \
    printf("FAILED line %d: %s\n", __LINE__, #x); fflush(stdout); _Exit(1); } } while (0)
enum { IN = EPOLLIN, OUT = EPOLLOUT, ERR = EPOLLERR, HUP = EPOLLHUP, RDHUP = EPOLLRDHUP };

int cycles_per_us = 2000;
uint64_t start_tsc;
int runtime_init(const char *f, thread_fn_t fn, void *arg) { (void)f; (void)fn; (void)arg; return -1; }
int runtime_set_initializers(initializer_fn_t g, initializer_fn_t t, initializer_fn_t l)
{ (void)g; (void)t; (void)l; return -1; }
void tcp_set_default_window(uint32_t window) { (void)window; }
static _Thread_local void (*on_yield)(void); /* the runtime's receive work */
static _Thread_local int yields, due_checks;
static _Thread_local unsigned int clock_us, received_us; /* reads and writes take 2 us each */
static _Thread_local size_t write_room = SIZE_MAX; /* what a write takes at most */
void thread_yield(void) { ++yields; received_us = clock_us; if (on_yield) on_yield(); }
void thread_yield_due(void) { ++due_checks; if (clock_us - received_us > 50) thread_yield(); }

static _Thread_local int rounds, round_events; /* what the wait reported last */
void useful_cpu_poll_done(int n) { ++rounds; round_events = n; }
void useful_cpu_report(void) { }

static _Thread_local struct timer_entry *timer;
static _Thread_local uint64_t timer_deadline;
void timer_start(struct timer_entry *e, uint64_t deadline_us)
{ e->armed = true; timer = e; timer_deadline = deadline_us; }
bool __timer_cancel(struct timer_entry *e) { e->armed = false; timer = NULL; return true; }

/* stacks/caladan/runtime/poll.c, with a thread's sleep for the uthread's. */
static pthread_mutex_t poll_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t poll_wake = PTHREAD_COND_INITIALIZER;
static _Thread_local void (*before_park)(void); /* runs once, before the wait looks for a trigger */
static atomic_long parks;
void poll_init(poll_waiter_t *w) { list_head_init(&w->triggered); }
void poll_arm(poll_waiter_t *w, poll_trigger_t *t, unsigned long data)
{ t->waiter = w; t->triggered = false; t->data = data; }
void poll_disarm(poll_trigger_t *t)
{
    pthread_mutex_lock(&poll_lock);
    if (t->triggered) list_del_from(&t->waiter->triggered, &t->link);
    t->triggered = false;
    t->waiter = NULL;
    pthread_mutex_unlock(&poll_lock);
}
void poll_trigger(poll_waiter_t *w, poll_trigger_t *t)
{
    pthread_mutex_lock(&poll_lock);
    if (!t->triggered) {
        t->triggered = true;
        list_add(&w->triggered, &t->link);
        pthread_cond_broadcast(&poll_wake);
    }
    pthread_mutex_unlock(&poll_lock);
}
unsigned long poll_wait(poll_waiter_t *w)
{
    struct timespec end;
    poll_trigger_t *t;
    if (before_park) { void (*f)(void) = before_park; before_park = NULL; f(); }
    clock_gettime(CLOCK_REALTIME, &end);
    end.tv_sec += 5;
    pthread_mutex_lock(&poll_lock);
    while (!(t = list_pop(&w->triggered, poll_trigger_t, link))) {
        ++parks;
        if (timer) {
            struct timer_entry *e = timer;
            pthread_mutex_unlock(&poll_lock);
            if (microtime() >= timer_deadline) { timer = NULL; e->armed = false; e->fn(e->arg); }
            else sched_yield();
            pthread_mutex_lock(&poll_lock);
        } else if (pthread_cond_timedwait(&poll_wake, &poll_lock, &end)) {
            printf("FAILED: a wake-up was lost\n");
            fflush(stdout);
            _Exit(1);
        }
    }
    t->triggered = false;
    pthread_mutex_unlock(&poll_lock);
    return t->data;
}

/* ---- TCP ------------------------------------------------------------------- */
struct source {
    pthread_mutex_t lock;
    unsigned int level;
    poll_notif_fn_t set, clear;
    unsigned long data;
};
struct tcpconn {
    struct source s;
    int status;
    long bytes, posted, got; /* unread; ever sent by the peer; ever read */
    bool closed;
    struct tcpconn *next;
};
struct tcpqueue { struct source s; tcpconn_t *first; };

static void source_set(struct source *s, unsigned int mask)
{
    s->level |= mask;
    if (s->set) s->set(s->data, mask);
}
static void source_clear(struct source *s, unsigned int mask)
{
    s->level &= ~mask;
    if (s->clear) s->clear(s->data, mask);
}
static void source_install(struct source *s, poll_notif_fn_t set, poll_notif_fn_t clear, unsigned long data)
{
    pthread_mutex_lock(&s->lock);
    s->set = set;
    s->clear = clear;
    s->data = data;
    if (s->set) s->set(s->data, s->level);
    pthread_mutex_unlock(&s->lock);
}
void tcp_poll_install_cb(tcpconn_t *c, poll_notif_fn_t set, poll_notif_fn_t clear, unsigned long data)
{ source_install(&c->s, set, clear, data); }
void tcpq_poll_install_cb(tcpqueue_t *q, poll_notif_fn_t set, poll_notif_fn_t clear, unsigned long data)
{ source_install(&q->s, set, clear, data); }
static void set(tcpconn_t *c, unsigned int mask)
{
    pthread_mutex_lock(&c->s.lock);
    source_set(&c->s, mask);
    pthread_mutex_unlock(&c->s.lock);
}
static void clear(tcpconn_t *c, unsigned int mask)
{
    pthread_mutex_lock(&c->s.lock);
    source_clear(&c->s, mask);
    pthread_mutex_unlock(&c->s.lock);
}
/* The peer sends <n> bytes. */
static void post(tcpconn_t *c, long n)
{
    pthread_mutex_lock(&c->s.lock);
    if (!c->closed) {
        c->bytes += n;
        c->posted += n;
        source_set(&c->s, IN);
    }
    pthread_mutex_unlock(&c->s.lock);
}
static _Thread_local long status_calls;
static _Thread_local tcpconn_t *in_status; /* gets data while the wait looks at a connection */
int tcp_get_status(tcpconn_t *c)
{
    ++status_calls;
    if (in_status) { tcpconn_t *d = in_status; in_status = NULL; post(d, 1); }
    pthread_mutex_lock(&c->s.lock);
    int status = c->status;
    pthread_mutex_unlock(&c->s.lock);
    return status;
}
static tcpqueue_t *last_queue;
int __tcp_listen(struct netaddr a, int backlog, tcpqueue_t **q, bind_token_t *t)
{
    (void)a; (void)backlog; (void)t;
    *q = last_queue = calloc(1, sizeof(**q));
    pthread_mutex_init(&last_queue->s.lock, NULL);
    return 0;
}
static tcpconn_t *arrive(tcpqueue_t *q)
{
    tcpconn_t *c = calloc(1, sizeof(*c)), **p = &q->first;
    pthread_mutex_init(&c->s.lock, NULL);
    c->s.level = OUT;
    pthread_mutex_lock(&q->s.lock);
    while (*p) p = &(*p)->next;
    *p = c;
    source_set(&q->s, IN);
    pthread_mutex_unlock(&q->s.lock);
    return c;
}
int tcp_accept(tcpqueue_t *q, tcpconn_t **c)
{
    pthread_mutex_lock(&q->s.lock);
    *c = q->first;
    if (*c && !(q->first = (*c)->next)) source_clear(&q->s, IN);
    pthread_mutex_unlock(&q->s.lock);
    return *c ? 0 : -EAGAIN;
}
ssize_t tcp_readv2(tcpconn_t *c, const struct iovec *iov, int n, bool peek, bool nonblocking)
{
    (void)n; (void)peek; (void)nonblocking;
    clock_us += 2;
    pthread_mutex_lock(&c->s.lock);
    long got = c->bytes < (long)iov->iov_len ? c->bytes : (long)iov->iov_len;
    ssize_t ret = got ? got : c->s.level & RDHUP ? 0 : -EAGAIN;
    c->bytes -= got;
    c->got += got;
    if (!c->bytes) source_clear(&c->s, IN);
    pthread_mutex_unlock(&c->s.lock);
    return ret;
}
ssize_t tcp_writev2(tcpconn_t *c, const struct iovec *iov, int n, bool nonblocking)
{
    (void)n; (void)nonblocking;
    clock_us += 2;
    return !(c->s.level & OUT) ? -EAGAIN : (ssize_t)(iov->iov_len < write_room ? iov->iov_len : write_room);
}
void tcp_close(tcpconn_t *c)
{
    pthread_mutex_lock(&c->s.lock);
    CHECK(!c->s.set && !c->s.clear);
    c->closed = true;
    pthread_mutex_unlock(&c->s.lock);
}
void tcp_qclose(tcpqueue_t *q) { CHECK(!q->s.set); free(q); }
void tcp_abort(tcpconn_t *c) { (void)c; }
int tcp_shutdown(tcpconn_t *c, int how) { (void)c; (void)how; return 0; }
void tcp_set_nonblocking(tcpconn_t *c, bool on) { (void)c; (void)on; }
void tcpq_set_nonblocking(tcpqueue_t *q, bool on) { (void)q; (void)on; }
struct netaddr tcp_local_addr(tcpconn_t *c) { (void)c; return (struct netaddr){0}; }
struct netaddr tcp_remote_addr(tcpconn_t *c) { (void)c; return (struct netaddr){0}; }
struct netaddr tcpq_local_addr(tcpqueue_t *q) { (void)q; return (struct netaddr){0}; }
int trans_reserve_port(struct netaddr *a, uint8_t p, bool r, bind_token_t **t)
{ (void)a; (void)p; (void)r; (void)t; return -EADDRINUSE; }
void trans_release_port(bind_token_t *t) { (void)t; }
struct netaddr get_netaddr(bind_token_t *t) { (void)t; return (struct netaddr){0}; }
int __tcp_dial(struct netaddr l, struct netaddr r, tcpconn_t **c, bool nb, bind_token_t *t)
{ (void)l; (void)r; (void)c; (void)nb; (void)t; return -ENETUNREACH; }

/* ---- one interface to both adapters ---------------------------------------- */
enum { MAXFD = 1024 };
struct got { int n, fd[MAXFD]; unsigned int events[MAXFD]; };
#ifdef TEST_LIBEVENT_MUX
#define ADAPTER "libevent-mux"
typedef struct event_base *poller_t;
typedef struct lem_socket_transfer *transfer_t;
struct evthread_lock_callbacks evthread_lock_fns_;
int stack_worker_listen_epoll(struct stack_worker *w, int fd, int epfd)
{ (void)w; (void)fd; (void)epfd; return -1; }
static _Thread_local struct got *active;
void evmap_io_active_(struct event_base *base, evutil_socket_t fd, short events)
{
    (void)base;
    active->fd[active->n] = fd;
    active->events[active->n++] = (events & EV_READ ? IN : 0) | (events & EV_WRITE ? OUT : 0) |
                                  (events & EV_CLOSED ? RDHUP : 0);
}
static short ev(unsigned int m)
{ return (m & IN ? EV_READ : 0) | (m & OUT ? EV_WRITE : 0) | (m & RDHUP ? EV_CLOSED : 0); }
static void start(int index)
{
    struct stack_worker_config c = {.index = index};
    stack_exec_backend_tls_attach();
    CHECK(!stack_exec_backend_thread_init(&c));
}
static void finish(void) { CHECK(!stack_exec_backend_thread_fini()); }
static poller_t poller(void)
{
    poller_t p = calloc(1, sizeof(*p));
    CHECK((p->evbase = lem_backend_init(p)));
    return p;
}
static void poller_close(poller_t p) { lem_backend_dealloc(p); free(p); }
static void add(poller_t p, int fd, unsigned int m) { CHECK(!lem_backend_add(p, fd, 0, ev(m), NULL)); }
static void del(poller_t p, int fd) { CHECK(!lem_backend_del(p, fd, 0, EV_READ | EV_WRITE | EV_CLOSED, NULL)); }
static void mod(poller_t p, int fd, unsigned int from, unsigned int to)
{
    if (to & ~from) CHECK(!lem_backend_add(p, fd, ev(from), ev(to & ~from), NULL));
    if (from & ~to) CHECK(!lem_backend_del(p, fd, ev(from), ev(from & ~to), NULL));
}
/* Has no limit of events: libevent queues all that are active. */
static int wait_for(poller_t p, struct got *g, int max, int timeout)
{
    struct timeval tv = {.tv_usec = timeout * 1000};
    int before = rounds;
    (void)max;
    active = g;
    g->n = 0;
    CHECK(!lem_backend_dispatch(p, timeout < 0 ? NULL : &tv));
    CHECK(rounds == before + 1 && !round_events == !g->n);
    return g->n;
}
static bool nothing_listed(poller_t p) { return list_empty(&((struct native_base *)p->evbase)->ready); }
/* Errors go to every direction asked for, as in libevent's own backends. */
static unsigned int expected(tcpconn_t *c, unsigned int interest)
{
    unsigned int m = c->s.level;
    if (m & (ERR | HUP)) m |= IN | OUT | RDHUP;
    return (m & RDHUP ? m | IN : m) & interest;
}
#define x_socket() lem_socket(AF_INET, SOCK_STREAM, 0)
#define x_listen(fd) lem_listen(fd, 128)
#define x_accept(fd) lem_accept(fd, NULL, NULL)
#define x_close lem_close
#define x_read lem_read
#define x_write lem_write
#define x_release lem_socket_release
#define x_acquire lem_socket_acquire
#define x_errno lem_errno
#else
#define ADAPTER "socket-mux"
typedef int poller_t;
typedef struct mux_socket_transfer *transfer_t;
static void start(int index)
{
    struct caladan_thread_initializer c = {.index = index};
    stack_exec_backend_tls_attach();
    CHECK(!mux_thread_init(&c));
}
static void finish(void) { CHECK(!mux_caladan_worker_fini()); }
static poller_t poller(void) { int p = mux_epoll_create1(0); CHECK(p >= 0); return p; }
static void poller_close(poller_t p) { CHECK(!mux_close(p)); }
static int ctl(poller_t p, int op, int fd, unsigned int m)
{ return mux_epoll_ctl(p, op, fd, &(struct epoll_event){.events = m, .data.u64 = (uint64_t)p << 32 | fd}); }
static void add(poller_t p, int fd, unsigned int m) { CHECK(!ctl(p, EPOLL_CTL_ADD, fd, m)); }
static void del(poller_t p, int fd) { CHECK(!ctl(p, EPOLL_CTL_DEL, fd, 0)); }
static void mod(poller_t p, int fd, unsigned int from, unsigned int to)
{ (void)from; CHECK(!ctl(p, EPOLL_CTL_MOD, fd, to)); }
static int wait_for(poller_t p, struct got *g, int max, int timeout)
{
    struct epoll_event e[MAXFD];
    int before = rounds;
    g->n = mux_epoll_wait(p, e, max < MAXFD ? max : MAXFD, timeout);
    CHECK(g->n >= 0 && g->n <= max && rounds == before + 1 && round_events == g->n);
    for (int i = 0; i < g->n; i++) {
        CHECK(e[i].data.u64 >> 32 == (uint64_t)p);
        g->fd[i] = (int)(uint32_t)e[i].data.u64;
        g->events[i] = e[i].events;
    }
    return g->n;
}
static bool nothing_listed(poller_t p) { return list_empty(&lookup(p)->ready_regs); }
static unsigned int expected(tcpconn_t *c, unsigned int interest)
{ return caladan_epoll_events(c->s.level, c, interest); }
#define x_socket() mux_socket(AF_INET, SOCK_STREAM, 0)
#define x_listen(fd) mux_listen(fd, 128)
#define x_accept(fd) mux_accept(fd, NULL, NULL)
#define x_close mux_close
#define x_read mux_read
#define x_write mux_write
#define x_release mux_socket_release
#define x_acquire mux_socket_acquire
#define x_errno mux_errno
#endif

static _Thread_local struct got g;
static unsigned int events_of(int fd)
{
    unsigned int m = 0;
    int times = 0;
    for (int i = 0; i < g.n; i++) if (g.fd[i] == fd) { m = g.events[i]; ++times; }
    CHECK(times <= 1); /* once per wait */
    return m;
}
static long read_all(int fd)
{
    char b[64];
    long total = 0;
    ssize_t n;
    while ((n = x_read(fd, b, sizeof(b))) > 0) total += n;
    return total;
}
struct listener { int fd; tcpqueue_t *q; };
static struct listener listener(void)
{
    struct listener l = {.fd = x_socket()};
    CHECK(l.fd >= 0 && !x_listen(l.fd));
    l.q = last_queue;
    return l;
}
static int connected(struct listener l, tcpconn_t **c)
{
    *c = arrive(l.q);
    int fd = x_accept(l.fd);
    CHECK(fd >= 0);
    return fd;
}

/* ---- directed cases -------------------------------------------------------- */
enum { N = 256 };
static void levels(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c[N];
    int fd[N];
    for (int i = 0; i < N; i++) add(p, fd[i] = connected(l, &c[i]), IN);
    CHECK(!wait_for(p, &g, MAXFD, 0) && nothing_listed(p));
    status_calls = 0;
    CHECK(!wait_for(p, &g, MAXFD, 0) && !status_calls); /* looks at no connection */

    post(c[7], 100);
    status_calls = 0;
    for (int i = 0; i < 3; i++) CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd[7]) == IN);
    CHECK(status_calls <= 3); /* and at no other */
    char b[60];
    CHECK(x_read(fd[7], b, sizeof(b)) == 60 && wait_for(p, &g, MAXFD, -1) == 1); /* 40 are left */
    CHECK(x_read(fd[7], b, sizeof(b)) == 40 && !wait_for(p, &g, MAXFD, 0) && nothing_listed(p));

    /* Ready, but no longer when the wait looks: a round without events. */
    post(c[8], 1);
    CHECK(read_all(fd[8]) == 1);
    CHECK(!wait_for(p, &g, MAXFD, 0) && !round_events && nothing_listed(p));
    set(c[9], OUT); /* nobody asked for it */
    CHECK(!wait_for(p, &g, MAXFD, 0) && !round_events && nothing_listed(p));
    uint64_t t = microtime();
    post(c[8], 1);
    CHECK(read_all(fd[8]) == 1);
    CHECK(!wait_for(p, &g, MAXFD, 20) && microtime() - t >= 20000 && !round_events);
    post(c[8], 1);
    CHECK(wait_for(p, &g, MAXFD, 20) == 1 && read_all(fd[8]) == 1);

    /* A listener stays ready until its last connection is accepted. */
    add(p, l.fd, IN);
    tcpconn_t *a = arrive(l.q), *b2 = arrive(l.q);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(l.fd) == IN && x_accept(l.fd) >= 0);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(l.fd) == IN && x_accept(l.fd) >= 0);
    CHECK(!wait_for(p, &g, MAXFD, 0) && x_accept(l.fd) < 0 && x_errno() == EAGAIN);
    (void)a; (void)b2;
    puts("  level-triggered, only what may be ready is looked at, stale entries are no events");
}
static void ends(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c;
    int fd = connected(l, &c);
    add(p, fd, IN | RDHUP);
    /* The peer's FIN after data, then the read end shut. */
    post(c, 5);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && read_all(fd) == 5);
    set(c, IN | RDHUP);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == (IN | RDHUP));
    CHECK(!read_all(fd) && !(c->s.level & IN));
    for (int i = 0; i < 3; i++) CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == (IN | RDHUP));
    /* Our own FIN: Linux reports HUP once both directions are shut. */
    c->status = -EPIPE;
    set(c, HUP);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == expected(c, IN | RDHUP));

    /* Our own FIN alone, then a reset. */
    int fd2 = connected(l, &c);
    del(p, fd);
    add(p, fd2, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    c->status = -EPIPE;
    set(c, HUP);
    CHECK(wait_for(p, &g, MAXFD, 0) == !!expected(c, IN));
    c->status = -ECONNRESET;
    set(c, IN | RDHUP);
    for (int i = 0; i < 3; i++) CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd2) == expected(c, IN));
#ifndef TEST_LIBEVENT_MUX
    CHECK(events_of(fd2) == (IN | HUP | ERR));
    mod(p, fd2, IN, 0); /* both are reported unasked */
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd2) == (HUP | ERR));
#endif
    CHECK(!x_close(fd2) && !wait_for(p, &g, MAXFD, 0));
    puts("  EOF, HUP and ERR");
}
static void pollers(void)
{
    struct listener l = listener();
    poller_t p = poller(), q = poller();
    tcpconn_t *c, *d;
    int fd = connected(l, &c), fd2 = connected(l, &d);
    add(p, fd, IN);
    add(q, fd, IN | OUT);
    add(q, fd2, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    CHECK(wait_for(q, &g, MAXFD, -1) == 1 && events_of(fd) == OUT);
    post(c, 1);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN);
    CHECK(wait_for(q, &g, MAXFD, -1) == 1 && events_of(fd) == (IN | OUT));
    del(p, fd); /* on p's list */
    CHECK(!wait_for(p, &g, MAXFD, 0) && nothing_listed(p));
    CHECK(wait_for(q, &g, MAXFD, -1) == 1);
    add(p, fd, IN);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN);
    post(d, 1);
    poller_close(q); /* with both on its list or on the way there */
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN);
    q = poller();
    add(q, fd, IN);
    CHECK(!x_close(fd));
    CHECK(!wait_for(p, &g, MAXFD, 0) && !wait_for(q, &g, MAXFD, 0) && nothing_listed(p) && nothing_listed(q));
    puts("  one socket in two pollers");
}
static void changes(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c, *d;
    int fd = connected(l, &c);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    add(p, fd, OUT); /* writable since long ago, no callback will come */
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == OUT);
    mod(p, fd, OUT, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0) && nothing_listed(p));
    mod(p, fd, IN, IN | OUT);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == OUT);
    mod(p, fd, IN | OUT, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    post(c, 1);
    del(p, fd); /* before a wait saw it */
    CHECK(!wait_for(p, &g, MAXFD, 0));
    add(p, fd, IN);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN);

    /* Close on the list, and before a wait saw it; then the number is used again. */
    CHECK(!x_close(fd) && !wait_for(p, &g, MAXFD, 0) && nothing_listed(p));
    CHECK((fd = connected(l, &c)) >= 0);
    add(p, fd, IN);
    post(c, 1);
    CHECK(!x_close(fd));
    int again = connected(l, &d);
    CHECK(again == fd && !wait_for(p, &g, MAXFD, 0));
    add(p, again, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    post(c, 1); /* the old connection */
    CHECK(!wait_for(p, &g, MAXFD, 0));
    post(d, 1);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(again) == IN);
    puts("  add and modify with a condition that holds, delete, close, number used again");
}
static transfer_t handed;
static tcpconn_t *handed_conn;
static void *other_worker(void *arg)
{
    (void)arg;
    start(1);
    poller_t p = poller();
    int fd = x_acquire(handed);
    CHECK(fd >= 0);
    add(p, fd, IN);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN && read_all(fd) == 3);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    post(handed_conn, 4); /* seen by the new owner only */
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && read_all(fd) == 4);
    CHECK(!x_release(fd, &handed) || x_errno() == EBUSY);
    del(p, fd);
    post(handed_conn, 5);
    CHECK(!x_release(fd, &handed));
    finish();
    return NULL;
}
static void transfers(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c, *d;
    int fd = connected(l, &c), fd2 = connected(l, &d);
    pthread_t t;
    add(p, fd, IN);
    add(p, fd2, IN);
    post(c, 1);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1);
    CHECK(x_release(fd, &handed) && x_errno() == EBUSY);
    del(p, fd);
    post(d, 1); /* both on the way to this worker's lists */
    post(c, 1);
    CHECK(!x_release(fd, &handed));
    post(c, 1); /* while nobody has it */
    handed_conn = c;
    CHECK(!pthread_create(&t, NULL, other_worker, NULL) && !pthread_join(t, NULL));
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd2) == IN && read_all(fd2) == 1);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    CHECK((fd = x_acquire(handed)) >= 0);
    add(p, fd, IN);
    CHECK(wait_for(p, &g, MAXFD, -1) == 1 && events_of(fd) == IN && read_all(fd) == 5);
    CHECK(!x_close(fd));
    puts("  transfer to another worker and back");
}
/* After detach the same address can serve a new connection or come back in a transfer. */
static void detached_wait(void)
{
    struct listener l = listener();
    for (int transfer = 0; transfer <= 1; transfer++) {
        for (int waits = 0; waits <= 1; waits++) {
            tcpconn_t *c;
            int fd = connected(l, &c);
            struct handle *h = lookup(fd);
            char b;
            post(c, waits ? 1 : 2);
            CHECK(x_read(fd, &b, 1) == 1); /* waits only if it read the last byte */
            due_checks = yields = 0;
            if (transfer) {
                transfer_t token;
                CHECK(!x_release(fd, &token));
                fd = x_acquire(token);
            } else {
                reuse = h;
                CHECK(!x_close(fd));
                fd = connected(l, &c);
            }
            CHECK(lookup(fd) == h && !reuse && !due_checks && !yields);
            clock_us += 51;
            CHECK(x_write(fd, "x", 1) == 1);
            CHECK(due_checks == waits && yields == waits);
            CHECK(!x_close(fd));
        }
    }
    puts("  a wait survives close and transfer even when the handle address is reused");
}
static tcpconn_t *late;
static void late_post(void) { post(late, 1); }
static void windows(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c;
    int fd = connected(l, &c), n;
    add(p, fd, IN);
    CHECK(!wait_for(p, &g, MAXFD, 0));
    for (int timeout = -1; timeout < 50; timeout += 50) {
        /* A callback between the look at the lists and the park. */
        late = c;
        before_park = late_post;
        while (!(n = wait_for(p, &g, MAXFD, timeout)));
        CHECK(!before_park && n == 1 && read_all(fd) == 1);
        /* One wake-up is left over: the wait finds nothing and parks again. */
        before_park = late_post;
        while (!(n = wait_for(p, &g, MAXFD, timeout)));
        CHECK(!before_park && n == 1 && read_all(fd) == 1);
    }
#ifndef TEST_LIBEVENT_MUX
    /* A callback after the wait has read this connection's mask. */
    set(c, OUT);
    in_status = c;
    n = wait_for(p, &g, MAXFD, 0);
    CHECK(!in_status);
    if (!n) CHECK(wait_for(p, &g, MAXFD, 0) == 1);
    CHECK(events_of(fd) == IN && read_all(fd) == 1);
#endif
    puts("  callbacks between the look at the lists and the park");
}
/* The NIC's queue behind DirectPath: 1,024 frames, of which a yield receives 32
 * (RUNTIME_RX_BATCH_SIZE). A frame without a connection is one without an event. */
enum { RING = 1024, RX_BATCH = 32 };
enum { TURNS = 1 }; /* a wait receives once, as each yield */
static tcpconn_t *ring[RING];
static unsigned int ring_head, ring_tail;
static tcpconn_t *refill; /* sends a frame for each that is received */
static void ring_put(tcpconn_t *c) { CHECK(ring_tail - ring_head < RING); ring[ring_tail++ % RING] = c; }
static void ring_receive(void)
{
    unsigned int n = ring_tail - ring_head < RX_BATCH ? ring_tail - ring_head : RX_BATCH;
    while (n--) {
        tcpconn_t *c = ring[ring_head++ % RING];
        if (c) post(c, 1);
        if (refill) ring_put(refill);
    }
}
static void backlog(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c[N];
    int fd[N];
    for (int i = 0; i < N; i++) add(p, fd[i] = connected(l, &c[i]), IN);
    CHECK(!wait_for(p, &g, MAXFD, 0)); /* takes the connections' first masks */
    on_yield = ring_receive;
    for (int timeout = 0; timeout < 50; timeout += 20) {
        /* A wait takes its turns from a full queue; once that is empty, every
         * connection has its events. */
        for (int i = 0; i < RING; i++) ring_put(c[i % N]);
        for (unsigned int left = RING; left; ) {
            yields = 0;
            left -= TURNS * RX_BATCH;
            CHECK(wait_for(p, &g, MAXFD, timeout) > 0 && ring_tail - ring_head == left && yields == TURNS);
        }
        CHECK(g.n == N);
        for (int i = 0; i < N; i++) CHECK(events_of(fd[i]) == IN && read_all(fd[i]) == RING / N);
        /* Nothing waits: one yield, as ever. */
        yields = 0;
        CHECK(!wait_for(p, &g, MAXFD, 0) && yields == 1);
        /* One frame: one more yield, if there may be one, tells that it was the last. */
        ring_put(c[3]);
        yields = 0;
        CHECK(wait_for(p, &g, MAXFD, timeout) == 1 && yields == (TURNS > 1 ? 2 : 1) && read_all(fd[3]) == 1);
        /* Frames that come as fast as they are received don't hold the wait. */
        refill = c[5];
        for (int i = 0; i < RX_BATCH; i++) ring_put(c[5]);
        yields = 0;
        CHECK(wait_for(p, &g, MAXFD, timeout) == 1 && yields == TURNS);
        refill = NULL;
        CHECK(wait_for(p, &g, MAXFD, timeout) == 1 && ring_head == ring_tail &&
              read_all(fd[5]) == (TURNS + 1) * RX_BATCH);
        /* Neither do frames without an event. */
        for (int i = 0; i < 2 * RX_BATCH; i++) ring_put(NULL);
        yields = 0;
        CHECK(!wait_for(p, &g, MAXFD, 0) && yields == 1);
        CHECK(!wait_for(p, &g, MAXFD, 0) && ring_head == ring_tail && nothing_listed(p));
    }
    on_yield = NULL;
    printf("  a wait takes at most %d frames from the NIC's queue, 32 per yield\n", TURNS * RX_BATCH);
}
/* A long round receives where one thread per connection would have waited, once
 * the last receive is over 50 us ago. */
static void long_round(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c[N];
    int fd[N];
    char b[64] = {0};
    for (int i = 0; i < N; i++) { add(p, fd[i] = connected(l, &c[i]), IN); post(c[i], 2); }
    CHECK(wait_for(p, &g, MAXFD, 0) == N);
    on_yield = ring_receive;
    yields = 0;
    /* Each has more to read: its own thread would go on, nothing receives. */
    for (int i = 0; i < N; i++) CHECK(x_read(fd[i], b, 1) == 1 && x_write(fd[i], b, 1) == 1 && !yields);
    /* Each is read empty and answered: 4 us, so at every 13th or 14th. Frames come for
     * one served before, the one served now, one whose turn is to come and one closed. */
    for (int i = 0; i < N; i++) {
        CHECK(x_read(fd[i], b, 64) == 1 + (i == 200) && x_write(fd[i], b, 1) == 1);
        if (i == 99) { ring_put(c[3]); ring_put(c[100]); ring_put(c[200]); ring_put(c[7]); }
        if (i == 150) CHECK(!x_close(fd[7]));
    }
    CHECK(yields >= N / 14 && yields <= N / 13 + 1);
    CHECK(wait_for(p, &g, MAXFD, 0) == 2 && events_of(fd[3]) == IN && events_of(fd[100]) == IN);
    /* A read that leaves something, then answers to the others, which have nothing more. */
    post(c[8], 2);
    CHECK(read_all(fd[3]) == 1 && read_all(fd[100]) == 1 && x_read(fd[8], b, 1) == 1);
    yields = 0;
    clock_us += 100; /* its own thread would go on: also not for the one that waited before it */
    CHECK(x_write(fd[9], b, 1) == 1 && !yields);
    received_us = clock_us;
    for (int i = 10; i < N; i++) if (i != 100) CHECK(x_write(fd[i], b, 1) == 1);
    CHECK(yields >= N / 27 && yields <= N / 26 + 1);
    /* One connection alone never waits for itself. */
    CHECK(x_read(fd[100], b, 1) < 0);
    yields = 0;
    for (int i = 0; i < 100; i++) CHECK(x_read(fd[100], b, 1) < 0 && !yields);
    /* One with something to read, but no room, waits. */
    clear(c[8], OUT);
    CHECK(x_write(fd[8], b, 1) < 0 && x_errno() == EAGAIN && yields == 1);
    clock_us += 100;
    CHECK(x_write(fd[9], b, 1) == 1 && yields == 2);
    /* So does one with something to read and room for a part. */
    set(c[8], OUT);
    write_room = 1;
    CHECK(x_write(fd[8], b, 2) == 1);
    write_room = SIZE_MAX;
    /* The receive comes before the call: a read has what it brought. */
    ring_put(c[9]);
    clock_us += 100;
    CHECK(x_read(fd[9], b, 1) == 1 && yields == 3);
    /* It left nothing: the connection waits, also without an answer after it. */
    clock_us += 100;
    CHECK(x_write(fd[10], b, 1) == 1 && yields == 4);
    on_yield = NULL;
    puts("  a long round receives every 50 us, where a connection's own thread would wait");
}
#ifndef TEST_LIBEVENT_MUX
static void fairness(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c[11];
    int fd[11], seen[MAXFD] = {0};
    for (int i = 0; i < 11; i++) add(p, fd[i] = connected(l, &c[i]), IN);
    for (int i = 0; i < 10; i++) post(c[i], 1);
    for (int round = 0; round < 100; round++) {
        CHECK(wait_for(p, &g, 3, -1) == 3);
        for (int i = 0; i < 3; i++) { events_of(g.fd[i]); ++seen[g.fd[i]]; }
        for (int i = 0; i < 10; i++)
            for (int j = 0; j < 10; j++) CHECK(abs(seen[fd[i]] - seen[fd[j]]) <= 1);
    }
    post(c[10], 1); /* late, behind ten that never become idle */
    int waits = 0;
    do CHECK(++waits <= 4 && wait_for(p, &g, 3, -1) == 3); while (!events_of(fd[10]));
    CHECK(wait_for(p, &g, 11, -1) == 11 && wait_for(p, &g, 100, -1) == 11);
    puts("  fairness when more are ready than the wait returns");
}
#endif

/* ---- random calls against the walk over all registrations ------------------ */
static void random_calls(unsigned int seed, int steps)
{
    enum { S = 24, P = 3 };
    struct listener l = listener();
    poller_t p[P];
    int fd[S];
    tcpconn_t *c[S];
    unsigned int interest[P][S];
    bool in[P][S];
    int passed[P][S]; /* others reported since the socket is ready */
    memset(in, 0, sizeof(in));
    memset(passed, 0, sizeof(passed));
    for (int i = 0; i < P; i++) p[i] = poller();
    for (int i = 0; i < S; i++) fd[i] = connected(l, &c[i]);
    for (int step = 0; step < steps; step++) {
        int s = rand_r(&seed) % S, i = rand_r(&seed) % P, op = rand_r(&seed) % 16;
        unsigned int want = (unsigned int[]){IN, OUT, IN | OUT, IN | RDHUP, RDHUP}[rand_r(&seed) % 5];
        switch (op) {
        case 0: case 1: case 2: post(c[s], 1 + rand_r(&seed) % 100); break;
        case 3: case 4: read_all(fd[s]); break;
        case 5: clear(c[s], OUT); break;
        case 6: set(c[s], OUT); break;
        case 7: if (rand_r(&seed) % 4 == 0) set(c[s], RDHUP | IN); break;
        case 8: if (rand_r(&seed) % 8 == 0) {
                    c[s]->status = c[s]->s.level & RDHUP ? -ECONNRESET : -EPIPE;
                    set(c[s], HUP);
                } break;
        case 9: case 10:
            if (!in[i][s]) add(p[i], fd[s], want);
            else mod(p[i], fd[s], interest[i][s], want);
            in[i][s] = true;
            interest[i][s] = want;
            passed[i][s] = 0;
            break;
        case 11: if (in[i][s]) { del(p[i], fd[s]); in[i][s] = false; } break;
        case 12: if (rand_r(&seed) % 4 == 0) {
                     CHECK(!x_close(fd[s]));
                     fd[s] = connected(l, &c[s]);
                     for (int k = 0; k < P; k++) in[k][s] = false;
                 } break;
        case 13: if (rand_r(&seed) % 32 == 0) {
                     poller_close(p[i]);
                     p[i] = poller();
                     memset(in[i], 0, sizeof(in[i]));
                 } break;
        default: break;
        }
        i = rand_r(&seed) % P;
        int max = rand_r(&seed) % 2 ? MAXFD : 1 + rand_r(&seed) % 6, ready = 0;
#ifdef TEST_LIBEVENT_MUX
        max = MAXFD;
#endif
        unsigned int now[S];
        for (int k = 0; k < S; k++) ready += !!(now[k] = in[i][k] ? expected(c[k], interest[i][k]) : 0);
        CHECK(wait_for(p[i], &g, max, 0) == (ready < max ? ready : max));
        for (int k = 0; k < S; k++) {
            unsigned int m = events_of(fd[k]);
            CHECK(m == now[k] || (!m && ready > max));
            passed[i][k] = m || !now[k] ? 0 : passed[i][k] + g.n;
            CHECK(passed[i][k] <= S + 6); /* each has its turn */
        }
        if (!ready) CHECK(nothing_listed(p[i]));
    }
}

/* ---- callbacks on other threads -------------------------------------------- */
enum { PEERS = 3, CONNS = 48 };
static struct { pthread_mutex_t lock; tcpconn_t *c; } shared[CONNS];
static atomic_bool stopped;
static atomic_long consumed;
static void *peer(void *arg)
{
    unsigned int seed = (unsigned int)(uintptr_t)arg;
    while (!stopped) {
        int i = rand_r(&seed) % CONNS;
        pthread_mutex_lock(&shared[i].lock); /* keeps the connection's memory */
        if (shared[i].c) {
            post(shared[i].c, 1);
            if (rand_r(&seed) % 4 == 0) { clear(shared[i].c, OUT); set(shared[i].c, OUT); }
        }
        pthread_mutex_unlock(&shared[i].lock);
        if (rand_r(&seed) % 512 == 0) usleep(50); /* lets the worker park */
    }
    return NULL;
}
static void *pinger(void *arg)
{
    /* Two bytes at a time, and no more until both are read: nothing else wakes
     * the worker. The second often comes while it takes the first. */
    unsigned int seed = 7;
    for (long i = 0; i < (long)(uintptr_t)arg; i++) {
        while (atomic_load(&consumed) != 2 * i);
        post(shared[0].c, 1);
        for (int k = rand_r(&seed) % (1 << rand_r(&seed) % 12); k > 0; k--) cpu_relax();
        post(shared[0].c, 1);
    }
    return NULL;
}
static void threads(int rounds_wanted)
{
    struct listener l = listener();
    poller_t p = poller();
    int fd[CONNS];
    pthread_t t[PEERS];
    unsigned int seed = 5;
    for (int i = 0; i < CONNS; i++) {
        pthread_mutex_init(&shared[i].lock, NULL);
        add(p, fd[i] = connected(l, &shared[i].c), IN);
    }
    stopped = false;
    consumed = 0;
    CHECK(!pthread_create(&t[0], NULL, pinger, (void *)(uintptr_t)rounds_wanted));
    long before = parks;
    while (consumed < 2L * rounds_wanted) {
        /* Half of them polling, which takes the first byte at once. A mask that
         * was lost shows in the wait without a limit. */
        for (int i = consumed % 4 < 2 ? 1000 : 0; i > 0 && !wait_for(p, &g, MAXFD, 0); i--);
        if (consumed % 4 >= 2 || !g.n) wait_for(p, &g, MAXFD, -1);
        for (int i = 0; i < g.n; i++) atomic_fetch_add(&consumed, read_all(g.fd[i]));
    }
    printf("  %d pairs of bytes, %ld parks\n", rounds_wanted, parks - before);
    pthread_join(t[0], NULL);

    for (int i = 0; i < PEERS; i++) CHECK(!pthread_create(&t[i], NULL, peer, (void *)(uintptr_t)(i + 1)));
    long lost = 0, closes = 0, events = 0;
    for (int step = 0; step < rounds_wanted; step++) {
        int n = wait_for(p, &g, 1 + rand_r(&seed) % 16, (int[]){-1, 0, 1}[rand_r(&seed) % 3]);
        events += n;
        for (int i = 0; i < n; i++) if (g.events[i] & IN) read_all(g.fd[i]);
        if (rand_r(&seed) % 16 == 0) { /* closes with callbacks on the way, and accepts another */
            int i = rand_r(&seed) % CONNS;
            tcpconn_t *old = shared[i].c, *c;
            CHECK(!x_close(fd[i]));
            lost += old->posted - old->got - old->bytes;
            fd[i] = connected(l, &c);
            CHECK(fd[i] < MAXFD);
            pthread_mutex_lock(&shared[i].lock);
            shared[i].c = c;
            pthread_mutex_unlock(&shared[i].lock);
            free(old);
            add(p, fd[i], IN);
            ++closes;
        }
    }
    stopped = true;
    for (int i = 0; i < PEERS; i++) pthread_join(t[i], NULL);
    while (wait_for(p, &g, MAXFD, 0)) for (int i = 0; i < g.n; i++) read_all(g.fd[i]);
    for (int i = 0; i < CONNS; i++) CHECK(shared[i].c->posted == shared[i].c->got && !shared[i].c->bytes);
    CHECK(!lost && nothing_listed(p));
    printf("  %d waits against %d peers: %ld events, %ld closes, every byte read\n",
           rounds_wanted, PEERS, events, closes);
}

/* Cycles of a wait that finds nothing, with 256 connections. */
static void idle_cost(void)
{
    struct listener l = listener();
    poller_t p = poller();
    tcpconn_t *c;
    for (int i = 0; i < N; i++) add(p, connected(l, &c), IN);
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < 20; i++) {
        uint64_t t = rdtsc();
        for (int k = 0; k < 1000; k++) CHECK(!wait_for(p, &g, 64, 0));
        t = rdtsc() - t;
        if (t < best) best = t;
    }
    printf("  a wait without events, 256 connections: %lu cycles\n", (unsigned long)best / 1000);
}
int main(int argc, char **argv)
{
    int scale = argc > 1 ? atoi(argv[1]) : 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("SIMULATED: ready list of Caladan's %s adapter on doubles of the runtime\n", ADAPTER);
    void (*cases[])(void) = {levels, ends, pollers, changes, transfers, detached_wait, windows, backlog, long_round,
#ifndef TEST_LIBEVENT_MUX
        fairness,
#endif
        idle_cost};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        start(0);
        cases[i]();
        finish(); /* closes what a case left open */
        CHECK(!allocated);
    }
    for (int i = 0; i < 20 * scale; i++) { start(0); random_calls(i + 1, 5000); finish(); CHECK(!allocated); }
    printf("  %d random calls, each wait as a walk over all registrations\n", 100000 * scale);
    start(0);
    threads(20000 * scale);
    finish();
    CHECK(!allocated);
    printf("SIMULATED: Caladan ready list cases passed\n");
    return 0;
}
