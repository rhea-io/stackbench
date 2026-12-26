#if defined(USE_CALADAN)
#include "socket_mux.h"
#include "mux_trace.h"
#include "stack_exec_backend.h"
#include "caladan_events.h"
#include "caladan_status.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>
#include <runtime/runtime.h>
#include <runtime/poll.h>
#include <runtime/timer.h>
#include <runtime/tcp.h>
#ifdef STACKBENCH_USEFUL_CPU
#include <runtime/useful_cpu.h>
#endif

/* No TCP calls or application locks in callbacks: another worker can invoke
 * them with the TCP lock held. Callback removal takes that same TCP lock. */
_Static_assert(POLLIN == EPOLLIN && POLLOUT == EPOLLOUT && POLLERR == EPOLLERR &&
               POLLHUP == EPOLLHUP && POLLRDHUP == EPOLLRDHUP, "Linux poll masks required");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "readiness callbacks require lock-free atomics");
/* In handle.ready, besides the poll masks: the handle is on worker_context.changed. */
#define READY_CHANGED (1u << 31)
struct registration;
struct worker_context;
struct handle {
    int fd;
    struct worker_context *owner;
    bool epoll, reuseport, abort_on_close, accepted;
    tcpconn_t *c;
    tcpqueue_t *q;
    bind_token_t *token;
    struct netaddr local;
    atomic_uint ready;
    struct handle *changed_next;
    struct registration *regs; /* a socket's, one per epoll */
    struct list_head ready_regs; /* an epoll's that may be ready */
    struct handle *next;
};
struct registration {
    struct handle *socket, *epoll;
    struct epoll_event event;
    struct registration *next;
    struct list_node ready_link;
    bool listed;
};
struct handle_slot {
    struct handle *handle;
    int next_free;
};
struct worker_context {
    struct handle *handles;
    struct handle_slot *slots;
    int slot_count, free_slot;
    unsigned int index;
    int last_error;
    void *execution_worker;
    poll_waiter_t waiter;
    poll_trigger_t wake;
    _Atomic(struct handle *) changed; /* pushed by ready_set, taken by the worker */
#ifdef MUX_LATENCY_TRACE
    struct mux_trace_worker *trace;
#endif
};
/* Only membership in a runtime kthread is pthread-local, never ownership. A
 * worker with its own TLS block holds it there between the executor's attach
 * and detach. */
static _Thread_local bool runtime_member;
static char *config;
static bool run_started;
#ifdef STACKBENCH_USEFUL_CPU
static atomic_uint useful_workers; /* the last to end prints the CPUs' useful time */
#endif
static struct worker_context *context(void);

int mux_caladan_in_runtime(void)
{
    return runtime_member && thread_self() != NULL;
}
static struct worker_context *context(void)
{
    if (!mux_caladan_in_runtime()) return NULL;
    return (void *)(uintptr_t)get_uthread_specific();
}
#ifdef MUX_LATENCY_TRACE
/* The latency tracer's worker of the calling uthread, for the application's framing hooks. */
struct mux_trace_worker *mux_caladan_trace_worker(void)
{
    struct worker_context *w = context();
    return w ? w->trace : NULL;
}
#endif
void *mux_caladan_execution_worker(void)
{
    struct worker_context *w = context();
    return w ? w->execution_worker : NULL;
}
void mux_caladan_set_execution_worker(void *worker)
{
    context()->execution_worker = worker;
}
int mux_errno(void)
{
    struct worker_context *w = context();
    return w ? w->last_error : errno;
}
static int fail(int error)
{
    struct worker_context *w = context();
    if (w) w->last_error = error;
    /* Only mux_errno() is sure to be this call's error, also after the worker
     * was preempted: last_error is the worker's, and nothing but its own failed
     * calls writes it. errno is a copy. It is the worker's too if it has its own
     * TLS block (STACK_WORKER_REQUIRE_NATIVE_TLS), which the scheduler switches
     * with it, or if the program links workers_errno, which turns errno into a
     * slot of the worker. Otherwise it is the kthread's: a worker preempted
     * before it reads errno may find what others left there since, or go on on
     * another kthread and find that one's. */
    errno = error;
    return -1;
}
int mux_caladan_error(int error) { return fail(error); }
static ssize_t result(ssize_t ret) { return ret < 0 ? fail((int)-ret) : ret; }
static int worker(void) { return context() ? 0 : fail(EPERM); }
static void *worker_alloc(size_t size, int *error)
{
    preempt_disable();
    void *p = calloc(1, size);
    int saved = p ? 0 : errno;
    preempt_enable();
    if (!p) {
        if (error) *error = saved; /* Initialization has no context yet. */
        else fail(saved);
    }
    return p;
}
static void worker_free(void *p)
{
    preempt_disable();
    free(p);
    preempt_enable();
}

static struct handle *lookup(int fd)
{
    if (worker()) return NULL;
    struct worker_context *w = context();
    if (fd >= 0 && fd < w->slot_count && w->slots[fd].handle)
        return w->slots[fd].handle;
    fail(EBADF);
    return NULL;
}
/* Slots are local to the green worker; callbacks retain stable handle pointers. */
static int attach(struct handle *h)
{
    struct worker_context *w = context();
    if (w->free_slot < 0) {
        if (w->slot_count > INT_MAX / 2) return fail(EMFILE);
        int count = w->slot_count ? w->slot_count * 2 : 64;
        preempt_disable();
        struct handle_slot *slots = reallocarray(w->slots, count, sizeof(*slots));
        int error = slots ? 0 : errno;
        preempt_enable();
        if (!slots) return fail(error);
        for (int i = w->slot_count; i < count; ++i)
            slots[i] = (struct handle_slot){.next_free = i + 1};
        slots[count - 1].next_free = -1;
        w->free_slot = w->slot_count;
        w->slot_count = count;
        w->slots = slots;
    }
    h->fd = w->free_slot;
    w->free_slot = w->slots[h->fd].next_free;
    w->slots[h->fd].handle = h;
    h->owner = w;
    h->next = w->handles;
    w->handles = h;
    return h->fd;
}
static void detach(struct handle *h)
{
    struct worker_context *w = context();
    struct handle **p = &w->handles;
    while (*p != h) p = &(*p)->next;
    *p = h->next;
    w->slots[h->fd] = (struct handle_slot){.next_free = w->free_slot};
    w->free_slot = h->fd;
    h->next = NULL;
    h->owner = NULL;
}
static struct handle *socket_handle(int fd)
{
    struct handle *h = lookup(fd);
    if (h && h->epoll) { fail(ENOTSOCK); return NULL; }
    return h;
}
static struct handle *connection(int fd)
{
    struct handle *h = socket_handle(fd);
    if (h && !h->c) { fail(ENOTCONN); return NULL; }
    return h;
}
static struct handle *allocate(bool epoll)
{
    if (worker()) return NULL;
    struct handle *h = worker_alloc(sizeof(*h), NULL);
    if (!h) return NULL;
    atomic_init(&h->ready, 0);
    list_head_init(&h->ready_regs);
    h->epoll = epoll;
    if (attach(h) < 0) { worker_free(h); return NULL; }
    return h;
}
static void ready_set(unsigned long data, unsigned int mask)
{
    struct handle *h = (void *)data;
    struct worker_context *w = h->owner;
    /* Already pushed: changed_take() has yet to clear the bit and then sees
     * this mask, and whoever pushed wakes the worker after the push. */
    if (atomic_fetch_or_explicit(&h->ready, mask | READY_CHANGED, memory_order_acq_rel) &
        READY_CHANGED) return;
    h->changed_next = atomic_load_explicit(&w->changed, memory_order_relaxed);
    while (!atomic_compare_exchange_weak_explicit(&w->changed, &h->changed_next, h,
                                                  memory_order_release, memory_order_relaxed));
    poll_trigger(&w->waiter, &w->wake);
}
static void ready_clear(unsigned long data, unsigned int mask)
{
    atomic_fetch_and_explicit(&((struct handle *)data)->ready, ~mask, memory_order_relaxed);
}
static void callbacks(struct handle *h, bool install)
{
    poll_notif_fn_t set = install ? ready_set : NULL;
    poll_notif_fn_t clear = install ? ready_clear : NULL;
    if (h->c) tcp_poll_install_cb(h->c, set, clear, (unsigned long)h);
    if (h->q) tcpq_poll_install_cb(h->q, set, clear, (unsigned long)h);
}
static void ready_append(struct registration *r)
{
    if (r->listed) return;
    r->listed = true;
    list_add_tail(&r->epoll->ready_regs, &r->ready_link);
}
static void ready_remove(struct registration *r)
{
    if (!r->listed) return;
    r->listed = false;
    list_del_from(&r->epoll->ready_regs, &r->ready_link);
}
/* Puts the registrations of the changed sockets on their epolls' ready lists,
 * which only the worker touches. The wait drops those that are not ready. */
static void changed_take(struct worker_context *w)
{
    if (!atomic_load_explicit(&w->changed, memory_order_relaxed)) return;
    struct handle *h = atomic_exchange_explicit(&w->changed, NULL, memory_order_acquire);
    struct handle *first = NULL;
    while (h) { /* the last pushed comes first */
        struct handle *next = h->changed_next;
        h->changed_next = first;
        first = h;
        h = next;
    }
    while ((h = first)) {
        first = h->changed_next; /* the next push overwrites it */
        atomic_fetch_and_explicit(&h->ready, ~READY_CHANGED, memory_order_acq_rel);
        for (struct registration *r = h->regs; r; r = r->next) ready_append(r);
    }
}
/* The runtime receives at most 32 frames per yield (RUNTIME_RX_BATCH_SIZE), and
 * the NIC's queue holds 1,024 (RQ_NUM_DESC). This one worker serves all its
 * connections between two waits: with one yield in each, a backlog overflows the
 * queue and stays. Yield until a yield brings no event, at most until a full queue
 * has been received. */
enum { MAX_YIELDS = 1024 / 32 };
static void receive(struct worker_context *w)
{
    for (int i = 0; i < MAX_YIELDS; i++) {
        thread_yield();
        if (!atomic_load_explicit(&w->changed, memory_order_relaxed)) return;
        changed_take(w);
    }
}
/* Between two waits, amid long work, that isn't enough: ACKs bring no event, nor do
 * segments beyond a gap, and a queue left full after a loss loses the next frames
 * too. Yield until nothing waits. The runtime's softirq_run() tells (runtime/softirq.c,
 * in no public header): thread_yield() starts with it, and it is true if it found
 * work for the next yield. */
bool softirq_run(void);
static void receive_all(struct worker_context *w)
{
    for (int i = 0; i < MAX_YIELDS; i++) {
        thread_yield();
        changed_take(w);
        if (!softirq_run()) return;
    }
}
/* The socket's registration with <e>, or the end of its list. */
static struct registration **registration(struct handle *h, struct handle *e)
{
    struct registration **p = &h->regs;
    while (*p && (*p)->epoll != e) p = &(*p)->next;
    return p;
}
static void unregister(struct registration **p)
{
    struct registration *r = *p;
    *p = r->next;
    ready_remove(r);
    worker_free(r);
}

int mux_socket_release(int fd, struct mux_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (h->regs) return fail(EBUSY);
    callbacks(h, false); /* TCP lock joins all callbacks before owner detaches. */
    changed_take(context()); /* and this takes <h> off the owner's list */
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    if (w && w->trace) mux_trace_on_close(w->trace, fd);
#endif
    detach(h);
    *out = (struct mux_socket_transfer *)h;
    return 0;
}
int mux_socket_acquire(struct mux_socket_transfer *token)
{
    if (worker()) return -1;
    if (!token) return fail(EINVAL);
    struct handle *h = (struct handle *)token;
    /* Single-owner token remains unconsumed if slot allocation fails. */
    if (attach(h) < 0) return -1;
    atomic_store_explicit(&h->ready, 0, memory_order_relaxed);
    callbacks(h, true); /* Installation snapshots current readiness. */
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    if (w && w->trace && h->c && h->accepted) {
        struct netaddr rem = tcp_remote_addr(h->c);
        struct netaddr loc = tcp_local_addr(h->c);
        preempt_disable();
        mux_trace_on_accept_ip4(w->trace, -1, h->fd, rem.ip, rem.port, loc.ip, loc.port);
        preempt_enable();
    }
#endif
    return h->fd;
}
int mux_socket_discard(struct mux_socket_transfer *token)
{
    int fd = mux_socket_acquire(token);
    return fd < 0 ? -1 : mux_close(fd);
}

int mux_init(struct mux_initializer *init)
{
    if (!init || init->argc != 2 || !init->argv || !init->argv[0] ||
        strcmp(init->argv[0], "--config") || !init->argv[1] || !init->argv[1][0])
        return fail(EINVAL);
    if (config) return fail(EALREADY);
    config = strdup(init->argv[1]);
    if (!config) return fail(errno);
    mux_backend = MUX_BACKEND_CALADAN;
    return 0;
}
static int runtime_membership_init(void)
{
    runtime_member = true;
    return 0;
}
int stack_exec_backend_tls_attach(void) { return runtime_membership_init(); }
void stack_exec_backend_tls_detach(void) { runtime_member = false; }
int mux_caladan_run(void (*main_fn)(void *), void *arg)
{
    if (!config || !main_fn) return fail(EINVAL);
    if (run_started) return fail(EALREADY);
    /* The packaged runtime rejects any existing hooks with -EBUSY. Never
     * overwrite an application's hook: GS must only be read on our kthreads. */
    int ret = runtime_set_initializers(NULL, runtime_membership_init, NULL);
    if (ret) return result(ret);
    run_started = true;
    ret = runtime_init(config, main_fn, arg);
    return ret ? result(ret) : fail(EIO); /* Native success never returns. */
}
int mux_thread_init(struct caladan_thread_initializer *init)
{
    if (!init || init->index > INT_MAX) return -EINVAL;
    if (!mux_caladan_in_runtime()) return -EPERM;
    /* The sole runtime task-local slot is reserved for this adapter. */
    if (get_uthread_specific()) return -EBUSY;
    int error;
    struct worker_context *w = worker_alloc(sizeof(*w), &error);
    if (!w) return -error;
    w->index = init->index;
    w->free_slot = -1;
    poll_init(&w->waiter);
    poll_trigger_init(&w->wake);
    poll_arm(&w->waiter, &w->wake, 0);
    set_uthread_specific((uintptr_t)w);
#ifdef STACKBENCH_USEFUL_CPU
    atomic_fetch_add(&useful_workers, 1);
#endif
#ifdef MUX_LATENCY_TRACE
    preempt_disable();
    w->trace = mux_trace_worker_init(w->index, "caladan");
    preempt_enable();
#endif
    return 0;
}
int mux_caladan_worker_fini(void)
{
    if (worker()) return -1;
    struct worker_context *w = context();
#ifdef STACKBENCH_USEFUL_CPU
    if (atomic_fetch_sub(&useful_workers, 1) == 1) useful_cpu_report();
#endif
    while (w->handles)
        if (mux_close(w->handles->fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    preempt_disable();
    mux_trace_worker_fini(w->trace);
    preempt_enable();
    w->trace = NULL;
#endif
    poll_disarm(&w->wake);
    set_uthread_specific(0);
    worker_free(w->slots);
    worker_free(w);
    return 0;
}
int mux_fini(void) { return fail(ENOTSUP); }
int mux_sync(void)
{
    if (worker()) return -1;
    thread_yield();
    return 0;
}
int mux_receive(void)
{
    if (worker()) return -1;
    receive_all(context());
    return 0;
}
int mux_getcpu_index(void) { return worker() ? -1 : (int)context()->index; }
int mux_getcpu(void)
{
    if (worker()) return -1;
    unsigned int cpu;
    preempt_disable();
    /* Not sched_getcpu(): it reads rseq in the installed TLS block, whose
     * owner may be a parked donor thread. getcpu() asks the kernel (vDSO). */
    int ret = getcpu(&cpu, NULL);
    int error = ret ? errno : 0;
    preempt_enable();
    return ret ? fail(error) : (int)cpu;
}
int mux_setport_affinity(int cpu, int port)
{
    (void)cpu; (void)port;
    return fail(EOPNOTSUPP);
}
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_listen_postprocess(int fd)
{
    struct handle *h = socket_handle(fd);
    return !h ? -1 : h->q ? 0 : fail(EINVAL);
}
int mux_listen_epoll_postprocess(int fd, int epfd, struct caladan_thread_initializer *init)
{
    (void)init;
    struct handle *e = lookup(epfd);
    if (!e) return -1;
    if (!e->epoll) return fail(EINVAL);
    return mux_listen_postprocess(fd);
}
int mux_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    struct handle *h = allocate(false);
    return h ? h->fd : -1;
}
int mux_close(int fd)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    callbacks(h, false);
    /* Native abort/close may park: never disable preemption around them.
     * Callback removal joins callbacks before abort; keep the handle alive. */
    if (h->c) {
        if (h->abort_on_close) tcp_abort(h->c);
        tcp_close(h->c);
    }
    if (h->q) tcp_qclose(h->q);
    if (h->token) tcp_release_port(h->token);
    changed_take(context()); /* <h> may be on the list, never again after this */
    while (h->regs) unregister(&h->regs);
    if (h->epoll)
        for (struct handle *s = context()->handles; s; s = s->next) {
            struct registration **p = registration(s, h);
            if (*p) unregister(p);
        }
    detach(h);
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    if (w && w->trace) mux_trace_on_close(w->trace, fd);
#endif
    worker_free(h);
    return 0;
}
static int address_in(const struct sockaddr *addr, socklen_t len, struct netaddr *out)
{
    if (!addr) return fail(EFAULT);
    if (len != sizeof(struct sockaddr_in)) return fail(EINVAL);
    struct sockaddr_in in;
    memcpy(&in, addr, sizeof(in));
    if (in.sin_family != AF_INET) return fail(EAFNOSUPPORT);
    out->ip = ntohl(in.sin_addr.s_addr);
    out->port = ntohs(in.sin_port);
    return 0;
}
static int address_out(struct netaddr a, struct sockaddr *addr, socklen_t *len)
{
    if (!addr || !len) return fail(EFAULT);
    struct sockaddr_in out = { .sin_family = AF_INET,
        .sin_port = htons(a.port), .sin_addr.s_addr = htonl(a.ip) };
    memcpy(addr, &out, *len < sizeof(out) ? *len : sizeof(out));
    *len = sizeof(out);
    return 0;
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    struct netaddr local;
    if (!h) return -1;
    if (h->token || h->c || h->q) return fail(EINVAL);
    if (address_in(addr, len, &local)) return -1;
    int ret = tcp_reserve_port(&local, h->reuseport, &h->token);
    if (ret) return result(ret);
    h->local = get_netaddr(h->token);
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    if (w && w->trace) {
        preempt_disable();
        mux_trace_on_bind_ip4(w->trace, fd, h->local.ip, h->local.port);
        preempt_enable();
    }
#endif
    return 0;
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    struct netaddr remote;
    if (!h) return -1;
    if (h->token) return fail(EOPNOTSUPP); /* Never pass bind tokens to dial. */
    if (h->q) return fail(EOPNOTSUPP);
    if (h->c) {
        int status = caladan_conn_status(h->c, h->accepted);
        return status == -EINPROGRESS ? fail(EALREADY) :
               status ? result(status) : fail(EISCONN);
    }
    if (address_in(addr, len, &remote)) return -1;
    int ret = tcp_dial_nonblocking((struct netaddr){0}, remote, &h->c);
    if (ret == 0 || ret == -EINPROGRESS) {
        tcp_set_nonblocking(h->c, true);
        callbacks(h, true);
    }
    else h->c = NULL;
    return result(ret);
}
int mux_listen(int fd, int backlog)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (backlog <= 0) return fail(EINVAL);
    if (h->c || h->q) return fail(EOPNOTSUPP); /* No backlog update API. */
    int ret = __tcp_listen(h->local, backlog, &h->q, h->token);
    if (ret) return result(ret);
    h->token = NULL;
    tcpq_set_nonblocking(h->q, true);
    callbacks(h, true);
    return 0;
}
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (!h->q) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    /* Allocate before accepting: allocation failure cannot strand a TCP conn. */
    struct handle *c = allocate(false);
    if (!c) return -1;
    int ret = tcp_accept(h->q, &c->c);
    if (ret) { c->c = NULL; mux_close(c->fd); return result(ret); }
    c->abort_on_close = h->abort_on_close;
    c->accepted = true;
    tcp_set_nonblocking(c->c, true);
    callbacks(c, true);
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    if (w && w->trace) {
        struct netaddr rem = tcp_remote_addr(c->c);
        struct netaddr loc = tcp_local_addr(c->c);
        preempt_disable();
        mux_trace_on_accept_ip4(w->trace, fd, c->fd, rem.ip, rem.port, loc.ip, loc.port);
        preempt_enable();
    }
#endif
    if (addr) address_out(tcp_remote_addr(c->c), addr, len);
    return c->fd;
}
int mux_shutdown(int fd, int how)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    return result(tcp_shutdown(h->c, how));
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    return address_out(h->c ? tcp_local_addr(h->c) :
                       h->q ? tcpq_local_addr(h->q) : h->local, addr, len);
}
int mux_remote_getsockname(int core, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (worker()) return -1;
    if (core != (int)context()->index) return fail(EOPNOTSUPP);
    return mux_getsockname(fd, addr, len);
}
int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    int ret = caladan_peer_status(h->c, h->accepted);
    if (ret) return result(ret);
    return address_out(tcp_remote_addr(h->c), addr, len);
}
int mux_fcntl(int fd, int cmd, ...)
{
    if (!lookup(fd)) return -1;
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int value = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return value == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    if (!(value & O_NONBLOCK) || (value & ~(O_NONBLOCK | O_RDWR))) return fail(EOPNOTSUPP);
    return 0;
}
int mux_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (level != SOL_SOCKET && !(level == IPPROTO_TCP && option == TCP_NODELAY))
        return fail(ENOPROTOOPT);
    if (!value || !len) return fail(EFAULT);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (*len < sizeof(struct linger)) return fail(EINVAL);
        struct linger v = {.l_onoff = h->abort_on_close, .l_linger = 0};
        memcpy(value, &v, sizeof(v));
        *len = sizeof(v);
        return 0;
    }
    if (*len < sizeof(int)) return fail(EINVAL);
    int v;
    if (level == IPPROTO_TCP) v = 1;
    else switch (option) {
    case SO_ERROR: v = h->c ? -caladan_conn_status(h->c, h->accepted) : 0; break;
    case SO_TYPE: v = SOCK_STREAM; break;
    case SO_DOMAIN: v = AF_INET; break;
    case SO_PROTOCOL: v = IPPROTO_TCP; break;
    case SO_ACCEPTCONN: v = !!h->q; break;
    case SO_REUSEPORT: v = h->reuseport; break;
    case SO_RCVLOWAT: v = 1; break;
    default: return fail(ENOPROTOOPT);
    }
    memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    return 0;
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (!(level == SOL_SOCKET && (option == SO_REUSEPORT || option == SO_LINGER ||
                                 option == SO_RCVLOWAT)) &&
        !(level == IPPROTO_TCP && option == TCP_NODELAY)) return fail(ENOPROTOOPT);
    if (!value) return fail(EFAULT);
    if (level == SOL_SOCKET && option == SO_LINGER) {
        if (len != sizeof(struct linger)) return fail(EINVAL);
        struct linger v;
        memcpy(&v, value, sizeof(v));
        if (v.l_onoff && v.l_linger != 0) return fail(EOPNOTSUPP);
        h->abort_on_close = !!v.l_onoff;
        return 0;
    }
    if (len != sizeof(int)) return fail(EINVAL);
    int v;
    memcpy(&v, value, sizeof(v));
    /* Native writev2 flushes tx_pending before write_finish, without Nagle. */
    if (level == IPPROTO_TCP || option == SO_RCVLOWAT)
        return v == 1 ? 0 : fail(EOPNOTSUPP);
    if (h->token || h->c || h->q) return fail(EOPNOTSUPP);
    h->reuseport = !!v;
    return 0;
}
int mux_socket_process_error(int fd)
{
    struct handle *h = connection(fd);
    return h ? result(caladan_conn_status(h->c, h->accepted)) : -1;
}

static ssize_t vector_io(int fd, const struct iovec *iov, size_t count, int flags, bool write)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    int allowed = MSG_DONTWAIT | (write ? MSG_NOSIGNAL : MSG_PEEK);
    if (flags & ~allowed) return fail(EOPNOTSUPP);
    if (count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total) return fail(EINVAL);
        total += iov[i].iov_len;
    }
    if (!total) return 0; /* Also avoids Caladan's empty-writev undefined ret. */
#ifdef MUX_LATENCY_TRACE
    struct worker_context *w = context();
    struct mux_trace_worker *tw = w ? w->trace : NULL;
    uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
    ssize_t rc = result(write ? tcp_writev2(h->c, iov, (int)count, true) :
                        tcp_readv2(h->c, iov, (int)count, !!(flags & MSG_PEEK), true));
    if (tw && rc > 0 && !(flags & MSG_PEEK)) {
        if (write) mux_trace_on_send(tw, fd, rc, t_enter);
        else mux_trace_on_recv(tw, fd, rc, t_enter);
    }
    return rc;
#else
    return result(write ? tcp_writev2(h->c, iov, (int)count, true) :
                  tcp_readv2(h->c, iov, (int)count, !!(flags & MSG_PEEK), true));
#endif
}
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{ return vector_io(fd, iov, (size_t)count, 0, false); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count)
{ return vector_io(fd, iov, (size_t)count, 0, true); }
ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
    struct iovec iov = {buf, len};
    return vector_io(fd, &iov, 1, flags, false);
}
ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
    struct iovec iov = {(void *)buf, len};
    return vector_io(fd, &iov, 1, flags, true);
}
ssize_t mux_read(int fd, void *buf, size_t len) { return mux_recv(fd, buf, len, 0); }
ssize_t mux_write(int fd, const void *buf, size_t len) { return mux_send(fd, buf, len, 0); }
ssize_t mux_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (addr && !addrlen) return fail(EFAULT);
    ssize_t ret = mux_recv(fd, buf, len, flags);
    if (ret >= 0 && addr) address_out(tcp_remote_addr(h->c), addr, addrlen);
    return ret;
}
ssize_t mux_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen)
{
    if (!connection(fd)) return -1;
    if (addr || addrlen) return fail(EOPNOTSUPP);
    return mux_send(fd, buf, len, flags);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_controllen) return fail(EOPNOTSUPP);
    ssize_t ret = vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, false);
    if (ret >= 0) {
        if (msg->msg_name) address_out(tcp_remote_addr(h->c), msg->msg_name, &msg->msg_namelen);
        else msg->msg_namelen = 0;
        msg->msg_flags = 0;
        msg->msg_controllen = 0;
    }
    return ret;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!connection(fd)) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
}
int mux_epoll_create1(int flags)
{
    if (flags & ~EPOLL_CLOEXEC) return fail(EINVAL);
    struct handle *h = allocate(true);
    return h ? h->fd : -1;
}
int mux_epoll_create(int size) { return size > 0 ? mux_epoll_create1(0) : fail(EINVAL); }
int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    struct handle *e = lookup(epfd), *h = socket_handle(fd);
    if (!e || !h) return -1;
    if (!e->epoll) return fail(EINVAL);
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL) {
        if (!event) return fail(EFAULT);
        if (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP))
            return fail(EOPNOTSUPP);
    }
    struct registration **p = registration(h, e);
    if (op == EPOLL_CTL_ADD) {
        if (*p) return fail(EEXIST);
        *p = worker_alloc(sizeof(**p), NULL);
        if (!*p) return -1;
        (*p)->socket = h;
        (*p)->epoll = e;
    } else if (!*p) return fail(ENOENT);
    if (op == EPOLL_CTL_DEL) unregister(p);
    else {
        (*p)->event = *event;
        ready_append(*p); /* what it asks for may hold already */
    }
    return 0;
}
static void timeout_wake(unsigned long arg)
{
    struct worker_context *w = (void *)arg;
    poll_trigger(&w->waiter, &w->wake);
}
int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
    struct handle *e = lookup(epfd);
    if (!e) return -1;
    if (!e->epoll || maxevents <= 0 || timeout < -1 || maxevents > INT_MAX / (int)sizeof(*events))
        return fail(EINVAL);
    if (!events) return fail(EFAULT);
    struct worker_context *w = context();
    struct timer_entry timer;
    uint64_t deadline = 0;
    /* Even an always-ready worker must let runtime networking make progress. */
    receive(w);
    if (timeout > 0) deadline = microtime() + (uint64_t)timeout * 1000;
    for (;;) {
        int n = 0;
        changed_take(w);
        /* Each at most once. Those still ready go to the end: with more than
         * <maxevents> of them the next wait starts with the others. */
        struct registration *r, *last = list_tail(&e->ready_regs, struct registration, ready_link);
        while (n < maxevents && (r = list_top(&e->ready_regs, struct registration, ready_link))) {
            ready_remove(r);
            unsigned int mask = caladan_epoll_events(
                atomic_load_explicit(&r->socket->ready, memory_order_acquire),
                r->socket->c, r->event.events);
            if (mask) {
                events[n] = r->event;
                events[n++].events = mask;
                ready_append(r);
            }
            if (r == last) break;
        }
        if (n || timeout == 0 || (timeout > 0 && microtime() >= deadline)) {
#ifdef MUX_LATENCY_TRACE
            if (w->trace) {
                if (timeout == 0)
                    mux_trace_on_epoll_poll_ret(w->trace, n);
                else if (n > 0)
                    mux_trace_on_epoll_ret(w->trace, n);
            }
#endif
#ifdef STACKBENCH_USEFUL_CPU
            useful_cpu_poll_done(n);
#endif
            return n;
        }
        /* Armed for the worker's entire lifetime: events between the snapshot
         * and this wait remain queued. No TCP call holds the waiter lock. */
#ifdef MUX_LATENCY_TRACE
        if (w->trace)
            mux_trace_idle_enter(w->trace);
#endif
        bool timed = timeout > 0;
        if (timed) {
            timer_init(&timer, timeout_wake, (unsigned long)w);
            timer_start(&timer, deadline);
        }
        poll_wait(&w->waiter);
        if (timed) timer_cancel(&timer); /* joins expiry races */
#ifdef MUX_LATENCY_TRACE
        if (w->trace)
            mux_trace_idle_exit(w->trace);
#endif
    }
}
#endif
