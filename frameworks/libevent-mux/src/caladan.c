#if defined(USE_CALADAN)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "event2/event-config.h"
#include "evconfig-private.h"
#include "backend.h"
#include "stack_exec_backend.h"
#include "event-internal.h"
#include "evmap-internal.h"
#include "evthread-internal.h"
#include <poll.h>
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

/* TCP invokes callbacks under its locks, potentially on another kthread.
 * Only atomic readiness and scheduler wakeups are safe there; libevent is
 * activated by dispatch on the owning green worker, never by a TCP callback. */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "readiness requires lock-free atomics");
/* In handle.ready, besides the poll masks: the handle is on worker_context.changed. */
#define READY_CHANGED (1u << 31)
struct worker_context;
struct interest;
struct native_base;
struct handle {
    int fd;
    struct worker_context *owner;
    bool reuseport, abort_on_close;
    tcpconn_t *c;
    tcpqueue_t *q;
    bind_token_t *token;
    struct netaddr local;
    atomic_uint ready;
    struct handle *changed_next;
    struct interest *interests; /* one per base */
    struct handle *next;
};
struct interest {
    struct handle *socket;
    struct native_base *base;
    short events;
    struct interest *next;
    struct list_node ready_link;
    bool listed;
};
struct native_base {
    struct event_base *base;
    struct worker_context *owner;
    struct list_head ready; /* its interests that may be ready */
    struct native_base *next;
};
struct handle_slot {
    struct handle *handle;
    int next_free;
};
struct worker_context {
    struct handle *handles;
    struct handle_slot *slots;
    int slot_count, free_slot;
    int last_error;
    void *execution_worker;
    struct native_base *bases;
    poll_waiter_t waiter;
    poll_trigger_t wake;
    _Atomic(struct handle *) changed; /* pushed by ready_set, taken by the worker */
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

int stack_exec_backend_in_runtime(void)
{
    return runtime_member && thread_self() != NULL;
}
static struct worker_context *context(void)
{
    if (!stack_exec_backend_in_runtime()) return NULL;
    return (void *)(uintptr_t)get_uthread_specific();
}
void *stack_exec_backend_current_worker(void)
{
    struct worker_context *w = context();
    return w ? w->execution_worker : NULL;
}
void stack_exec_backend_set_worker(void *worker)
{
    context()->execution_worker = worker;
}
int lem_errno(void)
{
    struct worker_context *w = context();
    return w ? w->last_error : errno;
}
static int fail(int error)
{
    struct worker_context *w = context();
    if (w) w->last_error = error;
    errno = error; /* Best effort only: libc errno belongs to the kthread. */
    return -1;
}
int stack_exec_backend_error(int error) { return fail(error); }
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
static struct handle *socket_handle(int fd) { return lookup(fd); }
static struct handle *connection(int fd)
{
    struct handle *h = socket_handle(fd);
    if (h && !h->c) { fail(ENOTCONN); return NULL; }
    return h;
}
/* tcp_get_status() of <h>'s connection, which is -EINPROGRESS in every state
 * before ESTABLISHED. There is no lem_connect(): every connection was
 * accepted, and tcp_queue_recv() queues one for tcp_accept() as soon as
 * tcp_rx_listener() has answered its SYN, in SYN_RECEIVED. Linux accepts only
 * established connections, so none is in progress (getpeername names the
 * peer, SO_ERROR is 0). */
static int accepted_status(struct handle *h)
{
    int status = tcp_get_status(h->c);
    return status == -EINPROGRESS ? 0 : status;
}
static struct handle *allocate(void)
{
    if (worker()) return NULL;
    struct handle *h = worker_alloc(sizeof(*h), NULL);
    if (!h) return NULL;
    atomic_init(&h->ready, 0);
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
static void ready_append(struct interest *i)
{
    if (i->listed) return;
    i->listed = true;
    list_add_tail(&i->base->ready, &i->ready_link);
}
static void ready_remove(struct interest *i)
{
    if (!i->listed) return;
    i->listed = false;
    list_del_from(&i->base->ready, &i->ready_link);
}
/* Puts the interests in the changed sockets on their bases' ready lists, which
 * only the worker touches. activate() drops those that are not ready. */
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
        for (struct interest *i = h->interests; i; i = i->next) ready_append(i);
    }
}
/* The runtime receives at most 32 frames per yield (RUNTIME_RX_BATCH_SIZE), and
 * the NIC's queue holds 1,024 (RQ_NUM_DESC). This one worker serves all its
 * connections between two dispatches: with one yield in each, a backlog overflows the
 * queue and stays. Yield until a yield brings no event, at most until a full queue
 * has been received. 32 frames without an event, such as ACKs, end it too: the
 * runtime has no public call that tells whether more frames wait. */
enum { MAX_YIELDS = 1024 / 32 };
static void receive(struct worker_context *w)
{
    for (int i = 0; i < MAX_YIELDS; i++) {
        thread_yield();
        if (!atomic_load_explicit(&w->changed, memory_order_relaxed)) return;
        changed_take(w);
    }
}
/* The base's interest in <h>, or the end of the socket's list. */
static struct interest **interest(struct handle *h, struct native_base *b)
{
    struct interest **p = &h->interests;
    while (*p && (*p)->base != b) p = &(*p)->next;
    return p;
}
static void forget(struct interest **p)
{
    struct interest *i = *p;
    *p = i->next;
    ready_remove(i);
    worker_free(i);
}

int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    if (!out) return fail(EFAULT);
    *out = NULL;
    struct handle *h = lookup(fd);
    if (!h) return -1;
    if (h->interests) return fail(EBUSY);
    callbacks(h, false); /* TCP lock joins callbacks before owner detaches. */
    changed_take(context()); /* and this takes <h> off the owner's list */
    detach(h);
    *out = (struct lem_socket_transfer *)h;
    return 0;
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{
    if (worker()) return -1;
    if (!token) return fail(EINVAL);
    struct handle *h = (struct handle *)token;
    if (h->owner) return fail(EBUSY);
    /* Single-owner token remains unconsumed if slot allocation fails. */
    if (attach(h) < 0) return -1;
    atomic_store_explicit(&h->ready, 0, memory_order_relaxed);
    callbacks(h, true); /* Installation snapshots current readiness. */
    return h->fd;
}
int lem_socket_discard(struct lem_socket_transfer *token)
{
    int fd = lem_socket_acquire(token);
    return fd < 0 ? -1 : lem_close(fd);
}

int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    (void)program;
    if (argc != 2 || !argv || !argv[0] || strcmp(argv[0], "--config") ||
        !argv[1] || !argv[1][0]) return fail(EINVAL);
    if (config) return fail(EALREADY);
    config = strdup(argv[1]);
    return config ? 0 : fail(errno);
}
static int runtime_membership_init(void)
{
    runtime_member = true;
    return 0;
}
int stack_exec_backend_tls_attach(void) { return runtime_membership_init(); }
void stack_exec_backend_tls_detach(void) { runtime_member = false; }
int stack_exec_backend_run(void (*main_fn)(void *), void *arg)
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
int stack_exec_backend_thread_init(const struct stack_worker_config *init)
{
    if (!init || init->index > INT_MAX) return -EINVAL;
    if (!stack_exec_backend_in_runtime()) return -EPERM;
    /* The sole runtime task-local slot is reserved for this provider. */
    if (get_uthread_specific()) return -EBUSY;
    int error;
    struct worker_context *w = worker_alloc(sizeof(*w), &error);
    if (!w) return -error;
    w->free_slot = -1;
    poll_init(&w->waiter);
    poll_trigger_init(&w->wake);
    poll_arm(&w->waiter, &w->wake, 0);
    set_uthread_specific((uintptr_t)w);
#ifdef STACKBENCH_USEFUL_CPU
    atomic_fetch_add(&useful_workers, 1);
#endif
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    if (worker()) return -1;
    struct worker_context *w = context();
#ifdef STACKBENCH_USEFUL_CPU
    if (atomic_fetch_sub(&useful_workers, 1) == 1) useful_cpu_report();
#endif
    /* Invalidate any surviving bases before releasing their owner. A later
     * libevent dealloc is harmless; dispatch/add on them fails explicitly. */
    while (w->bases) lem_backend_dealloc(w->bases->base);
    while (w->handles)
        if (lem_close(w->handles->fd)) return -1;
    poll_disarm(&w->wake);
    set_uthread_specific(0);
    worker_free(w->slots);
    worker_free(w);
    return 0;
}
int stack_exec_backend_errno(void) { return lem_errno(); }
int lem_listen_postprocess(int fd)
{
    struct handle *h = lookup(fd);
    return !h ? -1 : h->q ? 0 : fail(EINVAL);
}
int stack_exec_backend_listen(int fd, int eventfd,
                              const struct stack_worker_config *init)
{
    (void)init;
    if (eventfd != -1) return fail(EINVAL);
    return lem_listen_postprocess(fd);
}
int lem_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    struct handle *h = allocate();
    return h ? h->fd : -1;
}
int lem_close(int fd)
{
    struct handle *h = lookup(fd);
    if (!h) return -1;
    callbacks(h, false);
    /* Callback removal joins under the TCP lock. Native close may park. */
    if (h->c) {
        if (h->abort_on_close) tcp_abort(h->c);
        tcp_close(h->c);
    }
    if (h->q) tcp_qclose(h->q);
    if (h->token) tcp_release_port(h->token);
    changed_take(context()); /* <h> may be on the list, never again after this */
    while (h->interests) forget(&h->interests);
    detach(h);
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
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    struct handle *h = socket_handle(fd);
    struct netaddr local;
    if (!h) return -1;
    if (h->token || h->c || h->q) return fail(EINVAL);
    if (address_in(addr, len, &local)) return -1;
    int ret = tcp_reserve_port(&local, h->reuseport, &h->token);
    if (ret) return result(ret);
    h->local = get_netaddr(h->token);
    return 0;
}
int lem_listen(int fd, int backlog)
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
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    if (!h->q) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    /* Allocate before accepting: allocation failure cannot strand a TCP conn. */
    struct handle *c = allocate();
    if (!c) return -1;
    int ret = tcp_accept(h->q, &c->c);
    if (ret) { c->c = NULL; lem_close(c->fd); return result(ret); }
    c->abort_on_close = h->abort_on_close;
    tcp_set_nonblocking(c->c, true);
    callbacks(c, true);
    if (addr) address_out(tcp_remote_addr(c->c), addr, len);
    return c->fd;
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = socket_handle(fd);
    if (!h) return -1;
    return address_out(h->c ? tcp_local_addr(h->c) :
                       h->q ? tcpq_local_addr(h->q) : h->local, addr, len);
}
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    int ret = accepted_status(h);
    if (ret) return result(ret);
    return address_out(tcp_remote_addr(h->c), addr, len);
}
int lem_fcntl(int fd, int cmd, ...)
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
int lem_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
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
    case SO_ERROR: v = h->c ? -accepted_status(h) : 0; break;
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
int lem_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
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
    return result(write ? tcp_writev2(h->c, iov, (int)count, true) :
                  tcp_readv2(h->c, iov, (int)count, !!(flags & MSG_PEEK), true));
}
ssize_t lem_read(int fd, void *buf, size_t len)
{
    struct iovec iov = {buf, len};
    return vector_io(fd, &iov, 1, 0, false);
}
ssize_t lem_write(int fd, const void *buf, size_t len)
{
    struct iovec iov = {(void *)buf, len};
    return vector_io(fd, &iov, 1, 0, true);
}
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *addrlen)
{
    struct handle *h = connection(fd);
    if (!h) return -1;
    if (addr && !addrlen) return fail(EFAULT);
    struct iovec iov = {buf, len};
    ssize_t ret = vector_io(fd, &iov, 1, flags, false);
    if (ret >= 0 && addr) address_out(tcp_remote_addr(h->c), addr, addrlen);
    return ret;
}
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!connection(fd)) return -1;
    if (!msg) return fail(EFAULT);
    if (msg->msg_name || msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    return vector_io(fd, msg->msg_iov, msg->msg_iovlen, flags, true);
}

static struct native_base *owned_base(struct event_base *base)
{
    struct native_base *b = base ? base->evbase : NULL;
    if (!b || !context() || b->owner != context()) {
        fail(EPERM);
        return NULL;
    }
    return b;
}
void *lem_backend_init(struct event_base *base)
{
    if (worker()) return NULL;
    struct native_base *b = worker_alloc(sizeof(*b), NULL);
    if (!b) return NULL;
    b->base = base;
    b->owner = context();
    list_head_init(&b->ready);
    b->next = b->owner->bases;
    b->owner->bases = b;
    return b;
}
int lem_backend_add(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo)
{
    (void)old; (void)fdinfo;
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    /* Raw callbacks report levels, not a lossless edge history. */
    if (events & ~(EV_READ | EV_WRITE | EV_CLOSED)) return fail(EOPNOTSUPP);
    struct handle *h = lookup(fd);
    if (!h) return -1;
    struct interest **p = interest(h, b);
    if (!*p) {
        *p = worker_alloc(sizeof(**p), NULL);
        if (!*p) return -1;
        (*p)->socket = h;
        (*p)->base = b;
    }
    (*p)->events |= events;
    ready_append(*p); /* what it asks for may hold already */
    return 0;
}
int lem_backend_del(struct event_base *base, evutil_socket_t fd,
                    short old, short events, void *fdinfo)
{
    (void)old; (void)fdinfo;
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    struct handle *h = fd >= 0 && fd < b->owner->slot_count ? b->owner->slots[fd].handle : NULL;
    struct interest **p = h ? interest(h, b) : NULL;
    /* Close already removed this base's interest. */
    if (!p || !*p) return 0;
    (*p)->events &= ~events;
    if (!(*p)->events) forget(p);
    return 0;
}
static void timeout_wake(unsigned long arg)
{
    struct worker_context *w = (void *)arg;
    poll_trigger(&w->waiter, &w->wake);
}
static int activate(struct native_base *b)
{
    int active = 0;
    struct interest *i, *next;
    changed_take(b->owner);
    /* Those still ready stay on the list; all are activated, none can starve. */
    list_for_each_safe(&b->ready, i, next, ready_link) {
        unsigned mask = atomic_load_explicit(&i->socket->ready, memory_order_acquire);
        short events = 0;
        /* EOF remains readable even after draining clears native POLLIN. */
        if (mask & (POLLIN | POLLRDHUP)) events |= EV_READ;
        if (mask & POLLOUT) events |= EV_WRITE;
        if (mask & POLLRDHUP) events |= EV_CLOSED;
        /* TCP failure publishes HUP under its lock. Like native libevent
         * backends, deliver errors/close to every requested I/O direction. */
        if (mask & (POLLERR | POLLHUP)) events |= EV_READ | EV_WRITE | EV_CLOSED;
        events &= i->events;
        if (events) {
            evmap_io_active_(b->base, i->socket->fd, events);
            active = 1;
        } else ready_remove(i);
    }
    return active;
}
int lem_backend_dispatch(struct event_base *base, struct timeval *timeout)
{
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    if (timeout && (timeout->tv_sec < 0 || timeout->tv_usec < 0 ||
                    timeout->tv_usec >= 1000000)) return fail(EINVAL);
    uint64_t deadline = 0;
    if (timeout) {
        uint64_t now = microtime();
        if ((uint64_t)timeout->tv_sec >
            (UINT64_MAX - now - (uint64_t)timeout->tv_usec) / 1000000)
            return fail(EINVAL);
        deadline = now + (uint64_t)timeout->tv_sec * 1000000 + timeout->tv_usec;
    }
    struct worker_context *w = b->owner;
    /* Even permanently writable sockets must let native networking run. */
    EVBASE_RELEASE_LOCK(base, th_base_lock);
    receive(w);
    EVBASE_ACQUIRE_LOCK(base, th_base_lock);
    for (;;) {
        int active = activate(b);
        if (active || (timeout && microtime() >= deadline)) {
#ifdef STACKBENCH_USEFUL_CPU
            useful_cpu_poll_done(active);
#endif
            return 0;
        }
        struct timer_entry timer;
        EVBASE_RELEASE_LOCK(base, th_base_lock);
        if (timeout) {
            timer_init(&timer, timeout_wake, (unsigned long)w);
            timer_start(&timer, deadline);
        }
        /* The worker wake is always armed: a callback racing the readiness
         * snapshot stays queued, so park cannot lose a readiness transition. */
        poll_wait(&w->waiter);
        if (timeout) timer_cancel(&timer); /* Join expiry before stack unwinds. */
        EVBASE_ACQUIRE_LOCK(base, th_base_lock);
    }
}
void lem_backend_dealloc(struct event_base *base)
{
    if (!base || !base->evbase) return;
    struct native_base *b = owned_base(base);
    if (!b) return;
    struct native_base **p = &b->owner->bases;
    while (*p != b) p = &(*p)->next;
    *p = b->next;
    for (struct handle *h = b->owner->handles; h; h = h->next) {
        struct interest **i = interest(h, b);
        if (*i) forget(i);
    }
    /* Callbacks reference only stable socket handles and their worker waiter,
     * never a base. Socket close/transfer joins callbacks before freeing it. */
    base->evbase = NULL;
    worker_free(b);
}
int lem_backend_listener(struct event_base *base, int fd,
                         struct stack_worker *worker)
{
    if (!owned_base(base)) return -lem_errno();
    return stack_worker_listen_epoll(worker, fd, -1);
}
#endif
