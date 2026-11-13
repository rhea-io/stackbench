/* Caladan defines _GNU_SOURCE on the command line. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tfs_owner.h"
#include "controller.h"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2 &&
               ATOMIC_LLONG_LOCK_FREE == 2, "owner queues require lock-free atomics");
_Static_assert(sizeof(_Atomic int) == sizeof(int), "Linux futex word size");

#define EVENT_BATCH 256
#define ACCEPT_BATCH 64
#define GENERATION_MASK 0x7fffffffu
#define LISTENER_TOKEN (UINT64_C(1) << 63)

/* Only ordinary threads sleep. Owners wake them with a control-plane syscall,
 * never through socket-mux or a Linux descriptor. */
static void futex_wake(_Atomic int *word, int count)
{
    syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
}
static void futex_wait(_Atomic int *word, int value, const struct timespec *timeout)
{
    syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, value, timeout, NULL, 0);
}
static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int error(void) { int e = mux_errno(); return -(e > 0 ? e : EIO); }

enum operation { OP_READ = 1, OP_WRITE, OP_CONNECT, OP_SHUTDOWN, OP_CLOSE,
                 OP_BIND, OP_UNBIND, OP_START, OP_STOP_LISTENER, OP_CANCEL };
/* A command travels an owner queue, then (as its completion) the net's
 * completion queue. Accept and listener-shutdown records are embedded. */
struct cmd {
    struct cmd *next;
    unsigned char op, type;
    struct tfs_conn *conn;
    struct tfs_listener *listener;
    void *cookie;
    int64_t result;
};
struct read_cmd { struct cmd base; void *buffer; size_t length; };
struct write_cmd {
    struct cmd base;
    uint64_t total;
    size_t offset;    /* into iov[index]; sent bytes are never resent */
    int index, count;
    struct iovec iov[];
};
struct connect_cmd {
    struct cmd base;
    struct connect_cmd *next_pending;
    struct tfs_conn *slot;
    uint64_t id;
    int64_t deadline;
    struct sockaddr_storage address;
    socklen_t length;
};
/* Waited for by its ordinary caller; lives on the caller's stack. */
struct sync_cmd {
    struct cmd base;
    _Atomic int done;
    const struct sockaddr *address;
    socklen_t length;
    unsigned slot;
    int port;
    uint64_t id;
};

enum conn_state { CONN_FREE, CONN_CONNECTING, CONN_OPEN, CONN_CLOSED };
struct owner;
struct tfs_conn {
    struct owner *owner;
    /* Owner only. */
    int fd, state, registered, shut;
    unsigned events;
    uint32_t generation;
    struct read_cmd *read;
    struct write_cmd *write;
    struct connect_cmd *connect;
    /* Shared. A slot is reused once its last reference (the application's,
     * one per submitted operation until its completion is dequeued) drops. */
    _Atomic int in_use, refs, reading, writing, shut_requested;
    struct cmd accept_node, shutdown_node, close_node;
    struct sockaddr_storage local, peer;
    socklen_t local_length, peer_length;
};
struct lsock {
    struct tfs_listener *listener;
    int fd, used, polling;
    uint32_t generation;
};
struct owner {
    _Alignas(64) _Atomic(struct cmd *) commands;
    _Alignas(64) struct tfs_net *net;
    struct stack_worker *worker;
    unsigned index, capacity, cursor, lsock_count;
    int epoll, failed;
    struct tfs_conn *conns;
    struct lsock *lsocks;
    struct connect_cmd *connecting;
    EPOLL_EVENT_TYPE *events;
    _Atomic int stop, startup;
    /* Written by the owner only, read anywhere. */
    _Atomic uint64_t accepted, connected, received_bytes, sent_bytes;
};
enum listener_state { LISTENER_NEW, LISTENER_STARTED, LISTENER_SHUT };
struct tfs_listener {
    struct tfs_net *net;
    void *cookie;
    pthread_mutex_t lock;
    int state, binds;
    _Atomic unsigned pending;
    struct tfs_listener *prev, *next;
    struct cmd done;
    struct cmd stop[];  /* one per owner */
};
struct tfs_net {
    _Alignas(64) _Atomic(struct cmd *) completions;
    _Alignas(64) _Atomic int sequence;
    _Atomic int sleepers, ready_more, released, inside;
    pthread_mutex_t consume_lock;
    struct cmd *ready;  /* dequeue order, under consume_lock */
    _Alignas(64) struct tfs_net_config config;
    char *stats_path;
    struct owner *owners;
    struct stack_worker_group *group;
    _Atomic uint64_t next_connect;
    pthread_mutex_t lock;
    struct tfs_listener *listeners;
    pthread_t stats_thread;
    int stats_running, stats_warned;
    _Atomic int stats_stop;
    struct tfs_net *next_live;
};

static void add_stat(_Atomic uint64_t *counter, uint64_t amount)
{
    atomic_store_explicit(counter, atomic_load_explicit(counter, memory_order_relaxed) + amount,
                          memory_order_relaxed);
}
/* Waiters raise sleepers before their last emptiness check; publishers bump
 * sequence after publishing, so a sleeper either sees the work or is woken. */
static void poke(struct tfs_net *n)
{
    atomic_fetch_add(&n->sequence, 1);
    if (atomic_load(&n->sleepers)) futex_wake(&n->sequence, 1);
}
static void complete(struct tfs_net *n, struct cmd *c, int type, int64_t result)
{
    c->type = (unsigned char)type;
    c->result = result;
    struct cmd *head = atomic_load_explicit(&n->completions, memory_order_relaxed);
    do { c->next = head; }
    while (!atomic_compare_exchange_weak_explicit(&n->completions, &head, c,
               memory_order_seq_cst, memory_order_relaxed));
    poke(n);
}
static void submit(struct owner *o, struct cmd *c)
{
    struct cmd *head = atomic_load_explicit(&o->commands, memory_order_relaxed);
    do { c->next = head; }
    while (!atomic_compare_exchange_weak_explicit(&o->commands, &head, c,
               memory_order_release, memory_order_relaxed));
}
static void finish_sync(struct sync_cmd *s, int64_t result)
{
    s->base.result = result;
    atomic_store_explicit(&s->done, 1, memory_order_release);
    futex_wake(&s->done, 1);
}
static int64_t call(struct owner *o, struct sync_cmd *s)
{
    atomic_init(&s->done, 0);
    submit(o, &s->base);
    while (!atomic_load_explicit(&s->done, memory_order_acquire)) futex_wait(&s->done, 0, NULL);
    return s->base.result;
}

static uint64_t conn_token(const struct tfs_conn *c)
{
    return (uint64_t)c->generation << 32 | (uint32_t)(c - c->owner->conns + 1);
}
static void conn_unref(struct tfs_conn *c)
{
    if (atomic_fetch_sub_explicit(&c->refs, 1, memory_order_acq_rel) == 1)
        atomic_store_explicit(&c->in_use, 0, memory_order_release);
}
static struct tfs_conn *conn_alloc(struct owner *o)
{
    for (unsigned k = 0; k < o->capacity; ++k) {
        struct tfs_conn *c = &o->conns[o->cursor];
        if (++o->cursor == o->capacity) o->cursor = 0;
        if (atomic_load_explicit(&c->in_use, memory_order_acquire)) continue;
        atomic_store_explicit(&c->in_use, 1, memory_order_relaxed);
        c->generation = (c->generation + 1) & GENERATION_MASK;
        if (!c->generation) c->generation = 1;
        c->fd = -1;
        c->state = CONN_FREE;
        c->registered = c->shut = 0;
        c->events = 0;
        c->read = NULL;
        c->write = NULL;
        c->connect = NULL;
        c->local_length = c->peer_length = 0;
        atomic_store_explicit(&c->refs, 0, memory_order_relaxed);
        atomic_store_explicit(&c->reading, 0, memory_order_relaxed);
        atomic_store_explicit(&c->writing, 0, memory_order_relaxed);
        atomic_store_explicit(&c->shut_requested, 0, memory_order_relaxed);
        return c;
    }
    return NULL;
}
/* For slots never handed to the application. */
static void conn_release_slot(struct tfs_conn *c)
{
    c->state = CONN_FREE;
    c->fd = -1;
    atomic_store_explicit(&c->in_use, 0, memory_order_release);
}
static void set_nodelay(struct tfs_conn *c, int family)
{
    int one = 1;
    if (family == AF_INET || family == AF_INET6)
        mux_setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}
static unsigned wanted(const struct tfs_conn *c)
{
    return (c->read ? EPOLLIN : 0u) | (c->write ? EPOLLOUT : 0u);
}
static void unregister(struct owner *o, struct tfs_conn *c)
{
    if (c->registered) mux_epoll_ctl(o->epoll, EPOLL_CTL_DEL, c->fd, NULL);
    c->registered = 0;
    c->events = 0;
}
static int set_events(struct owner *o, struct tfs_conn *c, unsigned events)
{
    EPOLL_EVENT_TYPE ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.u64 = conn_token(c);
    if (mux_epoll_ctl(o->epoll, c->registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, c->fd, &ev) < 0)
        return error();
    c->registered = 1;
    c->events = events;
    return 0;
}

static void finish_read(struct owner *o, struct tfs_conn *c, int64_t result)
{
    struct read_cmd *r = c->read;
    c->read = NULL;
    atomic_store_explicit(&c->reading, 0, memory_order_release);
    complete(o->net, &r->base, TFS_READ, result);
}
static void finish_write(struct owner *o, struct tfs_conn *c, int64_t result)
{
    struct write_cmd *w = c->write;
    c->write = NULL;
    atomic_store_explicit(&c->writing, 0, memory_order_release);
    complete(o->net, &w->base, TFS_WRITE, result);
}
static void cancel_io(struct owner *o, struct tfs_conn *c, int result)
{
    if (c->read) finish_read(o, c, result);
    if (c->write) finish_write(o, c, result);
}
static void read_progress(struct owner *o, struct tfs_conn *c)
{
    struct read_cmd *r = c->read;
    for (;;) {
        ssize_t got = mux_recv(c->fd, r->buffer, r->length, 0);
        if (got >= 0) {
            add_stat(&o->received_bytes, (uint64_t)got);
            finish_read(o, c, got);
            return;
        }
        int e = error();
        if (e == -EINTR) continue;
        if (e != -EAGAIN && e != -EWOULDBLOCK) finish_read(o, c, e);
        return;
    }
}
static void write_progress(struct owner *o, struct tfs_conn *c)
{
    struct write_cmd *w = c->write;
    while (w->index < w->count) {
        const struct iovec *v = &w->iov[w->index];
        ssize_t sent = mux_send(c->fd, (const char *)v->iov_base + w->offset,
                                v->iov_len - w->offset, MSG_NOSIGNAL);
        if (sent <= 0) {
            int e = sent ? error() : -EAGAIN;
            if (e == -EINTR) continue;
            if (e != -EAGAIN && e != -EWOULDBLOCK) finish_write(o, c, e);
            return;
        }
        add_stat(&o->sent_bytes, (uint64_t)sent);
        w->offset += (size_t)sent;
        if (w->offset == v->iov_len) { ++w->index; w->offset = 0; }
    }
    finish_write(o, c, (int64_t)w->total);
}
/* Arm missing interest only; unwanted interest is dropped lazily when it fires. */
static void arm(struct owner *o, struct tfs_conn *c)
{
    unsigned want = wanted(c);
    if (c->state != CONN_OPEN || !want || (c->registered && !(want & ~c->events))) return;
    int rc = set_events(o, c, want);
    if (rc) cancel_io(o, c, rc);
}
static void close_conn(struct owner *o, struct tfs_conn *c, int result)
{
    if (c->state != CONN_OPEN) return;
    cancel_io(o, c, result);
    unregister(o, c);
    mux_close(c->fd);
    c->fd = -1;
    c->state = CONN_CLOSED;
}

static void connecting_remove(struct owner *o, struct connect_cmd *k)
{
    for (struct connect_cmd **p = &o->connecting; *p; p = &(*p)->next_pending)
        if (*p == k) { *p = k->next_pending; return; }
}
/* Closes the socket of a connect that has not been handed out. */
static struct connect_cmd *connect_abandon(struct owner *o, struct tfs_conn *c)
{
    struct connect_cmd *k = c->connect;
    connecting_remove(o, k);
    unregister(o, c);
    mux_close(c->fd);
    c->connect = NULL;
    conn_release_slot(c);
    return k;
}
static void connect_fail(struct owner *o, struct tfs_conn *c, int result)
{
    struct connect_cmd *k = connect_abandon(o, c);
    complete(o->net, &k->base, TFS_CONNECT, result);
}
static void connect_done(struct owner *o, struct tfs_conn *c)
{
    struct connect_cmd *k = c->connect;
    connecting_remove(o, k);
    c->connect = NULL;
    c->state = CONN_OPEN;
    c->local_length = sizeof(c->local);
    if (mux_getsockname(c->fd, (struct sockaddr *)&c->local, &c->local_length) < 0)
        c->local_length = 0;
    memcpy(&c->peer, &k->address, k->length);
    c->peer_length = k->length;
    set_nodelay(c, k->address.ss_family);
    atomic_store_explicit(&c->refs, 1, memory_order_relaxed);
    add_stat(&o->connected, 1);
    k->base.conn = c;
    complete(o->net, &k->base, TFS_CONNECT, 0);
}
static void connect_ready(struct owner *o, struct tfs_conn *c)
{
    int err = 0;
    socklen_t length = sizeof(err);
    if (mux_getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &length) < 0) err = -error();
    if (err) connect_fail(o, c, -err);
    else connect_done(o, c);
}
static void start_connect(struct owner *o, struct connect_cmd *k)
{
    struct tfs_conn *c = o->failed ? NULL : conn_alloc(o);
    if (!c) { complete(o->net, &k->base, TFS_CONNECT, o->failed ? o->failed : -EMFILE); return; }
    int fd = mux_socket(k->address.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        int rc = error();
        conn_release_slot(c);
        complete(o->net, &k->base, TFS_CONNECT, rc);
        return;
    }
    c->fd = fd;
    c->state = CONN_CONNECTING;
    c->connect = k;
    k->slot = c;
    k->next_pending = o->connecting;
    o->connecting = k;
    if (mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) { connect_fail(o, c, error()); return; }
    if (!mux_connect(fd, (const struct sockaddr *)&k->address, k->length)) { connect_done(o, c); return; }
    int rc = error();
    if (rc != -EINPROGRESS && rc != -EINTR && rc != -EAGAIN) { connect_fail(o, c, rc); return; }
    rc = set_events(o, c, EPOLLOUT);
    if (rc) connect_fail(o, c, rc);
}
static int cancel_connect(struct owner *o, uint64_t id)
{
    for (struct connect_cmd *k = o->connecting; k; k = k->next_pending)
        if (k->id == id) {
            free(connect_abandon(o, k->slot));
            return 1;
        }
    return 0;
}
static void expire_connects(struct owner *o)
{
    int64_t now = now_ms();
    for (struct connect_cmd *k = o->connecting, *next; k; k = next) {
        next = k->next_pending;
        if (k->deadline >= 0 && now >= k->deadline) connect_fail(o, k->slot, -ETIMEDOUT);
    }
}

static void conn_event(struct owner *o, struct tfs_conn *c, unsigned events)
{
    if (c->state == CONN_CONNECTING) {
        if (events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) connect_ready(o, c);
        return;
    }
    if (c->read && (events & (EPOLLIN | EPOLLERR | EPOLLHUP))) read_progress(o, c);
    if (c->write && (events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) write_progress(o, c);
    unsigned want = wanted(c);
    if (!(events & ~want)) return;
    /* Interest that fired without a pending operation, or a persistent
     * error/hangup: narrow it so level-triggered events stop repeating. */
    if (!want) { unregister(o, c); return; }
    int rc = set_events(o, c, want);
    if (rc) cancel_io(o, c, rc);
}

static uint64_t lsock_token(const struct owner *o, unsigned i)
{
    return LISTENER_TOKEN | (uint64_t)o->lsocks[i].generation << 32 | (i + 1);
}
static void lsock_close(struct owner *o, unsigned i)
{
    struct lsock *ls = &o->lsocks[i];
    if (!ls->used) return;
    if (ls->polling) mux_epoll_ctl(o->epoll, EPOLL_CTL_DEL, ls->fd, NULL);
    mux_close(ls->fd);
    ls->used = ls->polling = 0;
    ls->listener = NULL;
}
static int lsock_alloc(struct owner *o)
{
    for (unsigned i = 0; i < o->lsock_count; ++i) if (!o->lsocks[i].used) return (int)i;
    if (o->lsock_count >= INT_MAX / 2) return -ENOMEM;
    unsigned count = o->lsock_count ? o->lsock_count * 2 : 4;
    struct lsock *grown = realloc(o->lsocks, count * sizeof(*grown));
    if (!grown) return -ENOMEM;
    memset(grown + o->lsock_count, 0, (count - o->lsock_count) * sizeof(*grown));
    o->lsocks = grown;
    int i = (int)o->lsock_count;
    o->lsock_count = count;
    return i;
}
static int address_port(const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET) return ntohs(((const struct sockaddr_in *)a)->sin_port);
    return ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
}
static void set_address_port(struct sockaddr_storage *a, int port)
{
    if (a->ss_family == AF_INET) ((struct sockaddr_in *)a)->sin_port = htons((uint16_t)port);
    else ((struct sockaddr_in6 *)a)->sin6_port = htons((uint16_t)port);
}
static int bind_socket(struct owner *o, struct sync_cmd *s)
{
    if (o->failed) return o->failed;
    int i = lsock_alloc(o);
    if (i < 0) return i;
    int fd = mux_socket(s->address->sa_family, SOCK_STREAM, 0);
    if (fd < 0) return error();
    int one = 1, rc = 0;
    struct sockaddr_storage bound;
    socklen_t length = sizeof(bound);
    mux_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (o->net->config.owners > 1 &&
        mux_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) rc = error();
    if (!rc && mux_bind(fd, s->address, s->length) < 0) rc = error();
    if (!rc && mux_listen(fd, o->net->config.backlog) < 0) rc = error();
    if (!rc && mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) rc = error();
    if (!rc) rc = stack_worker_listen_epoll(o->worker, fd, o->epoll);
    if (!rc && mux_getsockname(fd, (struct sockaddr *)&bound, &length) < 0) rc = error();
    if (rc) { mux_close(fd); return rc < 0 ? rc : -EIO; }
    struct lsock *ls = &o->lsocks[i];
    ls->listener = s->base.listener;
    ls->fd = fd;
    ls->used = 1;
    ls->polling = 0;
    ls->generation = (ls->generation + 1) & GENERATION_MASK;
    s->slot = (unsigned)i;
    s->port = address_port(&bound);
    return 0;
}
static int start_listening(struct owner *o, struct tfs_listener *l)
{
    if (o->failed) return o->failed;
    for (unsigned i = 0; i < o->lsock_count; ++i) {
        struct lsock *ls = &o->lsocks[i];
        if (!ls->used || ls->listener != l || ls->polling) continue;
        EPOLL_EVENT_TYPE ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = lsock_token(o, i);
        if (mux_epoll_ctl(o->epoll, EPOLL_CTL_ADD, ls->fd, &ev) < 0) return error();
        ls->polling = 1;
    }
    return 0;
}
static void stop_listening(struct owner *o, struct tfs_listener *l)
{
    for (unsigned i = 0; i < o->lsock_count; ++i)
        if (o->lsocks[i].used && o->lsocks[i].listener == l) lsock_close(o, i);
    /* Every ACCEPT of this owner was pushed before; the last owner pushes the
     * shutdown completion after all of them. l may be freed right after. */
    if (atomic_fetch_sub_explicit(&l->pending, 1, memory_order_acq_rel) == 1)
        complete(o->net, &l->done, TFS_LISTENER_SHUTDOWN, 0);
}
static void accept_ready(struct owner *o, unsigned i)
{
    /* Bounded so that connection floods cannot starve commands. */
    for (unsigned batch = 0; batch < ACCEPT_BATCH; ++batch) {
        struct tfs_conn *c = conn_alloc(o);
        if (!c) return;
        const struct lsock *ls = &o->lsocks[i];
        c->peer_length = sizeof(c->peer);
        int fd = mux_accept(ls->fd, (struct sockaddr *)&c->peer, &c->peer_length);
        if (fd < 0) { conn_release_slot(c); return; }
        c->fd = fd;
        c->local_length = sizeof(c->local);
        if (mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
            mux_getsockname(fd, (struct sockaddr *)&c->local, &c->local_length) < 0) {
            mux_close(fd);
            conn_release_slot(c);
            continue;
        }
        set_nodelay(c, c->local.ss_family);
        c->state = CONN_OPEN;
        atomic_store_explicit(&c->refs, 1, memory_order_relaxed);
        add_stat(&o->accepted, 1);
        c->accept_node.conn = c;
        c->accept_node.listener = ls->listener;
        c->accept_node.cookie = ls->listener->cookie;
        complete(o->net, &c->accept_node, TFS_ACCEPT, 0);
    }
}

static void execute(struct owner *o, struct cmd *cmd)
{
    struct tfs_conn *c = cmd->conn;
    struct sync_cmd *s = (struct sync_cmd *)cmd;
    switch (cmd->op) {
    case OP_READ:
    case OP_WRITE: {
        int rc = o->failed ? o->failed : c->state != CONN_OPEN ? -EBADF : c->shut ? -ESHUTDOWN : 0;
        if (cmd->op == OP_READ) {
            c->read = (struct read_cmd *)cmd;
            if (rc) finish_read(o, c, rc);
            else read_progress(o, c);
        } else {
            c->write = (struct write_cmd *)cmd;
            if (rc) finish_write(o, c, rc);
            else write_progress(o, c);
        }
        arm(o, c);
        break;
    }
    case OP_CONNECT:
        start_connect(o, (struct connect_cmd *)cmd);
        break;
    case OP_SHUTDOWN:
        if (c->state == CONN_OPEN && !c->shut) {
            c->shut = 1;
            mux_shutdown(c->fd, SHUT_RDWR);
            cancel_io(o, c, -ECANCELED);
        }
        conn_unref(c);
        break;
    case OP_CLOSE:
        close_conn(o, c, -ECANCELED);
        conn_unref(c);
        break;
    case OP_BIND:
        finish_sync(s, bind_socket(o, s));
        break;
    case OP_UNBIND:
        if (s->slot < o->lsock_count && o->lsocks[s->slot].listener == cmd->listener)
            lsock_close(o, s->slot);
        finish_sync(s, 0);
        break;
    case OP_START:
        finish_sync(s, start_listening(o, cmd->listener));
        break;
    case OP_STOP_LISTENER:
        stop_listening(o, cmd->listener);
        break;
    case OP_CANCEL:
        finish_sync(s, cancel_connect(o, s->id));
        break;
    }
}
static void drain(struct owner *o)
{
    struct cmd *c = atomic_exchange_explicit(&o->commands, NULL, memory_order_acquire), *list = NULL;
    while (c) { struct cmd *next = c->next; c->next = list; list = c; c = next; }
    while (list) { struct cmd *next = list->next; execute(o, list); list = next; }
}
static void dispatch(struct owner *o, const EPOLL_EVENT_TYPE *ev)
{
    uint64_t id = ev->data.u64;
    uint32_t index = (uint32_t)id, generation = (uint32_t)(id >> 32) & GENERATION_MASK;
    if (!index) return;
    if (id & LISTENER_TOKEN) {
        if (index > o->lsock_count) return;
        const struct lsock *ls = &o->lsocks[index - 1];
        if (ls->used && ls->polling && ls->generation == generation) accept_ready(o, index - 1);
    } else if (index <= o->capacity) {
        struct tfs_conn *c = &o->conns[index - 1];
        if ((c->state == CONN_OPEN || c->state == CONN_CONNECTING) && c->generation == generation)
            conn_event(o, c, ev->events);
    }
}
/* A failed poller keeps executing commands, failing I/O, until it is joined. */
static void fail_owner(struct owner *o, int rc)
{
    o->failed = rc;
    for (unsigned i = 0; i < o->capacity; ++i) {
        struct tfs_conn *c = &o->conns[i];
        if (c->state == CONN_CONNECTING) connect_fail(o, c, rc);
        else if (c->state == CONN_OPEN) cancel_io(o, c, rc);
    }
}
static void close_all(struct owner *o)
{
    for (unsigned i = 0; i < o->lsock_count; ++i) lsock_close(o, i);
    for (unsigned i = 0; i < o->capacity; ++i) {
        struct tfs_conn *c = &o->conns[i];
        if (c->state == CONN_CONNECTING) connect_fail(o, c, -ECANCELED);
        else close_conn(o, c, -ECANCELED);
    }
}
static void run_owner(struct stack_worker *worker, void *arg)
{
    struct owner *o = arg;
    o->worker = worker;
    /* Busy-poll owners keep advancing native I/O; others keep their
     * scheduling point (including cooperative yields). */
    const int yield_after_poll = !(stack_worker_capabilities() & STACK_WORKER_BUSY_POLL);
    const int wait_ms = o->net->config.wait_ms;
    int rc = 0;
#if !defined(USE_CALADAN)
    /* A native thread of its own (Caladan's owners are uthreads): named
     * tfs_owner_<index>, so that its CPUs can be told from /proc. */
    char name[16];
    snprintf(name, sizeof(name), "tfs_owner_%u", o->index);
    rc = -pthread_setname_np(pthread_self(), name);
#endif
    o->epoll = rc ? -1 : mux_epoll_create((int)o->capacity + 1);
    if (!rc && o->epoll < 0) rc = error();
    atomic_store_explicit(&o->startup, rc ? rc : 1, memory_order_release);
    stack_worker_ready(worker);
    if (rc) o->failed = rc;
    while (!atomic_load_explicit(&o->stop, memory_order_acquire)) {
        drain(o);
        if (o->failed) { stack_worker_yield(); continue; }
        if (o->connecting) expire_connects(o);
        int n = mux_epoll_wait(o->epoll, o->events, EVENT_BATCH, wait_ms);
        if (n < 0 && (rc = error()) != -EINTR) fail_owner(o, rc);
        for (int i = 0; i < n; ++i) dispatch(o, &o->events[i]);
        if (yield_after_poll) stack_worker_yield();
    }
    drain(o);
    close_all(o);
    if (o->epoll >= 0) mux_close(o->epoll);
}

static int write_stats(struct tfs_net *n)
{
    size_t length = strlen(n->stats_path);
    char *temporary = malloc(length + 8);
    if (!temporary) return -ENOMEM;
    memcpy(temporary, n->stats_path, length);
    memcpy(temporary + length, ".XXXXXX", 8);
    int rc = 0, fd = mkstemp(temporary);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) {
        rc = -errno;
        if (fd >= 0) { close(fd); unlink(temporary); }
        free(temporary);
        return rc;
    }
    fchmod(fd, 0644);
    fprintf(f, "{\"backend\": \"%s\", \"owners\": [", tfs_backend_name());
    for (unsigned i = 0; i < n->config.owners; ++i) {
        const struct owner *o = &n->owners[i];
        fprintf(f, "%s{\"accepted\": %" PRIu64 ", \"connected\": %" PRIu64
                ", \"received_bytes\": %" PRIu64 ", \"sent_bytes\": %" PRIu64 "}",
                i ? ", " : "",
                atomic_load_explicit(&o->accepted, memory_order_relaxed),
                atomic_load_explicit(&o->connected, memory_order_relaxed),
                atomic_load_explicit(&o->received_bytes, memory_order_relaxed),
                atomic_load_explicit(&o->sent_bytes, memory_order_relaxed));
    }
    fputs("]}\n", f);
    int failed = ferror(f);
    if (fclose(f)) failed = 1;
    /* Readers see the old or the new file, never a partial one. */
    if (failed || rename(temporary, n->stats_path)) {
        rc = errno ? -errno : -EIO;
        unlink(temporary);
    }
    free(temporary);
    if (rc && !n->stats_warned) {
        n->stats_warned = 1;
        fprintf(stderr, "tfs-owner: cannot write %s: %s\n", n->stats_path, strerror(-rc));
    }
    return rc;
}
static void *stats_main(void *arg)
{
    struct tfs_net *n = arg;
    while (!atomic_load(&n->stats_stop)) {
        write_stats(n);
        struct timespec period = { .tv_sec = 0, .tv_nsec = 500 * 1000000L };
        futex_wait(&n->stats_stop, 0, &period);
    }
    return NULL;
}

static void free_net(struct tfs_net *n)
{
    if (n->owners) for (unsigned i = 0; i < n->config.owners; ++i) {
        free(n->owners[i].conns);
        free(n->owners[i].events);
        free(n->owners[i].lsocks);
    }
    free(n->owners);
    pthread_mutex_destroy(&n->consume_lock);
    pthread_mutex_destroy(&n->lock);
    free(n->stats_path);
    free(n);
}
static void *zalloc_aligned(size_t size)
{
    void *p = NULL;
    if (posix_memalign(&p, 64, size)) return NULL;
    memset(p, 0, size);
    return p;
}
/* The nets created and not destroyed; the controller's only. */
static struct tfs_net *live;
static int create(struct tfs_net **out, const struct tfs_net_config *cfg)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if (!cfg || !cfg->owners || cfg->owners > TFS_MAX_OWNERS ||
        cfg->max_connections < cfg->owners || cfg->max_connections > TFS_MAX_CONNECTIONS ||
        cfg->backlog <= 0 || cfg->wait_ms < 0 || cfg->wait_ms > 1000 || cfg->cpu_base < -1 ||
        (cfg->stats_path && !*cfg->stats_path)) return -EINVAL;
    struct tfs_net *n = zalloc_aligned(sizeof(*n));
    if (!n) return -ENOMEM;
    n->config = *cfg;
    n->config.stats_path = NULL;
    pthread_mutex_init(&n->consume_lock, NULL);
    pthread_mutex_init(&n->lock, NULL);
    n->owners = zalloc_aligned(cfg->owners * sizeof(*n->owners));
    struct stack_worker_config *configs = calloc(cfg->owners, sizeof(*configs));
    int rc = -ENOMEM;
    if (!n->owners || !configs) goto fail;
    if (cfg->stats_path && !(n->stats_path = strdup(cfg->stats_path))) goto fail;
    unsigned caps = stack_worker_capabilities();
    for (unsigned i = 0; i < cfg->owners; ++i) {
        struct owner *o = &n->owners[i];
        o->net = n;
        o->index = i;
        o->epoll = -1;
        o->capacity = cfg->max_connections / cfg->owners + (i < cfg->max_connections % cfg->owners);
        o->conns = calloc(o->capacity, sizeof(*o->conns));
        o->events = calloc(EVENT_BATCH, sizeof(*o->events));
        if (!o->conns || !o->events) goto fail;
        for (unsigned j = 0; j < o->capacity; ++j) {
            struct tfs_conn *c = &o->conns[j];
            c->owner = o;
            c->fd = -1;
            c->shutdown_node = (struct cmd){ .op = OP_SHUTDOWN, .conn = c };
            c->close_node = (struct cmd){ .op = OP_CLOSE, .conn = c };
        }
        configs[i] = (struct stack_worker_config){ .index = i, .cpu = -1, .arg = o };
        /* Where owners otherwise share their kthread's block (Caladan), each
         * takes one of its own: libc's thread state (errno, malloc's caches)
         * is then the owner's alone, wherever the runtime moves it. */
        if (caps & STACK_WORKER_NATIVE_TLS_ON_REQUEST) configs[i].flags = STACK_WORKER_REQUIRE_NATIVE_TLS;
        if (cfg->cpu_base >= 0 && (caps & STACK_WORKER_THREAD_AFFINITY)) {
            if (i > (unsigned)(INT_MAX - cfg->cpu_base)) { rc = -EINVAL; goto fail; }
            configs[i].cpu = cfg->cpu_base + (int)i;
        }
    }
    rc = stack_workers_start(&n->group, cfg->owners, configs, run_owner);
    if (!rc) for (unsigned i = 0; i < cfg->owners; ++i) {
        int status = atomic_load_explicit(&n->owners[i].startup, memory_order_acquire);
        if (status != 1) { rc = status ? status : -EIO; break; }
    }
    if (!rc && n->stats_path) {
        rc = -pthread_create(&n->stats_thread, NULL, stats_main, n);
        n->stats_running = !rc;
    }
    if (rc) {
        for (unsigned i = 0; i < cfg->owners; ++i) atomic_store(&n->owners[i].stop, 1);
        if (n->group) stack_workers_join(n->group);
        goto fail;
    }
    free(configs);
    n->next_live = live;
    *out = live = n;
    return 0;
fail:
    free(configs);
    free_net(n);
    return rc;
}
struct create_call { struct tfs_net **out; const struct tfs_net_config *cfg; };
static int create_call(void *arg)
{
    struct create_call *c = arg;
    return create(c->out, c->cfg);
}
int tfs_net_create(struct tfs_net **out, const struct tfs_net_config *cfg)
{
    struct create_call c = { out, cfg };
    return tfs_controller_call(create_call, &c);
}
unsigned tfs_net_owners(const struct tfs_net *n) { return n ? n->config.owners : 0; }
int tfs_net_stats(const struct tfs_net *n, struct tfs_owner_stats *out, unsigned count)
{
    if (!n || (!out && count)) return -EINVAL;
    for (unsigned i = 0; i < count && i < n->config.owners; ++i) {
        const struct owner *o = &n->owners[i];
        out[i] = (struct tfs_owner_stats){
            .accepted = atomic_load_explicit(&o->accepted, memory_order_relaxed),
            .connected = atomic_load_explicit(&o->connected, memory_order_relaxed),
            .received_bytes = atomic_load_explicit(&o->received_bytes, memory_order_relaxed),
            .sent_bytes = atomic_load_explicit(&o->sent_bytes, memory_order_relaxed),
        };
    }
    return (int)n->config.owners;
}

static void listener_unlink(struct tfs_listener *l)
{
    struct tfs_net *n = l->net;
    pthread_mutex_lock(&n->lock);
    if (l->prev) l->prev->next = l->next;
    else n->listeners = l->next;
    if (l->next) l->next->prev = l->prev;
    pthread_mutex_unlock(&n->lock);
}
static void listener_free(struct tfs_listener *l)
{
    pthread_mutex_destroy(&l->lock);
    free(l);
}
static void deliver(struct cmd *c, struct tfs_completion *out)
{
    out->type = c->type;
    out->result = c->result;
    out->cookie = c->cookie;
    out->conn = c->conn;
    out->listener = c->listener;
    out->connect_id = 0;
    out->local_length = out->peer_length = 0;
    switch (c->type) {
    case TFS_ACCEPT:
    case TFS_CONNECT:
        if (c->type == TFS_CONNECT) out->connect_id = ((struct connect_cmd *)c)->id;
        if (c->conn) {
            memcpy(&out->local, &c->conn->local, c->conn->local_length);
            memcpy(&out->peer, &c->conn->peer, c->conn->peer_length);
            out->local_length = c->conn->local_length;
            out->peer_length = c->conn->peer_length;
        }
        if (c->type == TFS_CONNECT) free(c);
        break;
    case TFS_READ:
    case TFS_WRITE:
        conn_unref(c->conn);
        free(c);
        break;
    case TFS_LISTENER_SHUTDOWN:
        listener_unlink(c->listener);
        listener_free(c->listener);
        break;
    }
}
/* Takes the oldest completions; a batch is moved to dequeue order under the lock. */
static struct cmd *take(struct tfs_net *n, int max)
{
    struct cmd *taken = NULL, **tail = &taken;
    pthread_mutex_lock(&n->consume_lock);
    if (!n->ready) {
        struct cmd *c = atomic_exchange_explicit(&n->completions, NULL, memory_order_acquire);
        while (c) { struct cmd *next = c->next; c->next = n->ready; n->ready = c; c = next; }
    }
    for (int k = 0; k < max && n->ready; ++k) {
        *tail = n->ready;
        tail = &n->ready->next;
        n->ready = n->ready->next;
    }
    *tail = NULL;
    int more = n->ready != NULL;
    atomic_store(&n->ready_more, more);
    pthread_mutex_unlock(&n->consume_lock);
    if (taken && (more || atomic_load(&n->completions))) poke(n);
    return taken;
}
int tfs_net_wait(struct tfs_net *n, struct tfs_completion *out, int max, int timeout_ms)
{
    if (!n || !out || max <= 0) return -EINVAL;
    atomic_fetch_add(&n->inside, 1);
    int64_t deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms;
    int count = 0;
    for (;;) {
        int sequence = atomic_load(&n->sequence);
        for (struct cmd *c = take(n, max), *next; c; c = next) {
            next = c->next;
            deliver(c, &out[count++]);
        }
        if (count) break;
        if (atomic_load(&n->released)) { count = -ECANCELED; break; }
        int64_t left = deadline < 0 ? -1 : deadline - now_ms();
        if (deadline >= 0 && left <= 0) break;
        struct timespec ts = { .tv_sec = left / 1000, .tv_nsec = (left % 1000) * 1000000 };
        atomic_fetch_add(&n->sleepers, 1);
        if (!atomic_load(&n->completions) && !atomic_load(&n->ready_more) && !atomic_load(&n->released))
            futex_wait(&n->sequence, sequence, deadline < 0 ? NULL : &ts);
        atomic_fetch_sub(&n->sleepers, 1);
    }
    atomic_fetch_sub_explicit(&n->inside, 1, memory_order_release);
    return count;
}
void tfs_net_release_waiters(struct tfs_net *n)
{
    if (!n) return;
    atomic_store(&n->released, 1);
    atomic_fetch_add(&n->sequence, 1);
    futex_wake(&n->sequence, INT_MAX);
}
/* Releases waiters, stops the owners, which close every socket and end on
 * their own threads, joins them and the stats writer and writes the stats
 * file a last time. */
static int end_owners(struct tfs_net *n)
{
    tfs_net_release_waiters(n);
    for (unsigned i = 0; i < n->config.owners; ++i)
        atomic_store_explicit(&n->owners[i].stop, 1, memory_order_release);
    int rc = stack_workers_join(n->group);
    n->group = NULL;
    if (n->stats_running) {
        atomic_store(&n->stats_stop, 1);
        futex_wake(&n->stats_stop, 1);
        pthread_join(n->stats_thread, NULL);
        n->stats_running = 0;
    }
    if (n->stats_path) {
        int e = write_stats(n);
        if (!rc) rc = e;
    }
    return rc;
}
int tfs_owner_halt(void)
{
    int rc = 0;
    for (struct tfs_net *n = live; n; n = n->next_live) {
        int e = end_owners(n);
        if (!rc) rc = e;
    }
    live = NULL;
    return rc;
}
static int destroy(void *arg)
{
    struct tfs_net *n = arg;
    for (struct tfs_net **p = &live; *p; p = &(*p)->next_live)
        if (*p == n) { *p = n->next_live; break; }
    int rc = end_owners(n);
    while (atomic_load_explicit(&n->inside, memory_order_acquire)) usleep(100);
    /* Undelivered completions: heap commands are freed here, embedded ones
     * with their connection tables and listeners. */
    struct cmd *c = atomic_exchange(&n->completions, NULL);
    while (c) { struct cmd *next = c->next; c->next = n->ready; n->ready = c; c = next; }
    for (c = n->ready; c; ) {
        struct cmd *next = c->next;
        if (c->type == TFS_READ || c->type == TFS_WRITE || c->type == TFS_CONNECT) free(c);
        c = next;
    }
    for (struct tfs_listener *l = n->listeners, *next; l; l = next) {
        next = l->next;
        listener_free(l);
    }
    free_net(n);
    return rc;
}
int tfs_net_destroy(struct tfs_net *n)
{
    return n ? tfs_controller_call(destroy, n) : -EINVAL;
}

int tfs_listener_create(struct tfs_net *n, void *cookie, struct tfs_listener **out)
{
    if (!out) return -EINVAL;
    *out = NULL;
    if (!n) return -EINVAL;
    unsigned owners = n->config.owners;
    struct tfs_listener *l = calloc(1, sizeof(*l) + owners * sizeof(l->stop[0]));
    if (!l) return -ENOMEM;
    l->net = n;
    l->cookie = cookie;
    pthread_mutex_init(&l->lock, NULL);
    atomic_init(&l->pending, owners);
    l->done = (struct cmd){ .listener = l, .cookie = cookie };
    for (unsigned i = 0; i < owners; ++i) l->stop[i] = (struct cmd){ .op = OP_STOP_LISTENER, .listener = l };
    pthread_mutex_lock(&n->lock);
    l->next = n->listeners;
    if (l->next) l->next->prev = l;
    n->listeners = l;
    pthread_mutex_unlock(&n->lock);
    *out = l;
    return 0;
}
int tfs_listener_bind(struct tfs_listener *l, const struct sockaddr *addr, socklen_t length)
{
    if (!l || !addr) return -EINVAL;
    if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6) return -EAFNOSUPPORT;
    if (length < (addr->sa_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)) ||
        length > sizeof(struct sockaddr_storage)) return -EINVAL;
    struct tfs_net *n = l->net;
    struct sockaddr_storage address;
    memset(&address, 0, sizeof(address));
    memcpy(&address, addr, length);
    int rc = 0, port = address_port(&address);
    unsigned *slots = calloc(n->config.owners, sizeof(*slots));
    if (!slots) return -ENOMEM;
    pthread_mutex_lock(&l->lock);
    if (l->state != LISTENER_NEW) rc = -EINVAL;
    unsigned bound = 0;
    for (; !rc && bound < n->config.owners; ++bound) {
        struct sync_cmd s = { .base = { .op = OP_BIND, .listener = l },
                              .address = (const struct sockaddr *)&address, .length = length };
        rc = (int)call(&n->owners[bound], &s);
        if (rc) break;
        slots[bound] = s.slot;
        if (!bound) {
            port = s.port;
            set_address_port(&address, port);
        }
    }
    if (rc) {
        while (bound--) {
            struct sync_cmd s = { .base = { .op = OP_UNBIND, .listener = l }, .slot = slots[bound] };
            call(&n->owners[bound], &s);
        }
    } else ++l->binds;
    pthread_mutex_unlock(&l->lock);
    free(slots);
    return rc ? rc : port;
}
int tfs_listener_start(struct tfs_listener *l)
{
    if (!l) return -EINVAL;
    int rc = 0;
    pthread_mutex_lock(&l->lock);
    if (l->state != LISTENER_NEW || !l->binds) rc = -EINVAL;
    else {
        l->state = LISTENER_STARTED;
        for (unsigned i = 0; i < l->net->config.owners; ++i) {
            struct sync_cmd s = { .base = { .op = OP_START, .listener = l } };
            int e = (int)call(&l->net->owners[i], &s);
            if (e && !rc) rc = e;
        }
    }
    pthread_mutex_unlock(&l->lock);
    return rc;
}
int tfs_listener_shutdown(struct tfs_listener *l)
{
    if (!l) return -EINVAL;
    pthread_mutex_lock(&l->lock);
    int state = l->state;
    l->state = LISTENER_SHUT;
    pthread_mutex_unlock(&l->lock);
    if (state == LISTENER_SHUT) return -EALREADY;
    /* The last owner's completion may free l before this loop ends. */
    struct owner *owners = l->net->owners;
    struct cmd *stop = l->stop;
    for (unsigned i = 0, count = l->net->config.owners; i < count; ++i) submit(&owners[i], &stop[i]);
    return 0;
}

int tfs_net_connect(struct tfs_net *n, const struct sockaddr *addr, socklen_t length,
                    int timeout_ms, void *cookie, uint64_t *id)
{
    if (!n || !addr || length > sizeof(struct sockaddr_storage) ||
        length < (socklen_t)sizeof(addr->sa_family)) return -EINVAL;
    struct connect_cmd *k = calloc(1, sizeof(*k));
    if (!k) return -ENOMEM;
    k->base = (struct cmd){ .op = OP_CONNECT, .cookie = cookie };
    memcpy(&k->address, addr, length);
    k->length = length;
    k->deadline = timeout_ms < 0 ? -1 : now_ms() + timeout_ms;
    k->id = atomic_fetch_add_explicit(&n->next_connect, 1, memory_order_relaxed) + 1;
    if (id) *id = k->id;
    submit(&n->owners[(k->id - 1) % n->config.owners], &k->base);
    return 0;
}
int tfs_net_cancel_connect(struct tfs_net *n, uint64_t id)
{
    if (!n || !id) return 0;
    struct sync_cmd s = { .base = { .op = OP_CANCEL }, .id = id };
    return (int)call(&n->owners[(id - 1) % n->config.owners], &s);
}

int tfs_conn_read(struct tfs_conn *c, void *buffer, size_t length, void *cookie)
{
    if (!c || !buffer || !length || length > SSIZE_MAX) return -EINVAL;
    if (atomic_load_explicit(&c->shut_requested, memory_order_acquire)) return -ESHUTDOWN;
    int idle = 0;
    if (!atomic_compare_exchange_strong(&c->reading, &idle, 1)) return -EBUSY;
    struct read_cmd *r = malloc(sizeof(*r));
    if (!r) { atomic_store(&c->reading, 0); return -ENOMEM; }
    *r = (struct read_cmd){ .base = { .op = OP_READ, .conn = c, .cookie = cookie },
                            .buffer = buffer, .length = length };
    atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
    submit(c->owner, &r->base);
    return 0;
}
int tfs_conn_write(struct tfs_conn *c, const struct iovec *iov, int iovcnt, void *cookie)
{
    if (!c || iovcnt < 0 || (iovcnt && !iov) ||
        (size_t)iovcnt > (SIZE_MAX - sizeof(struct write_cmd)) / sizeof(struct iovec)) return -EINVAL;
    uint64_t total = 0;
    for (int i = 0; i < iovcnt; ++i) {
        if ((iov[i].iov_len && !iov[i].iov_base) || iov[i].iov_len > INT64_MAX - total) return -EINVAL;
        total += iov[i].iov_len;
    }
    if (atomic_load_explicit(&c->shut_requested, memory_order_acquire)) return -ESHUTDOWN;
    int idle = 0;
    if (!atomic_compare_exchange_strong(&c->writing, &idle, 1)) return -EBUSY;
    struct write_cmd *w = malloc(sizeof(*w) + (size_t)iovcnt * sizeof(struct iovec));
    if (!w) { atomic_store(&c->writing, 0); return -ENOMEM; }
    w->base = (struct cmd){ .op = OP_WRITE, .conn = c, .cookie = cookie };
    w->total = total;
    w->offset = 0;
    w->index = w->count = 0;
    for (int i = 0; i < iovcnt; ++i) if (iov[i].iov_len) w->iov[w->count++] = iov[i];
    atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
    submit(c->owner, &w->base);
    return 0;
}
int tfs_conn_shutdown(struct tfs_conn *c)
{
    if (!c) return -EINVAL;
    if (atomic_exchange(&c->shut_requested, 1)) return 0;
    atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
    submit(c->owner, &c->shutdown_node);
    return 0;
}
void tfs_conn_close(struct tfs_conn *c)
{
    if (c) submit(c->owner, &c->close_node);
}
unsigned tfs_conn_owner(const struct tfs_conn *c) { return c ? c->owner->index : 0; }
