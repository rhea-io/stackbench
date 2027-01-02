#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "event2/event-config.h"
#include "evconfig-private.h"
#include "backend.h"
#include "stack_exec_backend.h"
#include "stack_exec_demikernel.h"
#include "event-internal.h"
#include "evmap-internal.h"
#include <demi/libos.h>
#include <demi/sga.h>
#include <demi/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <rte_lcore.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#ifdef NETSTACKBENCH_FIXED
#include "sb_settings.h"
#endif

/* Native qds are unchanged. The end of a native close frees the qd, which
 * native may hand out again at once; its record is released only once every
 * token on it completed. A push whose submission failed defers native close,
 * so native keeps that qd and never hands it out again; like failed closes,
 * its record consumes admission until exit. */
#define QD_FIRST 500
#define QD_COUNT 4096
#define QD_END (QD_FIRST + QD_COUNT)
#define BASE_LIMIT 64
/* Leave 64 TX descriptors for ACKs and one first push for each of the
 * workload's 256 connections. Only further pushes share the remainder. */
#define TX_LIMIT (1024 - 64)
#define TX_EXTRA_LIMIT (TX_LIMIT - 256)
#ifdef NETSTACKBENCH_FIXED
static unsigned tx_limit = TX_LIMIT, tx_extra_limit = TX_EXTRA_LIMIT;
#endif
/* Most results one poll takes; the rest wait natively for the next one. */
#define BATCH 256
struct push {
    demi_qtoken_t token;
    demi_sgaseg_t segment;
    bool pending;
};
struct socket_state {
    enum { UNUSED, SOCKET, LISTENER, CONNECTION } kind;
    int error, pending_error, accepted;
    bool rx_pending, close_pending, eof, tx_single;
    bool retiring, close_started, orphan, detached, qd_freed;
    struct linger linger;
    demi_qtoken_t rx_token, close_token;
    /* The first tx_open pushes still block FIN, including any with ambiguous
     * submission errors. The rest of tx_held only await a successful free. */
    struct push *tx;
    size_t tx_open, tx_held, tx_capacity, tx_credit;
    uint32_t rx_segment; /* The first segment of rx with unread bytes, */
    size_t rx_offset; /* and how many of its bytes were read. */
    demi_sgarray_t rx; /* What one pop brought, freed once all is read. */
};
struct native_base {
    struct native_base *next;
    struct event_base *base;
    short interests[QD_END];
};
static struct socket_state sockets[QD_END];
static struct native_base *bases;
static unsigned base_count, admitted, reserved;
static unsigned tx_pending, tx_extra;
static int high_qd = QD_FIRST, fatal;
static atomic_int lifecycle; /* 0: virgin, 1: initializing, 2: ready, 3: terminal */
static pthread_t init_owner;
static _Thread_local bool registered;
static bool terminal_handoff;
static char **native_args;
static int native_argc;

static uint64_t now_ns(void);
static int drain_retired(void);
static int retire(int fd, struct socket_state *s);
static int begin_close(int fd, struct socket_state *s);
static int poll_native(void);

static int fail(int error) { errno = error; return -1; }
static int result(int error) { return error ? fail(error) : 0; }
int lem_errno(void) { return errno; }
int stack_exec_backend_errno(void) { return errno; }
static int owner(void)
{
    int state = atomic_load(&lifecycle);
    if (state != 2) return fail(state == 3 ? ESHUTDOWN : ENODEV);
    if (!pthread_equal(init_owner, pthread_self()) ||
        rte_lcore_id() != rte_get_main_lcore()) return fail(EPERM);
    return 0;
}
static int worker(void)
{
    if (owner()) return -1;
    return registered ? 0 : fail(EPERM);
}
static struct socket_state *lookup(int fd)
{
    if (worker()) return NULL;
    if (fd < QD_FIRST || fd >= QD_END || !sockets[fd].kind ||
        sockets[fd].retiring || sockets[fd].orphan) {
        fail(EBADF); return NULL;
    }
    return &sockets[fd];
}
static void terminal(struct socket_state *s, int error)
{
    if (!s->error) s->error = s->pending_error = error;
}
static struct socket_state *adopt(int fd, int kind)
{
    /* Native may hand out the qd of a closed socket before the last results of
     * that one are in. It has ended their operations, so the next polls bring
     * them; a child comes in the middle of a poll, which has delivered the
     * other results. A record that stays is fatal below. */
    if (fd >= QD_FIRST && fd < QD_END && sockets[fd].retiring) {
        retire(fd, &sockets[fd]);
        for (int i = 0; kind == SOCKET && i < 100 && sockets[fd].kind; ++i) {
            if (poll_native()) break;
            retire(fd, &sockets[fd]);
        }
    }
    if (fd < QD_FIRST || fd >= QD_END || sockets[fd].kind) {
        /* An invalid native qd cannot be indexed safely, nor can a record with
         * outstanding native ownership be reused. Retain fatal ownership. */
        fatal = EOVERFLOW; fail(fatal); return NULL;
    }
    struct socket_state *s = &sockets[fd];
    s->kind = kind;
    s->accepted = -1;
    ++admitted;
    if (high_qd <= fd) high_qd = fd + 1;
    return s;
}
static int free_sga(demi_sgarray_t *sga)
{
    if (worker()) return -1;
    int rc = demi_sgafree(sga);
    if (!rc) sga->sga_numsegs = 0;
    return result(rc);
}
/* A native array holds 20 segments: what is sent is kept as its one segment. */
static demi_sgarray_t one_segment(demi_sgaseg_t segment)
{
    demi_sgarray_t sga;
    sga.sga_numsegs = 1;
    sga.segments[0] = segment;
    return sga;
}
static bool tx_slot_available(const struct socket_state *s)
{
#ifdef NETSTACKBENCH_FIXED
    return tx_pending < tx_limit && (!s->tx_open || tx_extra < tx_extra_limit);
#else
    return tx_pending < TX_LIMIT && (!s->tx_open || tx_extra < TX_EXTRA_LIMIT);
#endif
}
static int submit_push(int fd, struct push *p)
{
    demi_sgarray_t sga = one_segment(p->segment);
    int rc = demi_push(&p->token, fd, &sga);
    p->pending = !rc;
    return rc;
}
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    if (!program || argc < 0 || argc == INT_MAX || (argc && !argv)) return fail(EINVAL);
    for (int i = 0; i < argc; ++i) if (!argv[i]) return fail(EINVAL);
    if ((pid_t)syscall(SYS_gettid) != getpid()) return fail(EPERM);
    const char *libos = getenv("LIBOS"), *config = getenv("CONFIG_PATH");
    if (libos && strcmp(libos, "catnip")) return fail(EPROTONOSUPPORT);
    if (!config || !*config) return fail(EINVAL);
#ifdef NETSTACKBENCH_FIXED
    if (atomic_load(&lifecycle)) return fail(EALREADY);
    unsigned limit = (unsigned)sb_setting_u64("SB_SET_TX_LIMIT", TX_LIMIT, 480, 960);
#endif
    int expected = 0;
    if (!atomic_compare_exchange_strong(&lifecycle, &expected, 1)) return fail(EALREADY);
    /* Native initialization may retain argument strings; one process lifecycle. */
    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) { atomic_store(&lifecycle, 0); return -1; }
    for (int i = 0; i <= argc; ++i) {
        args[i] = strdup(i ? argv[i - 1] : program);
        if (!args[i]) {
            while (i) free(args[--i]);
            free(args); atomic_store(&lifecycle, 0); return fail(ENOMEM);
        }
    }
    if (!libos && setenv("LIBOS", "catnip", 0)) {
        for (int i = 0; i <= argc; ++i) free(args[i]);
        free(args); atomic_store(&lifecycle, 0); return -1;
    }
#ifdef NETSTACKBENCH_FIXED
    tx_limit = limit;
    tx_extra_limit = tx_limit - 256;
#endif
    init_owner = pthread_self();
    native_args = args; native_argc = argc + 1;
    struct demi_args native = {.argc = argc + 1, .argv = args};
    int rc = demi_init(&native);
    if (rc < 0) rc = -rc; /* Unlike the other native APIs, most errors are negative. */
    if (!rc && (rte_lcore_count() != 1 || rte_lcore_id() != rte_get_main_lcore() ||
                !rte_lcore_is_enabled(rte_lcore_id()))) rc = EOPNOTSUPP;
    atomic_store(&lifecycle, rc ? 3 : 2);
#ifdef NETSTACKBENCH_FIXED
    if (!rc) sb_setting_print("tx_limit", tx_limit);
#endif
    return result(rc);
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (!config) return -EINVAL;
    if (owner()) return -errno;
    if (terminal_handoff) return -ESHUTDOWN;
    if (config->index || config->cpu != -1) return -EOPNOTSUPP;
    if (registered) return -EBUSY;
    registered = true;
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    if (owner()) return -errno;
    /* Bases belong to the caller. In particular, fini from a callback cannot
     * destroy the libevent iteration that still owns that callback. */
    if (bases || base_count) return -EBUSY;
    /* Process-terminal handoff, not a native destructor. Native ownership and
     * argument storage deliberately survive until process/VM exit. */
    registered = false;
    terminal_handoff = true;
    return 0;
}
int stack_exec_demikernel_global_fini(void)
{
    if (owner()) return -errno;
    if (registered || bases || base_count) return -EBUSY;
    atomic_store(&lifecycle, 3);
    return 0;
}
int lem_socket(int domain, int type, int protocol)
{
    if (worker()) return -1;
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(EPROTOTYPE);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    if (fatal) return fail(fatal);
    if (admitted + reserved == QD_COUNT) return fail(EMFILE);
    int fd, rc = demi_socket(&fd, domain, SOCK_STREAM, protocol);
    if (rc) return fail(rc);
    return adopt(fd, SOCKET) ? fd : -1;
}
struct closing_event { int fd; struct event *event; };
static int find_closing_event(const struct event_base *base, const struct event *ev, void *arg)
{
    (void)base;
    struct closing_event *found = arg;
    if (event_get_fd(ev) != found->fd || !(event_get_events(ev) & (EV_READ | EV_WRITE))) return 0;
    /* Libevent must deliver finalizers; event_del cannot remove them. They have
     * left the evmap, so a socket reusing the qd never receives one and no
     * native lifetime pin or cleanup timer is needed. */
    if (ev->ev_flags & EVLIST_FINALIZING) return 0;
    found->event = (struct event *)ev;
    return 1;
}
static int detach(int fd)
{
    for (struct native_base *b = bases; b; b = b->next) {
        /* Do not mutate foreach's iteration. Include active one-shot events,
         * not only the evmap, so a peer callback cannot observe this old qd.
         * ponytail: shutdown-only repeated scan; index events if measured costly. */
        struct closing_event found = {.fd = fd};
        while (event_base_foreach_event(b->base, find_closing_event, &found) == 1)
            if (event_del(found.event)) return -1;
        b->interests[fd] = 0;
    }
    return 0;
}
static int begin_close(int fd, struct socket_state *s)
{
    /* Even a failed close may mutate native state (notably listeners).
     * Invalidate/detach first; only a successful close may free the qd. */
    s->retiring = true;
    if (s->accepted >= 0) {
        sockets[s->accepted].orphan = true;
        s->accepted = -1;
    }
    int error = 0;
    if (!s->detached) {
        if (detach(fd)) error = errno;
        else s->detached = true;
    }
    /* Accepted bytes, including EBUSY retries, must precede FIN. An ambiguous
     * PUSH retains its buffer and therefore defers close until process exit:
     * native must keep, never reuse, that qd. Native demi_close would wait for
     * the peer's FIN and TIME_WAIT, and all other sockets with it. */
    if (!s->close_started && !s->tx_open) {
        s->close_started = true; /* One native attempt, including errors. */
        int rc = demi_async_close(&s->close_token, fd);
        if (rc) { terminal(s, rc); error = rc; }
        else s->close_pending = true;
    }
    return result(error);
}
int lem_close(int fd)
{
    struct socket_state *s = lookup(fd);
    return s ? begin_close(fd, s) : -1;
}
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (!lookup(fd)) return -1;
    if (!addr) return fail(EFAULT);
    if (len < sizeof(struct sockaddr_in)) return fail(EINVAL);
    struct sockaddr_in a;
    memcpy(&a, addr, sizeof(a));
    if (a.sin_family != AF_INET) return fail(EAFNOSUPPORT);
    return result(demi_bind(fd, (struct sockaddr *)&a, sizeof(a)));
}
int lem_listen(int fd, int backlog)
{
    struct socket_state *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != SOCKET || backlog <= 0) return fail(EINVAL);
    int rc = demi_listen(fd, backlog);
    if (!rc) s->kind = LISTENER;
    return result(rc);
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, bool peer)
{
    if (!lookup(fd)) return -1;
    if (!addr || !len) return fail(EFAULT);
    /* Native demi_getpeername reads and writes beyond an address if it is
     * given a larger buffer. */
    struct sockaddr_in name;
    socklen_t size = sizeof(name);
    int rc = peer ? demi_getpeername(fd, (struct sockaddr *)&name, &size) :
                    demi_getsockname(fd, (struct sockaddr *)&name, &size);
    if (rc) return fail(rc);
    memcpy(addr, &name, *len < sizeof(name) ? *len : sizeof(name));
    *len = sizeof(name);
    return 0;
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, false); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, true); }

/* Whether this result answers the token. A result of another kind would mean
 * that native and this table disagree about who owns what. */
static bool answers(bool *pending, demi_qtoken_t token, const demi_qresult_t *qr, demi_opcode_t expected)
{
    if (!*pending || token != qr->qr_qt) return false;
    if (qr->qr_opcode != expected && qr->qr_opcode != DEMI_OPC_FAILED) {
        fprintf(stderr, "demikernel: qd %d: a result of kind %d instead of %d\n", qr->qr_qd, (int)qr->qr_opcode, (int)expected);
        abort();
    }
    *pending = false;
    return true;
}
static void received(struct socket_state *s, const demi_qresult_t *qr)
{
    /* After native close a POP ends with EBADF or its own error, which nobody
     * reads: it goes with this closed record, never to another socket. */
    if (qr->qr_opcode == DEMI_OPC_FAILED) {
        terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO);
        return;
    }
    s->rx = qr->qr_value.sga;
    s->rx_segment = 0;
    s->rx_offset = 0;
    uint32_t n = s->rx.sga_numsegs;
    if (!n || n > DEMI_SGARRAY_MAXSIZE) {
        s->rx.sga_numsegs = 0;
        terminal(s, EPROTO);
    } else if (!s->rx.segments[n - 1].data_len_bytes) {
        /* The peer's FIN: an empty segment, alone or behind the last data. */
        s->eof = true;
        if (n == 1 && free_sga(&s->rx)) terminal(s, errno);
    }
}
static bool sent(int fd, struct socket_state *s, const demi_qresult_t *qr)
{
    for (size_t i = 0; i < s->tx_open; ++i) {
        struct push *p = &s->tx[i];
        if (!answers(&p->pending, p->token, qr, DEMI_OPC_PUSH)) continue;
        if (qr->qr_opcode == DEMI_OPC_FAILED) {
            if (qr->qr_ret != EBUSY) terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO);
            else if (!s->tx_single) {
                /* A later push might already have completed. Retrying this
                 * one could reorder the stream. */
                fprintf(stderr, "demikernel: qd %d: a push was refused despite room in the send buffer\n", fd);
                abort();
            } else if (!s->error || s->retiring) {
                /* Rejected before admission. Keep the segment and its debit. */
                int rc = submit_push(fd, p);
                if (rc) terminal(s, rc);
                return true;
            }
        }
        /* Completions may arrive in any order. Move only the completed
         * segment out of the open set for release. */
        demi_sgaseg_t done = p->segment;
        s->tx_credit += done.data_len_bytes;
        --tx_pending;
        if (s->tx_open > 1) --tx_extra;
        *p = s->tx[--s->tx_open];
        s->tx[s->tx_open].segment = done;
        return true;
    }
    return false;
}
static void release_tx(struct socket_state *s)
{
    while (s->tx_held > s->tx_open) {
        demi_sgarray_t sga = one_segment(s->tx[s->tx_held - 1].segment);
        if (free_sga(&sga)) { terminal(s, errno); return; }
        --s->tx_held;
    }
}
static void deliver(const demi_qresult_t *qr)
{
    int fd = qr->qr_qd;
    struct socket_state *s = fd >= QD_FIRST && fd < QD_END ? &sockets[fd] : NULL;
    if (s && s->kind == CONNECTION && answers(&s->rx_pending, s->rx_token, qr, DEMI_OPC_POP)) received(s, qr);
    else if (s && s->kind == LISTENER && answers(&s->rx_pending, s->rx_token, qr, DEMI_OPC_ACCEPT)) {
        --reserved;
        if (qr->qr_opcode == DEMI_OPC_FAILED) terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO);
        else if (!adopt(qr->qr_value.ares.qd, CONNECTION)) terminal(s, fatal);
        else {
            s->accepted = qr->qr_value.ares.qd;
            sockets[s->accepted].linger = s->linger;
        }
    } else if (s && answers(&s->close_pending, s->close_token, qr, DEMI_OPC_CLOSE)) {
        if (qr->qr_opcode == DEMI_OPC_FAILED) terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO);
        else s->qd_freed = true;
    } else if (!s || !sent(fd, s, qr)) {
        fprintf(stderr, "demikernel: qd %d: a result nobody waits for\n", fd);
        abort();
    }
    release_tx(s);
}
/* The library writes its results 448 bytes apart, aligned to 8; types.h
 * declares them packed, 444 bytes. */
struct native_result { _Alignas(8) demi_qresult_t qr; };
_Static_assert(sizeof(struct native_result) == 448, "demi_wait_next_n places results 448 bytes apart");
/* The only call that runs the stack, once, and the only one that brings
 * results. A child may have the qd of a socket closed before, whose own
 * results are in the same batch: accepts come last. */
static int poll_native(void)
{
    static const struct timespec no_wait;
    static struct native_result batch[BATCH];
    int count = 0, accepts = 0;
    int rc = demi_wait_next_n(&batch[0].qr, BATCH, &count, &no_wait);
    for (int i = 0; i < count; ++i)
        if (batch[i].qr.qr_opcode == DEMI_OPC_ACCEPT) ++accepts;
        else deliver(&batch[i].qr);
    for (int i = 0; accepts; ++i)
        if (batch[i].qr.qr_opcode == DEMI_OPC_ACCEPT) { --accepts; deliver(&batch[i].qr); }
    return rc == ETIMEDOUT ? 0 : rc; /* No result yet. */
}
/* Before EAGAIN for a pending token: a caller that only repeats its call, with
 * no event loop between, still gets the stack run once per call. */
static int drive(void) { return result(poll_native()); }
/* Drain only proven completions. SGAs are adapter-owned, never exposed to
 * callbacks. A record is released once native close freed its qd and its
 * tokens and SGAs are collected; a push in doubt keeps it until exit. */
static int retire(int fd, struct socket_state *s)
{
    int error = 0;
    release_tx(s); /* Again, if it failed when the push completed. */
    /* Also transfers late ACCEPT children into independent slots. */
    if (begin_close(fd, s)) error = errno;
    if (s->rx.sga_numsegs && free_sga(&s->rx) && !error) error = errno;
    if (s->qd_freed && s->detached && !s->rx_pending && !s->rx.sga_numsegs && !s->tx_held) {
        free(s->tx);
        *s = (struct socket_state){0};
        --admitted;
    }
    return error;
}
static int drain_retired(void)
{
    int error = 0;
    for (int fd = QD_FIRST; fd < high_qd; ++fd) {
        struct socket_state *s = &sockets[fd];
        if (!s->kind || (!s->retiring && !s->orphan)) continue;
        int rc = retire(fd, s);
        if (rc && !error) error = rc;
    }
    return result(error);
}
static int arm_read(int fd, struct socket_state *s)
{
    /* Most calls end here: every round asks for every connection. */
    if (s->retiring || s->orphan || s->error || s->eof || s->rx_pending || s->rx.sga_numsegs || s->accepted >= 0) return 0;
    if (worker()) return -1;
    int rc;
    if (s->kind == LISTENER) {
        if (fatal) return fail(fatal);
        if (admitted + reserved == QD_COUNT) return fail(EMFILE);
        rc = demi_accept(&s->rx_token, fd);
        if (!rc) ++reserved; /* The child's place. */
    } else if (s->kind == CONNECTION) rc = demi_pop(&s->rx_token, fd);
    else return fail(ENOTCONN);
    if (rc) { terminal(s, rc); return fail(rc); }
    s->rx_pending = true;
    return 0;
}
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    struct socket_state *s = lookup(fd);
    if (!s) return -1;
    if (s->kind != LISTENER) return fail(EINVAL);
    if (addr && !len) return fail(EFAULT);
    if (s->rx_pending && drive()) return -1;
    if (s->accepted < 0) {
        if (s->error) return fail(s->error);
        if (arm_read(fd, s)) return -1;
        return fail(EAGAIN);
    }
    int accepted = s->accepted;
    /* Endpoint metadata comes from the native API (not a guessed bind address). */
    if (addr && lem_getpeername(accepted, addr, len)) return -1;
    s->accepted = -1;
    return accepted;
}
static struct socket_state *connection(int fd)
{
    struct socket_state *s = lookup(fd);
    if (s && s->kind != CONNECTION) { fail(ENOTCONN); return NULL; }
    return s;
}
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags,
                     struct sockaddr *addr, socklen_t *addrlen)
{
    struct socket_state *s = connection(fd);
    if (!s) return -1;
    if ((len && !buf) || (addr && !addrlen)) return fail(EFAULT);
    if (len > SSIZE_MAX) return fail(EINVAL);
    if (flags & ~(MSG_PEEK | MSG_DONTWAIT)) return fail(EOPNOTSUPP);
    if (addr && lem_getpeername(fd, addr, addrlen)) return -1;
    if (!len) return 0;
    if (s->rx_pending && drive()) return -1;
    /* Deliver already-completed bytes before a later terminal TX error. The
     * segments end where the peer's frames did, and are read as one stream. */
    if (s->rx.sga_numsegs) {
        uint32_t segment = s->rx_segment;
        size_t offset = s->rx_offset, done = 0;
        while (segment < s->rx.sga_numsegs) {
            size_t left = s->rx.segments[segment].data_len_bytes - offset;
            if (!left) { ++segment; offset = 0; continue; }
            if (done == len) break;
            size_t n = len - done < left ? len - done : left;
            memcpy((char *)buf + done, (char *)s->rx.segments[segment].data_buf_ptr + offset, n);
            done += n;
            offset += n;
        }
        if (!(flags & MSG_PEEK)) {
            s->rx_segment = segment;
            s->rx_offset = offset;
            if (segment == s->rx.sga_numsegs && free_sga(&s->rx)) terminal(s, errno);
        }
        return done;
    }
    if (s->error) return fail(s->error);
    if (s->eof) return 0;
    if (arm_read(fd, s)) return -1;
    return fail(EAGAIN);
}
ssize_t lem_read(int fd, void *buf, size_t len)
{ return lem_recvfrom(fd, buf, len, 0, NULL, NULL); }
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    struct socket_state *s = connection(fd);
    if (!s) return -1;
    if (!msg || (msg->msg_iovlen && !msg->msg_iov)) return fail(EFAULT);
    if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL) || msg->msg_name ||
        msg->msg_namelen || msg->msg_controllen) return fail(EOPNOTSUPP);
    if (msg->msg_iovlen > IOV_MAX) return fail(EMSGSIZE);
    size_t total = 0;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
        const struct iovec *v = &msg->msg_iov[i];
        if (v->iov_len && !v->iov_base) return fail(EFAULT);
        if (v->iov_len > (size_t)SSIZE_MAX - total) return fail(EINVAL);
        total += v->iov_len;
    }
    if (!total) return 0;
    if (s->error) return fail(s->error);
    size_t mss;
    int rc = demi_tcp_mss(fd, &mss);
    if (rc) return fail(rc);
    if (!mss || mss > 65535) return fail(EPROTO);
    if (total > mss) total = mss;
    /* Take a fresh byte budget only when empty. While pushes are outstanding,
     * account even for submissions that native room may not reflect yet. */
    for (int driven = 0;; driven = 1) {
        if (!s->tx_open && (rc = demi_tcp_send_room(fd, &s->tx_credit))) return fail(rc);
        if (s->tx_credit && tx_slot_available(s)) break;
        if (driven) return fail(EAGAIN);
        if (drive()) return -1;
        if (s->error) return fail(s->error);
    }
    if (total > s->tx_credit) total = s->tx_credit;
    if (s->tx_held == s->tx_capacity) {
        size_t capacity = s->tx_capacity ? 2 * s->tx_capacity : 4;
        struct push *tx = reallocarray(s->tx, capacity, sizeof(*tx));
        if (!tx) return -1;
        s->tx = tx;
        s->tx_capacity = capacity;
    }
    demi_sgarray_t sga = demi_sgaalloc(total);
    if (!sga.sga_numsegs) return fail(ENOMEM);
    if (sga.sga_numsegs != 1 || sga.segments[0].data_len_bytes != total) {
        (void)free_sga(&sga);
        return fail(EPROTO);
    }
    struct push *p = &s->tx[s->tx_held++];
    *p = (struct push){.segment = sga.segments[0]};
    size_t copied = 0;
    for (size_t i = 0; i < msg->msg_iovlen && copied < total; ++i) {
        size_t n = msg->msg_iov[i].iov_len;
        if (n > total - copied) n = total - copied;
        if (n) memcpy((char *)p->segment.data_buf_ptr + copied, msg->msg_iov[i].iov_base, n);
        copied += n;
    }
    /* A retry reuses this slot. An ambiguous submission keeps it. */
    s->tx_single = !s->tx_open;
    if (s->tx_open) ++tx_extra;
    ++tx_pending;
    ++s->tx_open;
    rc = submit_push(fd, p);
    if (rc) { terminal(s, rc); return fail(rc); }
    s->tx_credit -= total;
    return total;
}
ssize_t lem_write(int fd, const void *buf, size_t len)
{
    struct iovec iov = {.iov_base = (void *)buf, .iov_len = len};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    return lem_sendmsg(fd, &msg, 0);
}
int lem_fcntl(int fd, int cmd, ...)
{
    if (!lookup(fd)) return -1;
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return FD_CLOEXEC;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap;
    va_start(ap, cmd);
    int flags = va_arg(ap, int);
    va_end(ap);
    if (cmd == F_SETFD) return flags == FD_CLOEXEC ? 0 : fail(EOPNOTSUPP);
    return (flags & O_NONBLOCK) && !(flags & ~(O_ACCMODE | O_NONBLOCK)) ? 0 : fail(EOPNOTSUPP);
}
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len)
{
    struct socket_state *s = lookup(fd);
    if (!s) return -1;
    if (!value || !len) return fail(EFAULT);
    if (level == SOL_SOCKET && name == SO_LINGER) {
        if (*len < sizeof(s->linger)) return fail(EINVAL);
        memcpy(value, &s->linger, sizeof(s->linger));
        *len = sizeof(s->linger);
        return 0;
    }
    if (*len < sizeof(int)) return fail(EINVAL);
    int v;
    if (level == IPPROTO_TCP && name == TCP_NODELAY) v = 1;
    else {
        if (level != SOL_SOCKET) return fail(ENOPROTOOPT);
        switch (name) {
        case SO_TYPE: v = SOCK_STREAM; break;
        case SO_ACCEPTCONN: v = s->kind == LISTENER; break;
        case SO_ERROR: v = s->pending_error; break;
        case SO_RCVLOWAT: v = 1; break;
        default: return fail(ENOPROTOOPT);
        }
    }
    memcpy(value, &v, sizeof(v));
    *len = sizeof(v);
    if (name == SO_ERROR) s->pending_error = 0;
    return 0;
}
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len)
{
    struct socket_state *s = lookup(fd);
    if (!s) return -1;
    if (!value) return fail(EFAULT);
    if (level == SOL_SOCKET && name == SO_LINGER) {
        if (len < sizeof(struct linger)) return fail(EINVAL);
        struct linger v;
        memcpy(&v, value, sizeof(v));
        if (v.l_linger < 0) return fail(EINVAL);
        if (v.l_onoff) return fail(EOPNOTSUPP);
        s->linger = (struct linger){.l_onoff = v.l_onoff != 0, .l_linger = v.l_linger};
        return 0;
    }
    if (len < sizeof(int)) return fail(EINVAL);
    if ((level == SOL_SOCKET && name == SO_RCVLOWAT) ||
        (level == IPPROTO_TCP && name == TCP_NODELAY)) {
        int v;
        memcpy(&v, value, sizeof(v));
        /* Catnip's native sender has no Nagle algorithm to enable. */
        return (level == IPPROTO_TCP ? v != 0 : v == 1) ? 0 : fail(EOPNOTSUPP);
    }
    /* No native REUSEPORT or buffer tuning ABI. */
    return fail(ENOPROTOOPT);
}
int lem_socket_release(int fd, struct lem_socket_transfer **out)
{
    if (out) *out = NULL;
    if (!lookup(fd)) return -1;
    return fail(out ? EOPNOTSUPP : EFAULT);
}
int lem_socket_acquire(struct lem_socket_transfer *token)
{ (void)token; return worker() ? -1 : fail(EOPNOTSUPP); }
int lem_socket_discard(struct lem_socket_transfer *token)
{ (void)token; return worker() ? -1 : fail(EOPNOTSUPP); }
int lem_listen_postprocess(int fd)
{
    struct socket_state *s = lookup(fd);
    return !s ? -1 : s->kind == LISTENER ? 0 : fail(EINVAL);
}
int stack_exec_backend_listen(int fd, int eventfd, const struct stack_worker_config *config)
{
    (void)config;
    if (worker()) return -1;
    return eventfd == -1 ? lem_listen_postprocess(fd) : fail(EINVAL);
}
static struct native_base *owned_base(struct event_base *base)
{
    if (worker()) return NULL;
    struct native_base *b = base ? base->evbase : NULL;
    for (struct native_base *p = bases; p; p = p->next) if (p == b) return b;
    fail(EINVAL); return NULL;
}
void *lem_backend_init(struct event_base *base)
{
    if (worker()) return NULL;
    if (!base) { fail(EINVAL); return NULL; }
    if (base_count == BASE_LIMIT) { fail(ENOSPC); return NULL; }
    struct native_base *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->base = base;
    b->next = bases; bases = b; ++base_count;
    return b;
}
int lem_backend_add(struct event_base *base, evutil_socket_t fd, short old, short events, void *info)
{
    (void)old; (void)info;
    struct native_base *b = owned_base(base);
    if (!b || !lookup(fd)) return -1;
    if (events & ~(EV_READ | EV_WRITE)) return fail(EOPNOTSUPP);
    b->interests[fd] |= events;
    return 0;
}
int lem_backend_del(struct event_base *base, evutil_socket_t fd, short old, short events, void *info)
{
    (void)old; (void)info;
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    if (fd < QD_FIRST || fd >= QD_END) return fail(EBADF);
    b->interests[fd] &= ~events;
    /* Token ownership belongs to the qd, not an event. Deletion cannot cancel. */
    return 0;
}
static short readiness(struct socket_state *s)
{
    if (s->retiring || s->orphan || !s->kind) return 0;
    if (s->error) return EV_READ | EV_WRITE;
    short events = 0;
    if (s->rx.sga_numsegs || s->eof || s->accepted >= 0) events |= EV_READ;
    if (s->kind == CONNECTION && (!s->tx_open || s->tx_credit) && tx_slot_available(s)) events |= EV_WRITE;
    return events;
}
static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
int lem_backend_dispatch(struct event_base *base, struct timeval *timeout)
{
    struct native_base *b = owned_base(base);
    if (!b) return -1;
    uint64_t now = now_ns(), deadline = UINT64_MAX;
    if (timeout) {
        if (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000 ||
            (uint64_t)timeout->tv_sec > (UINT64_MAX - now - 999999000ULL) / 1000000000ULL)
            return fail(EINVAL);
        deadline = now + (uint64_t)timeout->tv_sec * 1000000000ULL + timeout->tv_usec * 1000ULL;
    }
    do {
        if (worker()) return -1;
        int rc = poll_native();
        if (rc) return fail(rc);
        if (drain_retired()) return -1;
        bool active = false;
        /* ponytail: bounded qd scan, 1.8 us a round at 256 qds; use an active list
         * if that is too much.
         * evmap schedules callbacks after dispatch; it owns persistent/one-shot
         * event removal. Never retain event pointers across callback deletion. */
        for (int fd = QD_FIRST; fd < high_qd; ++fd) {
            struct socket_state *s = &sockets[fd];
            if (!s->kind || s->retiring || s->orphan) continue;
            release_tx(s); /* Only if it failed when the push completed. */
            /* A full accept budget must not stall unrelated ready sockets.
             * Explicit accept still reports EMFILE; native errors are unchanged. */
            if ((b->interests[fd] & EV_READ) &&
                !(s->kind == LISTENER && admitted + reserved == QD_COUNT)) {
                if (arm_read(fd, s) && !s->error) return -1;
            }
            short events = b->interests[fd] & readiness(s);
            if (events) { evmap_io_active_(base, fd, events); active = true; }
        }
        if (fatal) return fail(fatal);
        if (active) return 0;
    } while (now_ns() < deadline);
    return 0;
}
void lem_backend_dealloc(struct event_base *base)
{
    if (!base || !base->evbase) return;
    struct native_base *b = owned_base(base);
    if (!b) return;
    struct native_base **p = &bases;
    while (*p != b) p = &(*p)->next;
    *p = b->next;
    --base_count;
    base->evbase = NULL;
    free(b);
}
int lem_backend_listener(struct event_base *base, int fd, struct stack_worker *worker_ptr)
{
    if (!owned_base(base)) return -errno;
    if (lem_listen_postprocess(fd)) return -errno;
    return stack_worker_listen_epoll(worker_ptr, fd, -1);
}
