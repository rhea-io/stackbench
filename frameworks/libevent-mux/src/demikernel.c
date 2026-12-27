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
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <rte_lcore.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

/* Native qds are unchanged. Native close frees a connection's or unbound
 * socket's qd, which native may hand out again; its record is released only
 * once every token on it completed. Quarantined (uncertain) ownership defers
 * native close, so native keeps that qd and never hands it out again; like
 * listener qds, failed closes and unproven accept reservations, its record
 * consumes admission until exit. Ownership that becomes uncertain only after
 * native close cannot keep the freed qd: native reusing it is fatal. */
#define QD_FIRST 500
#define QD_COUNT 4096
#define QD_END (QD_FIRST + QD_COUNT)
#define BASE_LIMIT 64
struct socket_state {
    enum { UNUSED, SOCKET, LISTENER, CONNECTION } kind;
    int error, pending_error, accepted;
    bool rx_pending, tx_pending, rx_held, rx_valid, tx_held, tx_retry, eof;
    bool rx_quarantined, tx_quarantined;
    bool retiring, close_started, orphan, detached, tx_releasable, qd_freed;
    struct linger linger;
    demi_qtoken_t rx_token, tx_token;
    demi_sgarray_t rx, tx;
    size_t rx_offset;
};
struct native_base {
    struct native_base *next;
    struct event_base *base;
    short interests[QD_END];
};
static struct socket_state sockets[QD_END];
static struct native_base *bases;
static unsigned base_count, admitted, reserved;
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
    /* Native may reuse a freed qd before its closed record was drained. Native
     * close ended that record's POP, which completes in the next poll: collect
     * it now. A record that stays, also after a failed poll, is fatal below. */
    if (fd >= QD_FIRST && fd < QD_END && sockets[fd].qd_freed) {
        if (sockets[fd].rx_pending) (void)demi_poll();
        retire(fd, &sockets[fd]);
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
    if (!rc) memset(sga, 0, sizeof(*sga));
    return result(rc);
}
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    if (!program || argc < 0 || argc == INT_MAX || (argc && !argv)) return fail(EINVAL);
    for (int i = 0; i < argc; ++i) if (!argv[i]) return fail(EINVAL);
    if ((pid_t)syscall(SYS_gettid) != getpid()) return fail(EPERM);
    const char *libos = getenv("LIBOS"), *config = getenv("CONFIG_PATH");
    if (libos && strcmp(libos, "catnip")) return fail(EPROTONOSUPPORT);
    if (!config || !*config) return fail(EINVAL);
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
    init_owner = pthread_self();
    native_args = args; native_argc = argc + 1;
    int rc = demi_init(argc + 1, args);
    if (!rc && (rte_lcore_count() != 1 || rte_lcore_id() != rte_get_main_lcore() ||
                !rte_lcore_is_enabled(rte_lcore_id()))) rc = EOPNOTSUPP;
    atomic_store(&lifecycle, rc ? 3 : 2);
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
     * PUSH retains its SGA/token and therefore defers close until process exit,
     * as does any quarantine: native must keep, never reuse, that qd. */
    if (!s->close_started && (!s->tx_held || s->tx_releasable) &&
        !s->rx_quarantined && !s->tx_quarantined) {
        s->close_started = true; /* One native attempt, including errors. */
        int rc = demi_close(fd);
        if (rc) { terminal(s, rc); error = rc; }
        else s->qd_freed = s->kind != LISTENER; /* Native keeps listener qds. */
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
    return result(peer ? demi_getpeername(fd, addr, len) : demi_getsockname(fd, addr, len));
}
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, false); }
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{ return getname(fd, addr, len, true); }

/* Only demi_poll runs the stack; this looks whether it completed the token.
 * EAGAIN never consumes a token. Any other failure leaves ownership
 * quarantined and terminal. Close cannot cancel that ownership obligation. */
static int completion(int fd, struct socket_state *s, bool tx, demi_qresult_t *qr)
{
    if (worker()) return -1;
    demi_qtoken_t token = tx ? s->tx_token : s->rx_token;
    int rc = demi_try_wait(qr, token);
    if (rc == EAGAIN) return 0;
    if (rc) {
        if (tx) s->tx_quarantined = true;
        else s->rx_quarantined = true;
        terminal(s, rc);
        return -1;
    }
    if (tx) s->tx_pending = false;
    else s->rx_pending = false;
    demi_opcode_t expected = tx ? DEMI_OPC_PUSH :
        s->kind == LISTENER ? DEMI_OPC_ACCEPT : DEMI_OPC_POP;
    if (qr->qr_qd != fd || qr->qr_qt != token ||
        (qr->qr_opcode != expected && qr->qr_opcode != DEMI_OPC_FAILED) ||
        (qr->qr_opcode == expected && qr->qr_ret)) {
        /* A corrupt ABI result cannot safely be freed or interpreted. */
        if (tx) s->tx_quarantined = true;
        else s->rx_quarantined = true;
        terminal(s, EPROTO); fatal = EPROTO; return -1;
    }
    if (qr->qr_opcode == DEMI_OPC_FAILED && qr->qr_ret <= 0) {
        if (tx) s->tx_quarantined = true;
        else s->rx_quarantined = true;
        terminal(s, EPROTO); return -1;
    }
    return 1;
}
static void progress_socket(int fd, struct socket_state *s)
{
    if (worker()) return;
    demi_qresult_t qr;
    /* Terminal application status does not cancel independent native tokens. */
    if (s->rx_pending && !s->rx_quarantined && completion(fd, s, false, &qr) == 1) {
        /* The native accept coroutine frees its child on a FAILED completion. */
        if (s->kind == LISTENER) --reserved;
        if (qr.qr_opcode == DEMI_OPC_FAILED) {
            /* After native close a POP ends with ECANCELED or its own error:
             * the end of this closed record, never another socket's error. */
            if (!s->qd_freed) terminal(s, qr.qr_ret);
        } else if (s->kind == LISTENER) {
            if (!adopt(qr.qr_value.ares.qd, CONNECTION)) terminal(s, fatal);
            else {
                s->accepted = qr.qr_value.ares.qd;
                sockets[s->accepted].linger = s->linger;
            }
        } else {
            s->rx = qr.qr_value.sga;
            s->rx_held = true;
            s->rx_valid = false;
            s->rx_offset = 0;
            if (s->rx.sga_numsegs != 1 ||
                (s->rx.sga_segs[0].sgaseg_len && !s->rx.sga_segs[0].sgaseg_buf)) {
                s->rx_quarantined = true;
                terminal(s, EPROTO);
            } else if (!s->rx.sga_segs[0].sgaseg_len) {
                s->eof = true;
                if (free_sga(&s->rx)) terminal(s, errno);
                else s->rx_held = false;
            } else s->rx_valid = true;
        }
    }
    if (s->tx_pending && !s->tx_quarantined && completion(fd, s, true, &qr) == 1) {
        if (qr.qr_opcode == DEMI_OPC_FAILED && qr.qr_ret == EBUSY) {
            /* Native EBUSY completion means no admission. Retain and retry the
             * same owned prefix, never report issuance as PUSH completion. */
            s->tx_retry = true;
        } else {
            if (qr.qr_opcode == DEMI_OPC_FAILED) terminal(s, qr.qr_ret);
            s->tx_releasable = true;
        }
    }
    if (s->tx_retry) {
        s->tx_retry = false;
        if (s->error && !s->retiring) {
            /* EBUSY proved rejection; abandoning this retry releases our SGA. */
            s->tx_releasable = true;
        } else {
            int rc = demi_push(&s->tx_token, fd, &s->tx);
            if (rc) terminal(s, rc); /* Submission failures are not proven no-effect. */
            else s->tx_pending = true;
        }
    }
    if (s->tx_held && s->tx_releasable) {
        if (free_sga(&s->tx)) terminal(s, errno);
        else s->tx_held = s->tx_releasable = false;
    }
}
/* Before EAGAIN for a pending token: a caller that only repeats its call, with
 * no event loop between, still gets the stack run once per call. */
static int drive(int fd, struct socket_state *s)
{
    int rc = demi_poll();
    if (rc) return fail(rc);
    progress_socket(fd, s);
    return 0;
}
/* Drain only proven completions. SGAs are adapter-owned, never exposed to
 * callbacks. A record is released once native close freed its qd and its
 * tokens and SGAs are collected; uncertain native ownership remains until exit. */
static int retire(int fd, struct socket_state *s)
{
    int error = 0;
    progress_socket(fd, s);
    /* Also transfers late ACCEPT children into independent slots. */
    if (begin_close(fd, s)) error = errno;
    if (s->rx_held && !s->rx_quarantined) {
        if (free_sga(&s->rx)) {
            if (!error) error = errno;
        } else s->rx_held = s->rx_valid = false;
    }
    if (s->qd_freed && s->detached && !s->rx_pending && !s->tx_pending && !s->rx_held &&
        !s->tx_held && !s->tx_retry && !s->rx_quarantined && !s->tx_quarantined) {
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
    if (s->retiring || s->orphan || s->error || s->eof || s->rx_pending || s->rx_held || s->accepted >= 0) return 0;
    if (worker()) return -1;
    int rc;
    if (s->kind == LISTENER) {
        if (fatal) return fail(fatal);
        if (admitted + reserved == QD_COUNT) return fail(EMFILE);
        /* Original accept allocates a child before scheduling. A submission
         * error has no completion to prove that child's reclamation. */
        ++reserved;
        rc = demi_accept(&s->rx_token, fd);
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
    progress_socket(fd, s);
    if (s->rx_pending && drive(fd, s)) return -1;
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
    progress_socket(fd, s);
    if (s->rx_pending && drive(fd, s)) return -1;
    /* Deliver already-completed bytes before a later terminal TX error. */
    if (s->rx_held && s->rx_valid) {
        size_t n = s->rx.sga_segs[0].sgaseg_len - s->rx_offset;
        if (n > len) n = len;
        memcpy(buf, (char *)s->rx.sga_segs[0].sgaseg_buf + s->rx_offset, n);
        if (!(flags & MSG_PEEK)) {
            s->rx_offset += n;
            if (s->rx_offset == s->rx.sga_segs[0].sgaseg_len) {
                s->rx_valid = false;
                if (free_sga(&s->rx)) terminal(s, errno);
                else s->rx_held = false;
            }
        }
        return n;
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
    progress_socket(fd, s);
    if (s->tx_pending && drive(fd, s)) return -1;
    if (s->error) return fail(s->error);
    if (s->tx_held) return fail(EAGAIN);
    size_t mss;
    int rc = demi_tcp_mss(fd, &mss);
    if (rc) return fail(rc);
    if (!mss || mss > 65535) return fail(EPROTO);
    if (total > mss) total = mss;
    /* Only what the send buffer has room for: native refuses a push beyond
     * it. Without room the stack runs once. */
    size_t room;
    for (int driven = 0;; driven = 1) {
        if ((rc = demi_tcp_send_room(fd, &room))) return fail(rc);
        if (room) break;
        if (driven) return fail(EAGAIN);
        if (drive(fd, s)) return -1;
        if (s->error) return fail(s->error);
    }
    if (total > room) total = room;
    s->tx = demi_sgaalloc(total);
    if (!s->tx.sga_buf) return fail(ENOMEM);
    s->tx_held = true;
    if (s->tx.sga_numsegs != 1 || s->tx.sga_segs[0].sgaseg_len < total ||
        !s->tx.sga_segs[0].sgaseg_buf) {
        terminal(s, EPROTO); return fail(EPROTO);
    }
    size_t copied = 0;
    for (size_t i = 0; i < msg->msg_iovlen && copied < total; ++i) {
        size_t n = msg->msg_iov[i].iov_len;
        if (n > total - copied) n = total - copied;
        if (n) memcpy((char *)s->tx.sga_segs[0].sgaseg_buf + copied, msg->msg_iov[i].iov_base, n);
        copied += n;
    }
    s->tx.sga_segs[0].sgaseg_len = total;
    rc = demi_push(&s->tx_token, fd, &s->tx);
    if (rc) { terminal(s, rc); return fail(rc); }
    s->tx_pending = true;
    /* This is bounded adapter enqueue progress, NOT native PUSH completion.
     * Subsequent writes/readiness stay blocked until the completion succeeds. */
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
        progress_socket(fd, s);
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
/* The tokens completed at the last look, by their low bits: a clear bit proves
 * a token pending. Tokens that share a bit cost a demi_try_wait, no more. */
#define TOKEN_BITS 8192
static uint64_t completed[TOKEN_BITS / 64];
static int find_completed(void)
{
    demi_qtoken_t tokens[512];
    const size_t max = sizeof(tokens) / sizeof(tokens[0]);
    size_t count = 0;
    int rc = demi_ready_qtokens(tokens, max, &count);
    if (rc) return fail(rc);
    /* A full list may lack some: then look at every token. */
    memset(completed, count == max ? 0xff : 0, sizeof(completed));
    for (size_t i = 0; i < count; ++i)
        completed[tokens[i] % TOKEN_BITS / 64] |= UINT64_C(1) << tokens[i] % 64;
    return 0;
}
static bool maybe_completed(demi_qtoken_t token)
{ return completed[token % TOKEN_BITS / 64] >> token % 64 & 1; }
static short readiness(struct socket_state *s)
{
    if (s->retiring || s->orphan || !s->kind) return 0;
    if (s->error) return EV_READ | EV_WRITE;
    short events = 0;
    if (s->rx_held || s->eof || s->accepted >= 0) events |= EV_READ;
    if (s->kind == CONNECTION && !s->tx_held) events |= EV_WRITE;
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
        int rc = demi_poll();
        if (rc) return fail(rc);
        if (drain_retired() || find_completed()) return -1;
        bool active = false;
        /* ponytail: bounded qd scan, 1.8 us a round at 256 qds; use an active list
         * if that is too much.
         * evmap schedules callbacks after dispatch; it owns persistent/one-shot
         * event removal. Never retain event pointers across callback deletion. */
        for (int fd = QD_FIRST; fd < high_qd; ++fd) {
            struct socket_state *s = &sockets[fd];
            if (!s->kind || s->retiring || s->orphan) continue;
            if ((s->rx_pending && maybe_completed(s->rx_token)) ||
                (s->tx_pending && maybe_completed(s->tx_token)) || s->tx_releasable)
                progress_socket(fd, s);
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
