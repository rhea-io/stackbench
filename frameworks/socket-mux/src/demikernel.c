#if defined(USE_DEMIKERNEL)
#include "socket_mux.h"
#ifdef MUX_LATENCY_TRACE
#include <netinet/in.h>
#include "mux_trace.h"
#endif
#include <demi/libos.h>
#include <demi/sga.h>
#include <demi/wait.h>
#include <rte_lcore.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Native collections/id_map/direct_map.rs ID_OFFSET=500: a qd is its slab slot
 * plus 500. These are auxiliary qd-indexed records, never substitute
 * descriptors. The end of a native close frees the qd, which native may hand
 * out again at once, so every qd stays in this table while at most 16384
 * sockets are open or closing; adopt() closes and refuses any qd this table
 * cannot hold. */
#define QBASE 500
#define QLIMIT 16884
#define EP_COUNT 64
/* Most results one poll takes; the rest wait natively for the next one. */
#define BATCH 256
/* Most segments one send takes: 128 KiB at an MTU of 1500 and headers fit. */
#define SEND_SEGMENTS 128
struct token { demi_qtoken_t qt; int pending; };
struct socket_state {
    int used, connected, listener, accepted, error, terminal, eof, cloexec;
    int closing, close_attempted, tx_uncertain, tx_accepted;
    /* wr_shut: our SHUT_WR; shut_pending: its native call still deferred;
     * dropped: an accepted child was refused; qd_freed: native close ended;
     * reset: native failed the connection, its error pending until reported. */
    int wr_shut, shut_pending, dropped, qd_freed, reset;
    int more; /* The open pushes behind push, in more_pushes. */
    uint64_t ep_mask;
    struct token accept, connect, pop, push, close;
    demi_sgaseg_t tx; /* One segment, held until its push completes. */
    uint32_t rx_segment; /* The first segment of rx with unread bytes, */
    size_t offset; /* and how many of its bytes were read. */
    demi_sgarray_t rx; /* What one pop brought, freed once all is read. */
};
static struct socket_state sockets[QLIMIT];
/* The segments of long sends behind their first ones, which are the sockets'
 * push and tx. Native completes a push when the peer has acknowledged it. A
 * send that doesn't fit beside those of other sockets polls first, which takes
 * in the ACKs that have arrived. */
static struct { int fd; struct token push; demi_sgaseg_t tx; } more_pushes[SEND_SEGMENTS - 1];
static int more_count, more_done; /* Entries, and those completed since the last sweep. */
static int refused_closes; /* Native closes of qds that adopt() refused. */
static uint16_t closing_fds[QLIMIT - QBASE], closing_pos[QLIMIT];
static int closing_count;
static struct {
    int used, cloexec, cursor, member_count, ready_count, unarmed_count;
    unsigned char member[QLIMIT];
    uint16_t member_fds[QLIMIT - QBASE];
    uint16_t member_pos[QLIMIT];
    unsigned char ready_flag[QLIMIT];
    uint16_t ready_fds[QLIMIT - QBASE];
    uint16_t ready_pos[QLIMIT];
    unsigned char unarmed_flag[QLIMIT];
    uint16_t unarmed_fds[QLIMIT - QBASE];
    uint16_t unarmed_pos[QLIMIT];
    struct epoll_event interest[QLIMIT];
} epolls[EP_COUNT];
static atomic_int phase;
static _Thread_local int is_owner, worker, worker_used;
#ifdef MUX_LATENCY_TRACE
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
#endif
static unsigned admitted; /* Includes accept reservations and unreturned children. */
static int fail(int e) { errno = e; return -1; }
static int result(int e) { return e ? fail(e) : 0; }
static int owner(void)
{
    if (atomic_load(&phase) != 2) return fail(ENODEV);
    return is_owner ? 0 : fail(EPERM);
}
static int ready(void) { return owner() ? -1 : worker ? 0 : fail(EPERM); }
static struct socket_state *lookup(int fd)
{
    if (ready()) return NULL;
    if (fd < QBASE || fd >= QLIMIT || !sockets[fd].used || sockets[fd].closing) { fail(EBADF); return NULL; }
    return &sockets[fd];
}
static int tx_open(const struct socket_state *s) { return s->tx.sgaseg_md || s->push.pending || s->more; }
/* Linux tcp_poll: a reset or failed connection is closed both ways, with ERR
 * until its error is reported; HUP needs both directions closed; after
 * SHUT_WR sends fail at once, so OUT. */
static uint32_t readiness(struct socket_state *s)
{
    uint32_t events = !s->terminal ? 0 : s->reset && !s->error ? EPOLLHUP : EPOLLERR | EPOLLHUP;
    if (s->listener) return events | (s->accepted >= 0 || s->dropped ? EPOLLIN : 0);
    if (s->terminal) return events | EPOLLIN | EPOLLRDHUP | EPOLLOUT;
    if (s->rx.sga_numsegs || s->eof) events |= EPOLLIN;
    if (s->eof) events |= EPOLLRDHUP | (s->wr_shut ? EPOLLHUP : 0);
    if (s->connected && (s->wr_shut || !tx_open(s))) events |= EPOLLOUT;
    return events;
}
static void epoll_ready_add(int ep, int fd)
{
    if (epolls[ep].ready_flag[fd]) return;
    epolls[ep].ready_flag[fd] = 1;
    epolls[ep].ready_pos[fd] = (uint16_t)epolls[ep].ready_count;
    epolls[ep].ready_fds[epolls[ep].ready_count++] = (uint16_t)fd;
}
static void epoll_ready_del(int ep, int fd)
{
    if (!epolls[ep].ready_flag[fd]) return;
    epolls[ep].ready_flag[fd] = 0;
    int pos = epolls[ep].ready_pos[fd], last = --epolls[ep].ready_count;
    if (pos != last) {
        uint16_t moved = epolls[ep].ready_fds[last];
        epolls[ep].ready_fds[pos] = moved;
        epolls[ep].ready_pos[moved] = (uint16_t)pos;
    }
    if (epolls[ep].cursor >= epolls[ep].ready_count) epolls[ep].cursor = 0;
}
static void epoll_unarmed_add(int ep, int fd)
{
    if (epolls[ep].unarmed_flag[fd]) return;
    epolls[ep].unarmed_flag[fd] = 1;
    epolls[ep].unarmed_pos[fd] = (uint16_t)epolls[ep].unarmed_count;
    epolls[ep].unarmed_fds[epolls[ep].unarmed_count++] = (uint16_t)fd;
}
static void epoll_unarmed_del(int ep, int fd)
{
    if (!epolls[ep].unarmed_flag[fd]) return;
    epolls[ep].unarmed_flag[fd] = 0;
    int pos = epolls[ep].unarmed_pos[fd], last = --epolls[ep].unarmed_count;
    if (pos != last) {
        uint16_t moved = epolls[ep].unarmed_fds[last];
        epolls[ep].unarmed_fds[pos] = moved;
        epolls[ep].unarmed_pos[moved] = (uint16_t)pos;
    }
}
static void sync_epoll_one(int ep, int fd)
{
    struct socket_state *s = &sockets[fd];
    uint32_t interest = epolls[ep].interest[fd].events;
    uint32_t mask = readiness(s) & (interest | EPOLLERR | EPOLLHUP);
    if (mask) epoll_ready_add(ep, fd);
    else epoll_ready_del(ep, fd);
    int want_arm = (interest & (EPOLLIN | EPOLLRDHUP)) && !s->closing && !s->terminal &&
                   ((s->listener && s->accepted < 0 && !s->accept.pending) ||
                    (s->connected && !s->rx.sga_numsegs && !s->eof && !s->pop.pending));
    if (want_arm) epoll_unarmed_add(ep, fd);
    else epoll_unarmed_del(ep, fd);
}
static void sync_epoll(int fd)
{
    uint64_t mask = sockets[fd].ep_mask;
    while (mask) {
        int ep = __builtin_ctzll(mask);
        mask &= mask - 1;
        sync_epoll_one(ep, fd);
    }
}
static void terminal(struct socket_state *s, int e)
{
    /* Preserve the first terminal cause without re-latching cleared SO_ERROR. */
    if (!s->terminal) {
        s->error = s->terminal = e;
        sync_epoll((int)(s - sockets));
    }
}
/* The native connection failed first (reset, refusal, timeout): as in Linux
 * both directions are closed and the error is reported once (io_error). */
static void native_failure(struct socket_state *s, int e)
{
    if (!s->terminal) s->reset = 1;
    terminal(s, e > 0 ? e : EIO);
}
static int free_sga(demi_sgarray_t *sga)
{
    if (!sga->sga_numsegs) return 0;
    if (owner()) return -1;
    int e = demi_sgafree(sga);
    if (e) return fail(e);
    sga->sga_numsegs = 0;
    return 0;
}
/* A native array holds 20 segments: what is sent is kept as its one segment. */
static demi_sgarray_t one_segment(demi_sgaseg_t segment)
{
    demi_sgarray_t sga;
    sga.sga_numsegs = 1;
    sga.segments[0] = segment;
    return sga;
}
static int free_tx(demi_sgaseg_t *tx)
{
    if (!tx->sgaseg_md) return 0;
    demi_sgarray_t sga = one_segment(*tx);
    if (free_sga(&sga)) return -1;
    tx->sgaseg_md = NULL;
    return 0;
}
/* n is at most one MSS, which one native buffer holds. */
static int allocate_tx(demi_sgaseg_t *tx, size_t n)
{
    demi_sgarray_t sga = demi_sgaalloc(n);
    if (!sga.sga_numsegs) return fail(ENOMEM);
    if (sga.sga_numsegs != 1 || sga.segments[0].data_len_bytes != n) {
        (void)free_sga(&sga);
        return fail(EPROTO);
    }
    *tx = sga.segments[0];
    return 0;
}
static int submit_push(struct token *push, int fd, const demi_sgaseg_t *tx)
{
    demi_sgarray_t sga = one_segment(*tx);
    int e = demi_push(&push->qt, fd, &sga);
    if (!e) push->pending = 1;
    return e;
}
static void closing_add(int fd)
{
    closing_pos[fd] = (uint16_t)closing_count;
    closing_fds[closing_count++] = (uint16_t)fd;
}
static void closing_del(int fd)
{
    int pos = closing_pos[fd], last = --closing_count;
    if (pos != last) {
        uint16_t moved = closing_fds[last];
        closing_fds[pos] = moved;
        closing_pos[moved] = (uint16_t)pos;
    }
}
static void epoll_remove(int ep, int fd)
{
    if (!epolls[ep].member[fd]) return;
    epolls[ep].member[fd] = 0;
    int pos = epolls[ep].member_pos[fd], last = --epolls[ep].member_count;
    if (pos != last) {
        uint16_t moved = epolls[ep].member_fds[last];
        epolls[ep].member_fds[pos] = moved;
        epolls[ep].member_pos[moved] = (uint16_t)pos;
    }
    epoll_ready_del(ep, fd);
    epoll_unarmed_del(ep, fd);
    sockets[fd].ep_mask &= ~(UINT64_C(1) << ep);
}
/* A qd without a free record never becomes visible: close it natively. Native
 * may hand out the qd of a closed socket before the last results of that one
 * are in. It has ended their operations, so the next polls bring them. A child
 * comes in the middle of a poll, which has delivered the other results. */
static int drain_closed(int fd);
static int adopt(int fd, int child)
{
    if (fd >= QBASE && fd < QLIMIT && sockets[fd].closing) {
        if (child) (void)drain_closed(fd);
        for (int i = 0; !child && i < 100 && sockets[fd].closing; ++i) if (mux_sync()) break;
    }
    if (fd < QBASE || fd >= QLIMIT || sockets[fd].used) {
        demi_qtoken_t qt;
        if (!demi_async_close(&qt, fd)) { ++refused_closes; --admitted; }
        return fail(EMFILE);
    }
    sockets[fd].used = 1;
    sockets[fd].accepted = -1;
    return fd;
}
int mux_init(struct mux_initializer *init)
{
    if (!init || !init->program || init->argc < 0 || init->argc == INT_MAX ||
        (init->argc && !init->argv)) return fail(EINVAL);
    for (int i = 0; i < init->argc; ++i) if (!init->argv[i]) return fail(EINVAL);
    if (gettid() != getpid()) return fail(EPERM);
    const char *libos = getenv("LIBOS"), *config = getenv("CONFIG_PATH");
    if (libos && strcmp(libos, "catnip")) return fail(EINVAL);
    if (!config || !*config) return fail(EINVAL);
    char **argv = calloc((size_t)init->argc + 2, sizeof(*argv));
    if (!argv) return -1;
    argv[0] = init->program;
    for (int i = 0; i < init->argc; ++i) argv[i + 1] = init->argv[i];
    int fresh = 0;
    if (!atomic_compare_exchange_strong(&phase, &fresh, 1)) { free(argv); return fail(EALREADY); }
    if (setenv("LIBOS", "catnip", 1)) { free(argv); return -1; }
    struct demi_args args = {.argc = init->argc + 1, .argv = argv};
    int e = demi_init(&args);
    free(argv);
    /* Unlike the other native APIs, demi_init returns most errors negative. */
    if (e) return fail(e < 0 ? -e : e);
    if (rte_lcore_count() != 1 || rte_lcore_id() != rte_get_main_lcore()) return fail(ENOTSUP);
    is_owner = 1;
    atomic_store(&phase, 2);
    mux_backend = MUX_BACKEND_DEMIKERNEL;
    return 0;
}
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index) return fail(EINVAL);
    if (owner()) return -1;
    if (worker_used) return fail(EALREADY);
    worker = worker_used = 1;
#ifdef MUX_LATENCY_TRACE
    mux_trace_tls = mux_trace_worker_init((uint32_t)init->index, "demikernel");
#endif
    return 0;
}
static int close_native(int fd)
{
    struct socket_state *s = &sockets[fd];
    /* TX must precede FIN (including proven-EBUSY retries), and a connect must
     * have ended. Unknown submission ownership may defer this until exit. */
    if (s->close_attempted || s->tx_accepted || s->more || s->tx_uncertain || s->connect.pending) return 0;
    s->close_attempted = 1;
    s->shut_pending = 0; /* Native close queues the FIN itself. */
    /* Native demi_close waits for the peer's FIN and TIME_WAIT, and all other
     * sockets with it. This one completes then, and frees the qd. */
    int e = demi_async_close(&s->close.qt, fd);
    if (e) terminal(s, e); else s->close.pending = 1;
    return result(e);
}
/* Free only proven adapter-owned buffers. A record is released once native
 * close freed its qd and every token and buffer came back; failed native
 * closes retain records/reservations until process exit. */
static int drain_closed(int fd)
{
    struct socket_state *s = &sockets[fd];
    int error = 0;
    if (close_native(fd)) error = errno;
    if (free_sga(&s->rx) && !error) error = errno;
    if (!s->push.pending && !s->tx_uncertain && free_tx(&s->tx) && !error) error = errno;
    if (s->qd_freed && !s->rx.sga_numsegs && !s->tx.sgaseg_md && !s->connect.pending &&
        !s->accept.pending && s->accepted < 0 && !s->pop.pending && !s->push.pending) {
        closing_del(fd);
        memset(s, 0, sizeof(*s));
        --admitted;
    }
    return result(error);
}
static int close_socket(int fd)
{
    struct socket_state *s = &sockets[fd];
    /* Never resurrect the public handle, retry native close, or infer qd
     * reclamation from a failed one. */
    if (!s->closing) {
        s->closing = 1;
        closing_add(fd);
    }
    uint64_t mask = s->ep_mask;
    while (mask) {
        int ep = __builtin_ctzll(mask);
        mask &= mask - 1;
        epoll_remove(ep, fd);
    }
    return drain_closed(fd);
}
int mux_demikernel_worker_fini(void)
{
    if (ready()) return -1;
    /* The caller owns epoll handles; do not hide live external resources. */
    for (int i = 0; i < EP_COUNT; ++i) if (epolls[i].used) return fail(EBUSY);
    /* Process-terminal handoff, not an in-process destructor: leave native
     * tasks, tokens and buffers alive until process/VM exit. */
#ifdef MUX_LATENCY_TRACE
    mux_trace_worker_fini(mux_trace_tls);
    mux_trace_tls = NULL;
#endif
    worker = 0;
    return 0;
}
int stack_exec_demikernel_global_fini(void)
{
    if (owner()) return -errno;
    if (worker) return -EBUSY;
    for (int i = 0; i < EP_COUNT; ++i) if (epolls[i].used) return -EBUSY;
    atomic_store(&phase, 3); /* Disable adapter reuse; no native cleanup. */
    return 0;
}
int mux_fini(void) { int rc = stack_exec_demikernel_global_fini(); return rc ? fail(-rc) : 0; }
int mux_socket(int domain, int type, int protocol)
{
    if (domain != AF_INET) return fail(EAFNOSUPPORT);
    if ((type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_STREAM) return fail(ESOCKTNOSUPPORT);
    if (protocol && protocol != IPPROTO_TCP) return fail(EPROTONOSUPPORT);
    if (ready()) return -1;
    if (admitted == QLIMIT - QBASE) return fail(EMFILE);
    int fd, e = demi_socket(&fd, domain, SOCK_STREAM, protocol);
    if (e) return fail(e);
    ++admitted;
    if (adopt(fd, 0) < 0) return -1;
    sockets[fd].cloexec = !!(type & SOCK_CLOEXEC);
    return fd;
}
/* Whether this result answers the token. A result of another kind would mean
 * that native and this table disagree about who owns what. */
static int answers(struct token *t, const demi_qresult_t *qr, demi_opcode_t op)
{
    if (!t->pending || t->qt != qr->qr_qt) return 0;
    if (qr->qr_opcode != op && qr->qr_opcode != DEMI_OPC_FAILED) {
        fprintf(stderr, "demikernel: qd %d: a result of kind %d instead of %d\n", qr->qr_qd, (int)qr->qr_opcode, (int)op);
        abort();
    }
    t->pending = 0;
    return 1;
}
/* Native SHUT_WR queues the FIN behind data the stack accepted, so it waits
 * while TX awaits a retry or is in doubt; a close queues the FIN instead, and
 * a reset connection has no FIN to send. */
static int shut_native(int fd)
{
    struct socket_state *s = &sockets[fd];
    if (s->tx_accepted || s->more || s->tx_uncertain || s->closing || s->terminal) return 0;
    s->shut_pending = 0;
    int e = demi_shutdown(fd, SHUT_WR);
    if (e) native_failure(s, e);
    return result(e);
}
/* Native took other pushes of the same send although it refused this one: the
 * stream has a hole. The room asked for before the send rules it out. */
static void refused(int fd)
{
    fprintf(stderr, "demikernel: qd %d: a push was refused despite room in the send buffer\n", fd);
    abort();
}
static void popped(struct socket_state *s, const demi_qresult_t *qr)
{
    if (qr->qr_opcode == DEMI_OPC_FAILED) {
        /* Native close ends a pending pop (EBADF): no socket error. */
        if (!s->close_attempted) native_failure(s, (int)qr->qr_ret);
        return;
    }
    s->rx = qr->qr_value.sga;
    s->rx_segment = 0;
    s->offset = 0;
    uint32_t n = s->rx.sga_numsegs;
    if (!n || n > DEMI_SGARRAY_MAXSIZE) {
        s->rx.sga_numsegs = 0;
        terminal(s, EPROTO);
    } else if (!s->rx.segments[n - 1].data_len_bytes) {
        /* The peer's FIN: an empty segment, alone or behind the last data. */
        s->eof = 1;
        if (n == 1 && free_sga(&s->rx)) terminal(s, errno);
    }
}
static void pushed(int fd, const demi_qresult_t *qr)
{
    struct socket_state *s = &sockets[fd];
    if (qr->qr_opcode == DEMI_OPC_FAILED && qr->qr_ret == EBUSY) {
        /* Native EBUSY completion precedes admission; only this failure
         * permits retry, also while draining a deferred graceful close. */
        if (s->more) refused(fd);
        int e = submit_push(&s->push, fd, &s->tx);
        if (e) { s->tx_uncertain = 1; terminal(s, e); } /* Not safe to retry/free. */
        return;
    }
    s->tx_accepted = 0;
    if (qr->qr_opcode == DEMI_OPC_FAILED) native_failure(s, (int)qr->qr_ret);
    if (free_tx(&s->tx)) terminal(s, errno);
}
/* The results come in the order of the pushes, so each search starts behind
 * the last hit. A completed entry stays until the sweep after the batch. */
static int pushed_more(int fd, const demi_qresult_t *qr)
{
    static int next;
    struct socket_state *s = &sockets[fd];
    for (int i = 0; i < more_count; ++i) {
        int at = (next + i) % more_count;
        if (!answers(&more_pushes[at].push, qr, DEMI_OPC_PUSH)) continue;
        next = at + 1;
        ++more_done;
        --s->more;
        if (qr->qr_opcode == DEMI_OPC_FAILED) {
            if (qr->qr_ret == EBUSY) refused(fd);
            native_failure(s, (int)qr->qr_ret);
        }
        if (free_tx(&more_pushes[at].tx)) terminal(s, errno);
        return 1;
    }
    return 0;
}
static void sweep_more(void)
{
    int left = 0;
    for (int i = 0; i < more_count; ++i)
        if (more_pushes[i].push.pending) {
            if (left != i) more_pushes[left] = more_pushes[i];
            ++left;
        }
    more_count = left;
    more_done = 0;
}
static void deliver(const demi_qresult_t *qr)
{
    int fd = qr->qr_qd;
    struct socket_state *s = fd >= QBASE && fd < QLIMIT ? &sockets[fd] : NULL;
    if (s && answers(&s->pop, qr, DEMI_OPC_POP)) popped(s, qr);
    else if (s && answers(&s->push, qr, DEMI_OPC_PUSH)) pushed(fd, qr);
    else if (s && s->more && pushed_more(fd, qr)) ;
    else if (s && answers(&s->connect, qr, DEMI_OPC_CONNECT)) {
        if (qr->qr_opcode == DEMI_OPC_FAILED) native_failure(s, (int)qr->qr_ret);
        else s->connected = 1;
    } else if (s && answers(&s->accept, qr, DEMI_OPC_ACCEPT)) {
        if (qr->qr_opcode == DEMI_OPC_FAILED) { --admitted; terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO); }
        else if (adopt(qr->qr_value.ares.qd, 1) < 0) s->dropped = 1;
        else {
            s->accepted = qr->qr_value.ares.qd;
            sockets[s->accepted].connected = 1;
        }
    } else if (s && answers(&s->close, qr, DEMI_OPC_CLOSE)) {
        if (qr->qr_opcode == DEMI_OPC_FAILED) terminal(s, qr->qr_ret > 0 ? (int)qr->qr_ret : EIO);
        else s->qd_freed = 1;
    } else if (refused_closes) {
        --refused_closes;
        return;
    } else {
        fprintf(stderr, "demikernel: qd %d: a result nobody waits for\n", fd);
        abort();
    }
    if (s->shut_pending && !tx_open(s)) shut_native(fd);
    sync_epoll(fd);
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
    int e = demi_wait_next_n(&batch[0].qr, BATCH, &count, &no_wait);
    for (int i = 0; i < count; ++i)
        if (batch[i].qr.qr_opcode == DEMI_OPC_ACCEPT) ++accepts;
        else deliver(&batch[i].qr);
    for (int i = 0; accepts; ++i)
        if (batch[i].qr.qr_opcode == DEMI_OPC_ACCEPT) { --accepts; deliver(&batch[i].qr); }
    if (more_done) sweep_more();
    return e == ETIMEDOUT ? 0 : e; /* No result yet. */
}
int mux_sync(void)
{
    if (ready()) return -1;
    int error = poll_native();
    /* Late accepted children must not escape a closed listener: close them
     * once, retaining state even when native close fails. */
    for (int i = 0; i < closing_count; ++i) {
        int fd = closing_fds[i];
        struct socket_state *s = &sockets[fd];
        if (s->accepted < 0) continue;
        int child = s->accepted;
        s->accepted = -1;
        if (close_socket(child) && !error) error = errno;
    }
    for (int i = 0; i < closing_count; ) {
        int fd = closing_fds[i];
        if (drain_closed(fd) && !error) error = errno;
        if (i < closing_count && closing_fds[i] == fd) ++i;
    }
    return result(error);
}
static int arm(struct socket_state *s, int fd)
{
    if (s->closing) return fail(EBADF);
    if (s->terminal) return fail(s->terminal);
    if (s->listener && s->accepted < 0 && !s->accept.pending) {
        if (admitted == QLIMIT - QBASE) return fail(EMFILE);
        int e = demi_accept(&s->accept.qt, fd);
        if (e) { terminal(s, e); return fail(e); }
        s->accept.pending = 1;
        ++admitted; /* The child's place. */
        sync_epoll(fd);
        return 1;
    } else if (s->connected && !s->rx.sga_numsegs && !s->eof && !s->pop.pending) {
        int e = demi_pop(&s->pop.qt, fd);
        if (e) return fail(e);
        s->pop.pending = 1;
        sync_epoll(fd);
        return 1;
    }
    return 0;
}
static int address(const struct sockaddr *addr, socklen_t len)
{
    if (!addr) return fail(EFAULT);
    if (len != sizeof(struct sockaddr_in)) return fail(EINVAL);
    sa_family_t family; memcpy(&family, addr, sizeof(family));
    return family == AF_INET ? 0 : fail(EAFNOSUPPORT);
}
int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (address(addr, len) || !lookup(fd)) return -1;
    /* Cold-path progress: close acceptance alone does not release a route. */
    if (mux_sync() || !lookup(fd)) return -1;
#ifdef MUX_LATENCY_TRACE
    int rc = result(demi_bind(fd, addr, len));
    if (rc == 0 && mux_trace_tls) mux_trace_on_bind(mux_trace_tls, fd, addr, len);
    return rc;
#else
    return result(demi_bind(fd, addr, len));
#endif
}
int mux_listen(int fd, int backlog)
{
    struct socket_state *s = lookup(fd); if (!s) return -1;
    int e = demi_listen(fd, backlog);
    if (!e) { s->listener = 1; sync_epoll(fd); }
    return result(e);
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (address(addr, len)) return -1;
    struct socket_state *s = lookup(fd); if (!s) return -1;
    if (s->terminal) return fail(s->terminal);
    if (s->connected) return fail(EISCONN);
    if (s->connect.pending) return fail(EALREADY);
    int e = demi_connect(&s->connect.qt, fd, addr, len);
    if (e) return fail(e);
    s->connect.pending = 1;
    sync_epoll(fd);
    return fail(EINPROGRESS);
}
/* The full size in *len, at most *len bytes in addr. Native demi_getpeername
 * reads and writes beyond an address if it is given a larger buffer. */
static int native_name(int fd, struct sockaddr *addr, socklen_t *len, int peer)
{
    struct sockaddr_in name;
    socklen_t size = sizeof(name);
    int e = peer ? demi_getpeername(fd, (struct sockaddr *)&name, &size) :
                   demi_getsockname(fd, (struct sockaddr *)&name, &size);
    if (e) return e;
    memcpy(addr, &name, *len < sizeof(name) ? *len : sizeof(name));
    *len = sizeof(name);
    return 0;
}
int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    if (addr && !len) return fail(EFAULT);
    struct socket_state *s = lookup(fd); if (!s) return -1;
    if (!s->listener) return fail(EINVAL);
    if (arm(s, fd) < 0) return -1;
    if (s->accepted < 0 && s->dropped) { s->dropped = 0; sync_epoll(fd); return fail(EMFILE); }
    if (s->accepted < 0) return fail(s->terminal ? s->terminal : EAGAIN);
    int child = s->accepted;
    if (addr && result(native_name(child, addr, len, 1))) return -1;
    s->accepted = -1;
    sync_epoll(fd);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) {
        struct sockaddr_storage peer_ss, local_ss;
        socklen_t peer_len = sizeof(peer_ss), local_len = sizeof(local_ss);
        const struct sockaddr *peer_p = addr;
        socklen_t p_len = (addr && len) ? *len : 0;
        if (!peer_p || p_len < (socklen_t)sizeof(struct sockaddr_in)) {
            if (native_name(child, (struct sockaddr *)&peer_ss, &peer_len, 1) == 0) {
                peer_p = (const struct sockaddr *)&peer_ss;
                p_len = peer_len;
            }
        }
        const struct sockaddr *local_p = NULL;
        if (native_name(child, (struct sockaddr *)&local_ss, &local_len, 0) == 0) {
            local_p = (const struct sockaddr *)&local_ss;
        }
        mux_trace_on_accept(mux_trace_tls, fd, child, peer_p, p_len, local_p, local_len);
    }
#endif
    return child;
}
static int getname(int fd, struct sockaddr *addr, socklen_t *len, int peer)
{
    if (!addr || !len) return fail(EFAULT);
    if (!lookup(fd)) return -1;
    return result(native_name(fd, addr, len, peer));
}
int mux_getsockname(int fd, struct sockaddr *a, socklen_t *n) { return getname(fd, a, n, 0); }
int mux_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return getname(fd, a, n, 1); }
int mux_remote_getsockname(int cpu, int fd, struct sockaddr *a, socklen_t *n)
{ return cpu ? fail(EXDEV) : mux_getsockname(fd, a, n); }
int mux_close(int fd)
{
    if (ready()) return -1;
    if (fd >= 0 && fd < EP_COUNT && epolls[fd].used) {
        uint64_t bit = ~(UINT64_C(1) << fd);
        for (int i = 0; i < epolls[fd].member_count; ++i)
            sockets[epolls[fd].member_fds[i]].ep_mask &= bit;
        memset(&epolls[fd], 0, sizeof(epolls[fd]));
        return 0;
    }
    struct socket_state *s = lookup(fd); if (!s) return -1;
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls) mux_trace_on_close(mux_trace_tls, fd);
#endif
    return close_socket(fd);
}
int mux_shutdown(int fd, int how)
{
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) return fail(EINVAL);
    struct socket_state *s = lookup(fd); if (!s) return -1;
    if (how != SHUT_WR) return fail(EOPNOTSUPP); /* Native has write shutdown only. */
    /* Linux inet_shutdown: a reset or refused connection is not connected. */
    if (s->terminal || !s->connected) return fail(ENOTCONN);
    if (s->wr_shut) return 0;
    s->wr_shut = s->shut_pending = 1;
    /* Also when only the native call finds the failure; it stays latched. */
    int e = shut_native(fd);
    sync_epoll(fd);
    return e ? fail(ENOTCONN) : 0;
}
int mux_fcntl(int fd, int cmd, ...)
{
    if (ready()) return -1;
    int *cloexec;
    if (fd >= 0 && fd < EP_COUNT && epolls[fd].used) cloexec = &epolls[fd].cloexec;
    else { struct socket_state *s = lookup(fd); if (!s) return -1; cloexec = &s->cloexec; }
    if (cmd == F_GETFL) return O_RDWR | O_NONBLOCK;
    if (cmd == F_GETFD) return *cloexec ? FD_CLOEXEC : 0;
    if (cmd != F_SETFL && cmd != F_SETFD) return fail(EOPNOTSUPP);
    va_list ap; va_start(ap, cmd); int value = va_arg(ap, int); va_end(ap);
    if (cmd == F_SETFL) return (value & O_NONBLOCK) && !(value & ~(O_NONBLOCK | O_ACCMODE)) ? 0 : fail(EOPNOTSUPP);
    if (value & ~FD_CLOEXEC) return fail(EOPNOTSUPP);
    *cloexec = !!value; return 0;
}
int mux_getsockopt(int fd, int level, int opt, void *value, socklen_t *len)
{
    if (!value || !len) return fail(EFAULT);
    struct socket_state *s = lookup(fd); if (!s) return -1;
    if (level == SOL_SOCKET && opt == SO_LINGER) {
        const struct linger v = {0, 0};
        size_t n = *len < sizeof(v) ? *len : sizeof(v);
        memcpy(value, &v, n); *len = sizeof(v);
        return 0;
    }
    int v;
    if (level == IPPROTO_TCP && opt == TCP_NODELAY) v = 1;
    else {
        if (level != SOL_SOCKET) return fail(ENOPROTOOPT);
        switch (opt) {
        case SO_ERROR: v = s->error; break;
        case SO_TYPE: v = SOCK_STREAM; break;
        case SO_ACCEPTCONN: v = s->listener; break;
        case SO_RCVLOWAT: v = 1; break;
        default: return fail(ENOPROTOOPT);
        }
    }
    size_t n = *len < sizeof(v) ? *len : sizeof(v);
    memcpy(value, &v, n); *len = sizeof(v);
    if (level == SOL_SOCKET && opt == SO_ERROR) { s->error = 0; sync_epoll(fd); }
    return 0;
}
int mux_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    if (!value) return fail(EFAULT);
    struct socket_state *s = lookup(fd); if (!s) return -1;
    if (level == SOL_SOCKET && opt == SO_LINGER) {
        if (len != sizeof(struct linger)) return fail(EINVAL);
        struct linger v; memcpy(&v, value, sizeof(v));
        if (v.l_onoff < 0 || v.l_linger < 0) return fail(EINVAL);
        /* Native SO_LINGER only says how long TIME_WAIT lasts. A close always
         * ends with a FIN; there is no reset. */
        return v.l_onoff ? fail(EOPNOTSUPP) : 0;
    }
    if ((level == SOL_SOCKET && opt == SO_RCVLOWAT) ||
        (level == IPPROTO_TCP && opt == TCP_NODELAY)) {
        if (len != sizeof(int)) return fail(EINVAL);
        int v; memcpy(&v, value, sizeof(v));
        /* Catnip's native sender has no Nagle algorithm to enable. */
        return (level == IPPROTO_TCP ? v != 0 : v == 1) ? 0 : fail(EOPNOTSUPP);
    }
    return fail(ENOPROTOOPT);
}
int mux_socket_process_error(int fd)
{
    int e; socklen_t n = sizeof(e);
    return mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n) ? -1 : result(e);
}
static ssize_t vectors(const struct iovec *iov, size_t count)
{
    if (count > IOV_MAX) return fail(EINVAL);
    if (count && !iov) return fail(EFAULT);
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total) return fail(EINVAL);
        if (iov[i].iov_len && !iov[i].iov_base) return fail(EFAULT);
        total += iov[i].iov_len;
    }
    return total;
}
/* A native connection failure is Linux's single sk_err after tcp_done: the
 * first of recv, send and SO_ERROR to report it consumes it, then recv sees
 * end of input and send EPIPE. Adapter-side failures stay sticky for both. */
static ssize_t io_error(struct socket_state *s, int sending)
{
    if (!s->reset) return fail(s->terminal);
    int e = s->error;
    s->error = 0;
    sync_epoll((int)(s - sockets));
    return e ? fail(e) : sending ? fail(EPIPE) : 0;
}
/* Pushes up to `rest` bytes of iov, from byte `skip` on, behind the first push
 * of a send. A push tells only after the next poll that native refused it, when
 * later ones may be on the wire: the caller has asked for the room, which only
 * the pushes themselves use up until then. Returns the bytes taken. */
static size_t push_more(int fd, const struct iovec *iov, size_t skip, size_t rest, size_t mss)
{
    size_t done = 0;
    while (done < rest && more_count < SEND_SEGMENTS - 1) {
        size_t n = rest - done < mss ? rest - done : mss;
        demi_sgaseg_t tx;
        if (allocate_tx(&tx, n)) break;
        for (size_t copied = 0; copied < n; ) {
            while (skip >= iov->iov_len) skip -= iov++->iov_len;
            size_t bytes = iov->iov_len - skip < n - copied ? iov->iov_len - skip : n - copied;
            memcpy((char *)tx.data_buf_ptr + copied, (char *)iov->iov_base + skip, bytes);
            copied += bytes;
            skip += bytes;
        }
        struct token push = {0};
        int e = submit_push(&push, fd, &tx);
        /* As for the first push, but the segments before this one were taken. */
        if (e) { sockets[fd].tx_uncertain = 1; terminal(&sockets[fd], e); break; }
        more_pushes[more_count].fd = fd;
        more_pushes[more_count].push = push;
        more_pushes[more_count++].tx = tx;
        ++sockets[fd].more;
        done += n;
    }
    return done;
}
/* Up to `total` unread bytes; the segments end where the peer's frames did. */
static size_t take_rx(struct socket_state *s, const struct iovec *iov, size_t total, int peek)
{
    uint32_t segment = s->rx_segment;
    size_t offset = s->offset, done = 0, filled = 0;
    while (done < total && segment < s->rx.sga_numsegs) {
        size_t left = s->rx.segments[segment].data_len_bytes - offset;
        if (!left) { ++segment; offset = 0; continue; }
        while (filled == iov->iov_len) { ++iov; filled = 0; }
        size_t bytes = iov->iov_len - filled < left ? iov->iov_len - filled : left;
        memcpy((char *)iov->iov_base + filled, (char *)s->rx.segments[segment].data_buf_ptr + offset, bytes);
        filled += bytes;
        offset += bytes;
        done += bytes;
    }
    if (peek) return done;
    while (segment < s->rx.sga_numsegs && offset == s->rx.segments[segment].data_len_bytes) { ++segment; offset = 0; }
    s->rx_segment = segment;
    s->offset = offset;
    return done;
}
static ssize_t io(int fd, const struct iovec *iov, size_t count, int flags, int sending)
{
    int allowed = MSG_DONTWAIT | (sending ? MSG_NOSIGNAL : MSG_PEEK);
    if (flags & ~allowed) return fail(EOPNOTSUPP);
    ssize_t total = vectors(iov, count);
    if (total < 0) return -1;
    struct socket_state *s = lookup(fd); if (!s) return -1;
#ifdef MUX_LATENCY_TRACE
    uint64_t t_enter = (mux_trace_tls && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
    if (s->terminal) return io_error(s, sending);
    if (sending && s->wr_shut) return fail(EPIPE);
    if (!s->connected) return fail(s->connect.pending ? EAGAIN : ENOTCONN);
    if (!total) return 0;
    size_t n = total;
    if (sending) {
        size_t rest = 0, mss = 0, room;
        if (tx_open(s)) {
            /* The push completes only in a poll: drive the stack once. */
            if (mux_sync()) return -1;
            if (s->terminal) return io_error(s, 1);
            if (tx_open(s)) return fail(EAGAIN);
        }
        if (result(demi_tcp_mss(fd, &mss))) return -1;
        if (!mss || mss > 65535) return fail(EPROTO);
        if (n > mss) {
            size_t segments = (n - 1) / mss;
            if (more_count && more_count + segments > SEND_SEGMENTS - 1) {
                if (mux_sync()) return -1;
                if (s->terminal) return io_error(s, 1);
            }
        }
        /* Only what the send buffer has room for: native refuses a push beyond
         * it. Without room the stack runs once, as above. */
        for (int polled = 0;; polled = 1) {
            if (result(demi_tcp_send_room(fd, &room))) return -1;
            if (room) break;
            if (polled) return fail(EAGAIN);
            if (mux_sync()) return -1;
            if (s->terminal) return io_error(s, 1);
        }
        if (n > room) n = room < mss ? room : room - room % mss;
        if (n > mss) {
            rest = n - mss;
            n = mss;
        }
        if (allocate_tx(&s->tx, n)) return -1;
        for (size_t i = 0, done = 0; done < n; ++i) {
            size_t bytes = iov[i].iov_len < n - done ? iov[i].iov_len : n - done;
            if (bytes) memcpy((char *)s->tx.data_buf_ptr + done, iov[i].iov_base, bytes);
            done += bytes;
        }
        int e = submit_push(&s->push, fd, &s->tx);
        if (e) {
            /* A submission error can occur after send: preserve ownership,
             * mark terminal, never retry or report bytes completed. */
            s->tx_uncertain = 1;
            terminal(s, e);
            return fail(e);
        }
        s->tx_accepted = 1;
        if (rest) n += push_more(fd, iov, n, rest, mss);
        sync_epoll(fd);
        /* Accepted into bounded adapter buffers, not native completion. */
    } else {
        if (arm(s, fd) < 0) return -1;
        if (!s->rx.sga_numsegs) return s->eof ? 0 : fail(EAGAIN);
        n = take_rx(s, iov, n, flags & MSG_PEEK);
        if (!(flags & MSG_PEEK) && s->rx_segment == s->rx.sga_numsegs) {
            if (free_sga(&s->rx)) terminal(s, errno);
            sync_epoll(fd);
        }
    }
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && n > 0 && !(flags & MSG_PEEK)) {
        if (sending) mux_trace_on_send(mux_trace_tls, fd, (ssize_t)n, t_enter);
        else mux_trace_on_recv(mux_trace_tls, fd, (ssize_t)n, t_enter);
    }
#endif
    return n;
}
ssize_t mux_recv(int fd, void *buf, size_t n, int flags)
{ struct iovec iov = {buf, n}; return io(fd, &iov, 1, flags, 0); }
ssize_t mux_send(int fd, const void *buf, size_t n, int flags)
{ struct iovec iov = {(void *)buf, n}; return io(fd, &iov, 1, flags, 1); }
ssize_t mux_read(int fd, void *buf, size_t n) { return mux_recv(fd, buf, n, 0); }
ssize_t mux_write(int fd, const void *buf, size_t n) { return mux_send(fd, buf, n, 0); }
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{ return count < 0 ? fail(EINVAL) : io(fd, iov, count, 0, 0); }
ssize_t mux_writev(int fd, const struct iovec *iov, int count)
{ return count < 0 ? fail(EINVAL) : io(fd, iov, count, 0, 1); }
ssize_t mux_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len)
{
    if (addr || len) return fail(EOPNOTSUPP);
    return mux_send(fd, buf, n, flags);
}
ssize_t mux_recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *addr, socklen_t *len)
{
    if (addr && !len) return fail(EFAULT);
    if (addr && mux_getpeername(fd, addr, len)) return -1;
    return mux_recv(fd, buf, n, flags);
}
static ssize_t message(int fd, struct msghdr *msg, int flags, int sending)
{
    if (!msg) return fail(EFAULT);
    if (msg->msg_control || msg->msg_controllen) return fail(EOPNOTSUPP);
    if (!msg->msg_name && msg->msg_namelen) return fail(EINVAL);
    if (sending && msg->msg_name) return fail(EOPNOTSUPP);
    if (vectors(msg->msg_iov, msg->msg_iovlen) < 0) return -1;
    if (!sending && msg->msg_name && mux_getpeername(fd, msg->msg_name, &msg->msg_namelen)) return -1;
    ssize_t rc = io(fd, msg->msg_iov, msg->msg_iovlen, flags, sending);
    if (rc >= 0 && !sending) { msg->msg_flags = 0; msg->msg_controllen = 0; }
    return rc;
}
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!msg) return fail(EFAULT);
    struct msghdr copy = *msg; return message(fd, &copy, flags, 1);
}
ssize_t mux_recvmsg(int fd, struct msghdr *msg, int flags) { return message(fd, msg, flags, 0); }
static int epoll_fd(int ep)
{
    if (ready()) return -1;
    return ep >= 0 && ep < EP_COUNT && epolls[ep].used ? 0 : fail(EBADF);
}
int mux_epoll_create1(int flags)
{
    if (flags & ~EPOLL_CLOEXEC) return fail(EINVAL);
    if (ready()) return -1;
    for (int i = 0; i < EP_COUNT; ++i) if (!epolls[i].used) {
        epolls[i].used = 1; epolls[i].cloexec = !!flags; return i;
    }
    return fail(EMFILE);
}
int mux_epoll_create(int size) { return size <= 0 ? fail(EINVAL) : mux_epoll_create1(0); }
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *event)
{
    if (op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD && op != EPOLL_CTL_DEL) return fail(EINVAL);
    if (op != EPOLL_CTL_DEL && !event) return fail(EFAULT);
    if (op != EPOLL_CTL_DEL && (event->events & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)))
        return fail(EOPNOTSUPP);
    if (epoll_fd(ep) || !lookup(fd)) return -1;
    int member = epolls[ep].member[fd];
    if (op == EPOLL_CTL_ADD && member) return fail(EEXIST);
    if (op != EPOLL_CTL_ADD && !member) return fail(ENOENT);
    if (op == EPOLL_CTL_DEL) {
        epoll_remove(ep, fd);
        return 0;
    }
    if (op == EPOLL_CTL_ADD) {
        epolls[ep].member[fd] = 1;
        epolls[ep].member_pos[fd] = (uint16_t)epolls[ep].member_count;
        epolls[ep].member_fds[epolls[ep].member_count++] = (uint16_t)fd;
        sockets[fd].ep_mask |= UINT64_C(1) << ep;
    }
    epolls[ep].interest[fd] = *event;
    sync_epoll_one(ep, fd);
    return 0;
}
static int arm_epoll(int ep)
{
    for (int i = 0, rem = epolls[ep].unarmed_count; i < epolls[ep].unarmed_count && rem > 0; --rem) {
        int fd = epolls[ep].unarmed_fds[i];
        struct socket_state *s = &sockets[fd];
        /* Local accept admission exhaustion must not starve existing qds. */
        int accept_full = s->listener && s->accepted < 0 && !s->accept.pending &&
                          admitted == QLIMIT - QBASE;
        if (!accept_full) {
            if (arm(s, fd) < 0 && !s->terminal) return -1;
        }
        if (i < epolls[ep].unarmed_count && epolls[ep].unarmed_fds[i] == fd) ++i;
    }
    return 0;
}
static uint64_t now_ms(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
int mux_epoll_wait(int ep, struct epoll_event *events, int count, int timeout)
{
    if (count <= 0 || count > INT_MAX / (int)sizeof(*events)) return fail(EINVAL);
    if (!events) return fail(EFAULT);
    if (epoll_fd(ep)) return -1;
    uint64_t start = now_ms();
    do {
        if (arm_epoll(ep) || mux_sync()) {
#ifdef MUX_LATENCY_TRACE
            if (mux_trace_tls && timeout != 0) {
                int saved = errno;
                mux_trace_idle_exit(mux_trace_tls);
                errno = saved;
            }
#endif
            return -1;
        }
        int n = epolls[ep].ready_count;
        if (n) {
            int found = 0;
            int cursor = epolls[ep].cursor % n;
            for (int i = 0; i < n && found < count; ++i) {
                int idx = (cursor + i) % n;
                int fd = epolls[ep].ready_fds[idx];
                struct socket_state *s = &sockets[fd];
                uint32_t interest = epolls[ep].interest[fd].events;
                uint32_t mask = readiness(s) & (interest | EPOLLERR | EPOLLHUP);
                if (!mask) continue;
                events[found] = epolls[ep].interest[fd]; events[found++].events = mask;
                epolls[ep].cursor = (idx + 1) % n;
            }
            if (found) {
#ifdef MUX_LATENCY_TRACE
                if (mux_trace_tls) mux_trace_on_epoll_poll_ret(mux_trace_tls, found);
#endif
                return found;
            }
        }
#ifdef MUX_LATENCY_TRACE
        if (mux_trace_tls) mux_trace_on_epoll_poll_ret(mux_trace_tls, 0);
#endif
    } while (timeout < 0 || now_ms() - start < (uint64_t)timeout);
#ifdef MUX_LATENCY_TRACE
    if (mux_trace_tls && timeout != 0) mux_trace_idle_exit(mux_trace_tls);
#endif
    return 0;
}
int mux_listen_postprocess(int fd) { return lookup(fd) ? 0 : -1; }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init)
{
    if (!init || init->index) return fail(EINVAL);
    return epoll_fd(ep) ? -1 : mux_listen_postprocess(fd);
}
int mux_epoll_timeout(int timeout) { return timeout; }
int mux_getcpu_index(void) { return ready() ? -1 : 0; }
int mux_getcpu(void) { return ready() ? -1 : sched_getcpu(); }
int mux_setport_affinity(int cpu, int port) { (void)cpu; (void)port; return fail(EOPNOTSUPP); }
#endif
