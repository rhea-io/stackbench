#include "iperf_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include "iperf.h"
#include "iperf_api.h"
#include "iperf_worker.h"
#include "net.h"

int iperf_native_sockets = 1;
volatile sig_atomic_t iperf_interrupted;
static const char stream_key;

struct iperf_stream *iperf_worker_stream(void)
{
    struct iperf_stream **slot = mux_worker_local(&stream_key, sizeof(*slot));
    return slot ? *slot : NULL;
}

int iperf_optional_sockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    if (mux_setsockopt(fd, level, option, value, len) == 0)
        return 0;
    int error = mux_errno();
    /* Only implicit defaults use this helper, never requested tuning. */
    if (error == ENOPROTOOPT || error == EOPNOTSUPP || error == ENOTSUP)
        return 0;
    errno = error;
    return -1;
}

int iperf_socket_buffer(int fd, int option, int requested, int *actual)
{
    socklen_t len = sizeof(*actual);
    if (mux_getsockopt(fd, SOL_SOCKET, option, actual, &len) == 0)
        return 0;
    int error = mux_errno();
    if (!requested && (error == ENOPROTOOPT || error == EOPNOTSUPP || error == ENOTSUP)) {
        *actual = -1; /* Unknown, not a fabricated buffer size. */
        return 0;
    }
    errno = error;
    return -1;
}

int iperf_worker_validate(struct iperf_test *test)
{
    /* Probe descriptor semantics, not a stack name. There is currently no mux
     * network-feature capability bitmap. Native-fd backends retain extensions. */
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        errno = mux_errno();
        i_errno = IEINITTEST;
        return -1;
    }
    iperf_native_sockets = mux_fd_kind(fd) == 0;
    mux_close(fd);
    if (!iperf_native_sockets) {
        test->sender_has_retransmits = 0;
        if (test->protocol->id != Ptcp || test->zerocopy || test->settings->trunc ||
            test->settings->domain == AF_INET6) {
            fprintf(stderr, "iperf: this socket provider supports only IPv4 TCP copy I/O (no UDP/SCTP/zerocopy/truncation)\n");
            goto unsupported;
        }
        if (test->settings->domain == AF_UNSPEC)
            test->settings->domain = AF_INET;
    }
    if (!(mux_worker_capabilities() & MUX_WORKER_BLOCKING_CALLS) &&
        (test->diskfile_name || (getenv("EVALSYNC_EXPERIMENT_ID") && getenv("EVALSYNC_CLIENT_ID")))) {
        fprintf(stderr, "iperf: file transfer and configured evalsync require blocking-call workers\n");
        goto unsupported;
    }
    if (!(mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS)) {
        if (test->daemon || test->affinity != -1 || test->server_affinity != -1) {
            fprintf(stderr, "iperf: daemon and affinity options require native workers\n");
            goto unsupported;
        }
#ifdef HAVE_SSL
        if (test->settings->client_username || test->settings->client_rsa_pubkey ||
            test->server_rsa_private_key || test->server_authorized_users || test->settings->authtoken) {
            fprintf(stderr, "iperf: authentication requires native TLS workers\n");
            goto unsupported;
        }
#endif
    }
    return 0;
unsupported:
    errno = ENOTSUP;
    i_errno = IEUNIMP;
    return -1;
}

static void stream_run(struct mux_worker *worker, void *arg)
{
    struct iperf_stream *sp = arg;
    struct iperf_stream **slot = mux_worker_local(&stream_key, sizeof(*slot));
    if (!slot) {
        sp->worker_error = mux_errno();
        return; /* Joiner still owns the undelivered token. */
    }
    int fd = mux_socket_acquire(sp->transfer);
    if (fd < 0) {
        sp->worker_error = mux_errno();
        return;
    }
    sp->transfer = NULL;
    *slot = sp;
    mux_worker_ready(worker);
    while (!sp->done && !sp->test->done) {
        struct pollfd pfd = { .fd = fd, .events = sp->sender ? POLLOUT : POLLIN };
        int rc = mux_poll(&pfd, 1, 100);
        if (rc < 0) {
            int error = mux_errno();
            if (error == EINTR) continue;
            sp->worker_error = error;
            break;
        }
        if (rc && !sp->done && !sp->test->done) {
            rc = sp->sender ? iperf_send_mt(sp) : iperf_recv_mt(sp);
            if (rc < 0) {
                if (!sp->worker_error)
                    sp->worker_error = EIO;
                break;
            }
        }
        mux_worker_yield();
    }
    *slot = NULL;
    /* The queue-owned token survives worker exit. Controller is the closer. */
    if (mux_socket_release(fd, &sp->transfer) < 0) {
        sp->worker_error = mux_errno();
        mux_close(fd);
        sp->socket_closed = 1;
    }
}

int iperf_worker_start(struct iperf_stream *sp)
{
    if (setnonblocking(sp->socket, 1) < 0)
        return -1;
    if (mux_socket_release(sp->socket, &sp->transfer) < 0) {
        errno = mux_errno();
        return -1;
    }
    FD_CLR(sp->socket, &sp->test->read_set);
    FD_CLR(sp->socket, &sp->test->write_set);
    struct mux_worker_config config = { .cpu = -1, .index = sp->id, .arg = sp };
    int rc = mux_worker_spawn(&sp->worker, &config, stream_run);
    if (rc < 0) {
        /* No child accepted the token: discard, never leak it on spawn failure. */
        mux_socket_discard(sp->transfer);
        sp->transfer = NULL;
        sp->socket = -1;
        errno = -rc;
        return -1;
    }
    return 0;
}

int iperf_worker_stop(struct iperf_stream *sp)
{
    sp->done = 1;
    int rc = 0;
    if (sp->worker) {
        rc = mux_worker_join(sp->worker);
        sp->worker = NULL;
    }
    if (sp->transfer && rc < 0) {
        /* Initialization failed before readiness: no child received this fd. */
        mux_socket_discard(sp->transfer);
        sp->transfer = NULL;
        sp->socket = -1;
    }
    if (sp->transfer) {
        int fd = mux_socket_acquire(sp->transfer);
        if (fd < 0) {
            errno = mux_errno();
            return -1;
        }
        sp->transfer = NULL;
        sp->socket = fd;
    }
    if (rc < 0 || sp->worker_error) {
        errno = sp->worker_error ? sp->worker_error : -rc;
        return -1;
    }
    return 0;
}

void iperf_stream_close(struct iperf_stream *sp)
{
    iperf_worker_stop(sp);
    if (sp->socket >= 0 && !sp->socket_closed) {
        FD_CLR(sp->socket, &sp->test->read_set);
        FD_CLR(sp->socket, &sp->test->write_set);
        mux_close(sp->socket);
        sp->socket_closed = 1;
    }
}

/* Signals only set a flag; never longjmp between native/green stacks. */
int iperf_control_select(struct iperf_test *test, fd_set *readfds, fd_set *writefds,
                         struct timeval *timeout)
{
    if (iperf_interrupted) {
        struct iperf_stream *sp;
        test->done = 1;
        SLIST_FOREACH(sp, &test->streams, streams)
            iperf_worker_stop(sp);
        iperf_got_sigend(test);
    }
    struct timeval bounded = { .tv_sec = 0, .tv_usec = 100000 };
    if (timeout && !timeout->tv_sec && timeout->tv_usec < bounded.tv_usec)
        bounded = *timeout;
    int rc = mux_select(test->max_fd + 1, readfds, writefds, NULL, &bounded);
    if (rc < 0) errno = mux_errno();
    return rc;
}
