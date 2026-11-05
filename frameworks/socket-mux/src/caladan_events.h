#ifndef SOCKET_MUX_CALADAN_EVENTS_H
#define SOCKET_MUX_CALADAN_EVENTS_H
#include <errno.h>
#include <poll.h>
#include <sys/epoll.h>
#include <runtime/tcp.h>

/* Epoll events for native readiness <native> of connection <c> (NULL for a
 * listener) registered with <interest>. Caladan sets POLLHUP as soon as its
 * own sending side closes (tcp_conn_shutdown_tx); Linux reports EPOLLHUP only
 * once both directions are shut. Native POLLRDHUP marks a shut receive side:
 * the peer's FIN once read, a local SHUT_RD, and every failure, since
 * tcp_conn_fail (reset, refusal, timeout, abort) shuts it before POLLHUP. The
 * status cannot decide HUP: it is -EPIPE after a clean local SHUT_WR, which is
 * no error either (Linux reports none). tcp_conn_fail never records EPIPE, so
 * every failure keeps ERR. */
static inline unsigned int caladan_epoll_events(unsigned int native, tcpconn_t *c,
                                                unsigned int interest)
{
    unsigned int mask = native;
    /* Installation reports RDHUP but not IN on an already empty EOF.
     * Preserve readable EOF even after TCP clears POLLIN while draining. */
    if (mask & POLLRDHUP) mask |= POLLIN;
    if (c && (mask & (POLLOUT | POLLHUP))) {
        if (!(mask & POLLRDHUP)) mask &= ~POLLHUP;
        int status = tcp_get_status(c);
        if (status) {
            /* Hides <status> so that GCC cannot merge the -EPIPE test with
             * the zero test (as lea/and): status 0 stays a single test. */
            __asm__("" : "+r"(status));
            if (status != -EINPROGRESS && status != -EPIPE) mask |= POLLERR;
        }
    }
    return mask & (interest | EPOLLERR | EPOLLHUP);
}
#endif
