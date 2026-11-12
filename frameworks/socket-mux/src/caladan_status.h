#ifndef SOCKET_MUX_CALADAN_STATUS_H
#define SOCKET_MUX_CALADAN_STATUS_H
#include <errno.h>
#include <stdbool.h>
#include <runtime/tcp.h>

/* tcp_get_status() of connection <c>, which is -EINPROGRESS in every state
 * before ESTABLISHED. tcp_queue_recv() queues a passive connection for
 * tcp_accept() as soon as tcp_rx_listener() has answered its SYN, in
 * SYN_RECEIVED, while Linux accepts only established ones: an <accepted>
 * connection is never in progress. -EINPROGRESS stays an own dial's SYN_SENT
 * (SO_ERROR reports it there; HAProxy's net_connect_status relies on that). */
static inline int caladan_conn_status(tcpconn_t *c, bool accepted)
{
    int status = tcp_get_status(c);
    return accepted && status == -EINPROGRESS ? 0 : status;
}

/* getpeername() of connection <c>: 0 when it names the peer, else -errno.
 * The peer address is set at tcp_conn_attach(), but like Linux an own dial
 * in SYN_SENT has no peer yet (ENOTCONN). A failed or send-closed connection
 * reports its tcp_get_status() error. */
static inline int caladan_peer_status(tcpconn_t *c, bool accepted)
{
    int status = caladan_conn_status(c, accepted);
    return status == -EINPROGRESS ? -ENOTCONN : status;
}
#endif
