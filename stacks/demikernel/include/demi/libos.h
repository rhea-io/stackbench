// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#ifndef DEMI_LIBOS_H_IS_INCLUDED
#define DEMI_LIBOS_H_IS_INCLUDED

#include <demi/types.h>
#include <stddef.h>

#ifdef __linux__
#include <sys/socket.h>
#endif

#ifdef _WIN32
#include <winsock.h>
typedef int socklen_t;
#endif

#ifdef __cplusplus
extern "C"
{
#endif

    /**
     * @brief Initializes Demikernel.
     *
     * @param argc Number of arguments.
     * @param argv Argument values.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_init(int argc, char *const argv[]);

    /**
     * @brief Creates a new memory I/O queue.
     *
     * @param memqd_out Storage location for the memory I/O queue descriptor
     * @param name      Name of the target memory I/O queue.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_create_pipe(int *memqd_out, const char *name);

    /**
     * @brief Opens an existing memory I/O queue.
     *
     * @param memqd_out Storage location for the memory I/O queue descriptor
     * @param name      Name of the target memory I/O queue.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_open_pipe(int *memqd_out, const char *name);

    /**
     * @brief Creates a socket I/O queue.
     *
     * @param sockqd_out Storage location for the socket I/O queue descriptor.
     * @param domain     Communication domain for the new socket.
     * @param type       Type of the socket.
     * @param protocol   Communication protocol for the new socket.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_socket(int *sockqd_out, int domain, int type, int protocol);

    /**
     * @brief Sets as passive a socket I/O queue.
     *
     * @param sockqd  I/O queue descriptor of the target socket.
     * @param backlog Maximum length for the queue of pending connections.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_listen(int sockqd, int backlog);

    /**
     * @brief Binds an address to a socket I/O queue.
     *
     * @param sockqd I/O queue descriptor of the target socket.
     * @param addr   Bind address.
     * @param size   Effective size of the socket address data structure.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_bind(int sockqd, const struct sockaddr *addr, socklen_t size);

    /**
     * @brief Asynchronously accepts a connection request on a socket I/O queue.
     *
     * @param qt_out Store location for I/O queue token.
     * @param sockqd I/O queue descriptor of the target socket.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_accept(demi_qtoken_t *qt_out, int sockqd);

    /**
     * @brief Asynchronously initiates a connection on a socket I/O queue.
     *
     * @param qt_out Store location for I/O queue token.
     * @param sockqd I/O queue descriptor of the target socket.
     * @param addr   Address of remote host.
     * @param size   Effective size of the socked address data structure.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_connect(demi_qtoken_t *qt_out, int sockqd, const struct sockaddr *addr, socklen_t size);

    /**
     * @brief Closes an I/O queue descriptor.
     *
     * @param qd Target I/O queue descriptor.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_close(int qd);

    /* Single native progress pass; no wait or background thread. Positive errno on failure. */
    extern int demi_poll(void);
    /* Non-polling completion check for a queue token: writes *qr_out and returns 0 if already completed,
     * EAGAIN if still pending, or positive errno on failure. */
    extern int demi_try_wait(demi_qresult_t *qr_out, demi_qtoken_t qt);
    /* Copies up to max_qts already-completed operation queue tokens into qts_out
     * without polling or consuming them, writing the count to *count_out.
     * Returns 0 on success or positive errno on failure. */
    extern int demi_ready_qtokens(demi_qtoken_t *qts_out, size_t max_qts, size_t *count_out);
    /* TCP/IPv4 address queries: copy at most *len bytes, return the full address size in *len. */
    extern int demi_getsockname(int qd, struct sockaddr *addr, socklen_t *len);
    extern int demi_getpeername(int qd, struct sockaddr *addr, socklen_t *len);
    /* Remote advertised MSS of an established TCP connection. Positive errno on failure. */
    extern int demi_tcp_mss(int qd, size_t *mss);
    /* Bytes that pushes on an established TCP connection are sure to be taken for until the next poll, together: what
     * is left of its send buffer, which counts unsent and unacknowledged data. Always 0 if catnip.yaml sets no
     * send_buffer_size, as a push may then fail with EBUSY after any number of others. A push longer than the MSS isn't
     * cut into segments: the caller has to. Positive errno on failure. */
    extern int demi_tcp_send_room(int qd, size_t *room);
    /* Shuts down the sending direction of a connected TCP socket: SHUT_WR queues a FIN after all data already
     * accepted for sending; the socket keeps receiving until the peer's FIN. Repeated SHUT_WR returns 0. SHUT_RD and
     * SHUT_RDWR return ENOTSUP; other values EINVAL. Positive errno on failure. */
    extern int demi_shutdown(int qd, int how);
    /* Only SOL_SOCKET/SO_LINGER is supported, with lingering off or {1, 0}: closing the socket then aborts its
     * connection with a reset instead of sending a FIN. Positive errno on failure. */
    extern int demi_setsockopt(int qd, int level, int optname, const void *optval, socklen_t optlen);

    /**
     * @brief Asynchronously pushes a scatter-gather array to an I/O queue.
     *
     * @param qt_out Store location for I/O queue token.
     * @param qd     Target I/O queue descriptor.
     * @param sga    Scatter-gather array to push.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_push(demi_qtoken_t *qt_out, int qd, const demi_sgarray_t *sga);

    /**
     * @brief Asynchronously pushes a scatter-gather array to a socket I/O queue.
     *
     * @param qt_out    Store location for I/O queue token.
     * @param sockqd    I/O queue descriptor of the target socket.
     * @param sga       Scatter-gather array to push.
     * @param dest_addr Address of destination host.
     * @param size      Effective size of the socked address data structure.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_pushto(demi_qtoken_t *qt_out, int sockqd, const demi_sgarray_t *sga,
                           const struct sockaddr *dest_addr, socklen_t size);

    /**
     * @brief Asynchronously pops a scatter-gather array from an I/O queue.
     *
     * @param qt_out Store location for I/O queue token.
     * @param qd     Target I/O queue descriptor.
     *
     * @return On successful completion, zero is returned. On failure, a positive error code is returned instead.
     */
    extern int demi_pop(demi_qtoken_t *qt_out, int qd);

#ifdef __cplusplus
}
#endif

#endif /* DEMI_LIBOS_H_IS_INCLUDED */
