/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * rdma_mux.h - socket-mux's C ABI over xylem-rdma: byte streams over RDMA
 * SEND and RECV on reliable connections. Servers only: nothing connects.
 *
 * Configuration. rdma_mux_init reads a JSON file (socket-mux takes its path
 * from the environment variable RDMA_MUX_CONFIG):
 *
 *   {"address": "198.18.0.1", "max_connections": 384, "slots": 64,
 *    "max_message": 4096, "wait_limit": 65536, "send_buffers": 30720,
 *    "close_timeout_ms": 2000}
 *
 * "address" (IPv4, on the RDMA device to use) and "max_connections" are
 * required, the others default to the engine's (xylem_rdma::Config, which
 * explains them); unknown keys are errors. The engine registers all buffers
 * at rdma_mux_thread_init, max_connections * (slots + 3) of max_message bytes
 * to receive into among them, and fails if the device or RLIMIT_MEMLOCK allows
 * less. A closed connection counts among max_connections until its close is
 * complete. The queue pair of one whose peer didn't confirm everything stays
 * 4 s longer, so the device can have more of them than max_connections
 * meanwhile. While all places are taken, new clients are refused: stderr says
 * so once, as the last one is taken for the first time. Every failure of the
 * initialization is described on stderr.
 *
 * Execution. There is no thread but the caller's. One thread, the worker,
 * calls rdma_mux_thread_init; a second one gets -EBUSY. The engine works only
 * inside the worker's calls: rdma_mux_epoll_wait and rdma_mux_sync, calls on
 * blocking sockets, and a write that is refused at first. epoll_wait polls
 * without sleeping until something is ready or the timeout passes (-1:
 * for ever). A signal doesn't end it: its handler runs, and there is no
 * -EINTR.
 *
 * Descriptors are small non-negative integers of the worker's own namespace,
 * not Linux descriptors. Any other thread's calls fail with -ENOTSUP.
 *
 * Sockets: AF_INET SOCK_STREAM (SOCK_NONBLOCK and SOCK_CLOEXEC accepted,
 * protocol 0 or IPPROTO_TCP). bind takes INADDR_ANY, which becomes the
 * configured address, or that address. A backlog above
 * net.rdma_ucm.max_backlog is cut to it, which is told on stderr. An accepted
 * socket takes its listener's options. Each byte is copied once in read and
 * once in write. write takes what the engine has room for, at least a byte,
 * or fails with -EAGAIN; on a blocking socket it waits for the first byte
 * only, so its count can be short there too. shutdown knows SHUT_WR.
 * close sends what was written, then ends the stream, in later calls and for
 * at most close_timeout; with SO_LINGER {1, 0} it breaks the connection off.
 * There is no keepalive: a peer whose host dies is noticed only once something
 * is sent to it.
 *
 * Options: SO_ERROR (read and cleared), SO_TYPE, SO_REUSEADDR and SO_REUSEPORT
 * (accepted and reported, without effect), SO_LINGER ({0, n} and {1, 0};
 * {1, n} is -EOPNOTSUPP), TCP_NODELAY (always 1; 0 is -EOPNOTSUPP). Others are
 * -ENOPROTOOPT.
 *
 * epoll: one instance per worker (a second is -EMFILE). EPOLLIN, EPOLLOUT,
 * EPOLLET and, only together with EPOLLIN, EPOLLRDHUP; any other bit,
 * EPOLLONESHOT and EPOLLEXCLUSIVE among them, is -EINVAL. EPOLLIN is
 * for bytes, the peer's end, a failure, or a connection to accept. A broken
 * connection has EPOLLHUP, and EPOLLERR until its error was returned once, by
 * SO_ERROR or by a read or write. After shutdown there is no EPOLLOUT. Once
 * both ends have ended there is EPOLLHUP, but unlike Linux's only with EPOLLIN:
 * the engine tells the peer's end together with the bytes before it.
 * With EPOLLET each event has only what is new, and EPOLLIN comes again after
 * any read or accept if something is left or arrives: at least the events Linux
 * gives, but none for bytes that arrive while a reported EPOLLIN was not
 * followed by a read.
 *
 * Errors. Functions return >= 0, or -errno; the thread's errno is undefined
 * after a call. A broken connection's read returns what arrived, then the
 * error once, then 0; its write the error once, then -EPIPE:
 *
 *   the peer disconnected without ending its stream           -ECONNRESET
 *   the peer's device doesn't answer                          -ETIMEDOUT
 *   the peer had no buffer for a message                      -ENOBUFS
 *   the peer broke the wire format                            -EPROTO
 *   this side's device or a system call failed                -EIO
 *
 * All but the first are described on stderr. When the device itself fails,
 * epoll_wait and sync return -ENETDOWN from then on.
 *
 * rdma_mux_thread_fini closes what is open, completes every close, and prints
 * one line of counts, with what was cut off.
 */
#ifndef RDMA_MUX_H
#define RDMA_MUX_H

#include <stddef.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

int rdma_mux_init(const char *config_path);
int rdma_mux_fini(void);
int rdma_mux_thread_init(void);
int rdma_mux_thread_fini(void);

int rdma_mux_socket(int domain, int type, int protocol);
int rdma_mux_bind(int fd, const struct sockaddr *a, socklen_t n);
int rdma_mux_listen(int fd, int backlog);
int rdma_mux_accept(int fd, struct sockaddr *a, socklen_t *n, int flags);
ssize_t rdma_mux_read(int fd, void *b, size_t n);
ssize_t rdma_mux_readv(int fd, const struct iovec *v, int c);
ssize_t rdma_mux_write(int fd, const void *b, size_t n);
ssize_t rdma_mux_writev(int fd, const struct iovec *v, int c);
int rdma_mux_shutdown(int fd, int how);
int rdma_mux_close(int fd);
int rdma_mux_setsockopt(int fd, int level, int name, const void *v, socklen_t n);
int rdma_mux_getsockopt(int fd, int level, int name, void *v, socklen_t *n);
int rdma_mux_getsockname(int fd, struct sockaddr *a, socklen_t *n);
int rdma_mux_getpeername(int fd, struct sockaddr *a, socklen_t *n);
int rdma_mux_get_nonblocking(int fd);
int rdma_mux_set_nonblocking(int fd, int on);

int rdma_mux_epoll_create(void);
int rdma_mux_epoll_ctl(int epfd, int op, int fd, const struct epoll_event *e);
int rdma_mux_epoll_wait(int epfd, struct epoll_event *ev, int max, int timeout_ms);

/* One round of the engine's work. */
int rdma_mux_sync(void);

#ifdef __cplusplus
}
#endif

#endif /* RDMA_MUX_H */
