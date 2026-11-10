/*
 * ntcp_mux.h - socket-mux's C ABI over the ntcp TCP stack.
 *
 * Configuration. ntcp_mux_init reads a JSON file (socket-mux takes its path
 * from the environment variable NTCP_MUX_CONFIG):
 *
 *   {"io": "dpdk" | "loopback-pair", "pci": "0000:00:03.0",
 *    "addresses": ["198.18.0.1"], "prefix_len": 24, "gateway": "198.18.0.2",
 *    "mtu": 1500, "cpus": [0], "max_connections": 1024, "eal_args": []}
 *
 * "io", "addresses", "prefix_len", "mtu" and "max_connections" are required;
 * "pci" is required for, and only allowed with, "dpdk"; "gateway", "cpus" and
 * "eal_args" are optional; unknown keys are errors. There is one owner per
 * address, and owner i is pinned to cpus[i] when "cpus" is given. With
 * "dpdk", ntcp_mux_init starts EAL with
 * "-a <pci>,dv_flow_en=1 --in-memory --lcores=0@<cpus[0]>" and eal_args
 * (the first CPU the caller may run on without "cpus"), restoring the
 * caller's CPU affinity afterwards, and one port with a queue pair per owner
 * whose address is steered to it; the port is not isolated and ntcp answers
 * ARP itself. "loopback-pair" is for tests only: exactly two addresses,
 * owners 0 and 1 joined by an AF_UNIX datagram socketpair that carries raw
 * IPv4 packets. Every initialization failure is described on stderr.
 *
 * Execution. There is no stack thread and no daemon. Each owner thread calls
 * ntcp_mux_thread_init(owner) once; that builds its own ntcp Network, which
 * only that thread's calls drive. ntcp_mux_epoll_wait and ntcp_mux_sync first
 * flush pending writes, then drive the Network and take its events until a
 * registration is ready or the timeout passes (0: one pass, -1: forever;
 * ntcp_mux_sync makes one pass). Blocking calls drive the Network until they
 * complete. A write that ntcp accepts is driven onto the wire at once only if
 * it is the first since the last flush; later ones wait for the next
 * ntcp_mux_epoll_wait, ntcp_mux_sync, ntcp_mux_shutdown or ntcp_mux_close, or
 * the next blocking wait, so a round of writes costs two transmit passes.
 *
 * Descriptors. Sockets and epoll instances are small non-negative integers in
 * a namespace of the owner thread alone: they are not Linux descriptors, and
 * another owner's numbers name other objects. A call from a thread that is
 * not an initialized owner fails with -ENOTSUP.
 *
 * Sockets: AF_INET SOCK_STREAM only (SOCK_NONBLOCK and SOCK_CLOEXEC accepted,
 * protocol 0 or IPPROTO_TCP). bind takes INADDR_ANY or the owner's address,
 * else -EADDRNOTAVAIL; port 0 picks a free port (61000-65535), as does listen
 * on an unbound socket; connect on an unbound socket takes a port from
 * 49152-60999. A listen backlog is clamped to 1..max_connections. A
 * nonblocking connect returns -EINPROGRESS and completes through EPOLLOUT and
 * SO_ERROR. shutdown(SHUT_WR) sends a FIN after the written data; SHUT_RD
 * makes later reads return 0 locally. close sends a FIN after the written
 * data and frees the descriptor at once.
 *
 * Socket options: SO_ERROR (read and cleared), SO_TYPE (read),
 * SO_REUSEADDR and SO_REUSEPORT (accepted and reported; ports are this
 * owner's alone), TCP_NODELAY (ntcp's Nagle off; set before connect or on a
 * listener, it applies to the connection). SO_RCVBUF, SO_SNDBUF and every
 * other option fail with -ENOPROTOOPT.
 *
 * epoll: level-triggered by default, EPOLLET and EPOLLONESHOT supported,
 * EPOLLEXCLUSIVE and nested epoll instances are -EINVAL. EPOLLERR and
 * EPOLLHUP are always reported. Masks follow Linux's TCP: EPOLLIN for data,
 * a pending connection, the peer's FIN or an ended connection; EPOLLRDHUP
 * after the peer's FIN; EPOLLOUT while ntcp accepts writes (and on an
 * unconnected, failed, write-shut or ended socket); EPOLLHUP on an
 * unconnected, failed or ended socket; EPOLLERR while SO_ERROR is set. Each
 * wait asks ntcp again whether a level-triggered registration is ready; an
 * EPOLLET one is reported once per change ntcp tells of: data after a read
 * that left none, room after a write that found the send buffer full, a
 * connection joining the accept queue, the end of the stream or of the
 * connection.
 *
 * Errors. Every function returns >= 0 on success and -errno on failure, and
 * never sets errno. ntcp's errors map as follows:
 *
 *   would block (receive, send buffer, accept, connecting)    -EAGAIN
 *   connection or listener table full, no free port            -EMFILE
 *   port in use                                                -EADDRINUSE
 *   address not the owner's                                    -EADDRNOTAVAIL
 *   no route or neighbor for the destination                   -ENETUNREACH
 *   the Network stopped (its packet backend failed)            -ENETDOWN
 *   not connected                                              -ENOTCONN
 *   write after shutdown(SHUT_WR) or after both FINs           -EPIPE
 *   connection reset by the peer                               -ECONNRESET
 *   connection aborted locally                                 -ECONNABORTED
 *   retransmissions timed out                                  -ETIMEDOUT
 *   ICMP error ended the connection                            -EHOSTUNREACH
 *   connection ended without a reason (the Network stopped)    -EIO
 *   unsupported ntcp operation                                 -EOPNOTSUPP
 *   invalid argument, malformed configuration                  -EINVAL
 *
 * A connect that ends before it is established reports -ECONNREFUSED for a
 * reset (the peer had no listener), -ETIMEDOUT, -ECONNABORTED or
 * -EHOSTUNREACH, from a blocking connect or through SO_ERROR. A read of an
 * ended connection returns the bytes still buffered, then its error once
 * (-ECONNRESET, -ETIMEDOUT, ...), then 0. Other failures: -EBADF (no such
 * descriptor), -ENOTSOCK (an epoll instance given as a socket), -EFAULT
 * (NULL pointer), -EAFNOSUPPORT, -EPROTONOSUPPORT, -EISCONN, -EALREADY,
 * -EBUSY (initialized twice, an owner taken twice, ntcp_mux_fini with owner
 * threads left), -ENOENT and other errnos of reading the configuration file.
 *
 * Panics abort: no Rust panic unwinds across this interface.
 */
#ifndef NTCP_MUX_H
#define NTCP_MUX_H

#include <stddef.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Process: initialize from the JSON file config_path; the number of owners
 * (0 before ntcp_mux_init); tear down after every owner's thread_fini. */
int ntcp_mux_init(const char *config_path);
int ntcp_mux_owner_count(void);
int ntcp_mux_fini(void);

/* Owner threads: make the calling thread owner `owner` (-ENOTSUP for
 * owner >= ntcp_mux_owner_count(), -EBUSY if the thread or the owner is
 * initialized already); drop the calling thread's owner. */
int ntcp_mux_thread_init(int owner);
int ntcp_mux_thread_fini(void);

/* Sockets of the calling owner. */
int ntcp_mux_socket(int domain, int type, int protocol);
int ntcp_mux_bind(int fd, const struct sockaddr *a, socklen_t n);
int ntcp_mux_listen(int fd, int backlog);
int ntcp_mux_accept(int fd, struct sockaddr *a, socklen_t *n, int flags);
int ntcp_mux_connect(int fd, const struct sockaddr *a, socklen_t n);
ssize_t ntcp_mux_read(int fd, void *b, size_t n);
ssize_t ntcp_mux_readv(int fd, const struct iovec *v, int c);
ssize_t ntcp_mux_write(int fd, const void *b, size_t n);
ssize_t ntcp_mux_writev(int fd, const struct iovec *v, int c);
int ntcp_mux_shutdown(int fd, int how);
int ntcp_mux_close(int fd);
int ntcp_mux_setsockopt(int fd, int level, int name, const void *v, socklen_t n);
int ntcp_mux_getsockopt(int fd, int level, int name, void *v, socklen_t *n);
int ntcp_mux_getsockname(int fd, struct sockaddr *a, socklen_t *n);
int ntcp_mux_getpeername(int fd, struct sockaddr *a, socklen_t *n);
int ntcp_mux_get_nonblocking(int fd);
int ntcp_mux_set_nonblocking(int fd, int on);

/* epoll instances of the calling owner. */
int ntcp_mux_epoll_create(void);
int ntcp_mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *e);
int ntcp_mux_epoll_wait(int epfd, struct epoll_event *ev, int max, int timeout_ms);

/* Flush pending writes and drive the calling owner's Network once. */
int ntcp_mux_sync(void);

#ifdef __cplusplus
}
#endif

#endif /* NTCP_MUX_H */
