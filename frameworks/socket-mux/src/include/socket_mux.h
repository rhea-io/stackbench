#ifndef SOCKET_MUX_H
#define SOCKET_MUX_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef __cplusplus
extern "C" {
#endif

#include "backend.h"

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sched.h>

extern int backend_argc;
extern char** backend_argv;

extern int mux_backend;

enum MUX_BACKEND {
    MUX_BACKEND_NONE,
    MUX_BACKEND_LINUX,
    MUX_BACKEND_IX,
    MUX_BACKEND_MTCP,
    MUX_BACKEND_TAS,
    MUX_BACKEND_LYCO,
    MUX_BACKEND_EPOLL_URING,
    MUX_BACKEND_CALADAN,
    MUX_BACKEND_SEASTAR,
    MUX_BACKEND_VPP,
    MUX_BACKEND_IIP,
    MUX_BACKEND_FSTACK,
    MUX_BACKEND_DEMIKERNEL,
    MUX_BACKEND_GVISOR,
    MUX_BACKEND_NTCP
};

struct mux_initializer {
    char* program;
    int argc;
    char** argv;
};

int construct_argv(struct mux_initializer* initializer);

/* ============================================================
 * Lifecycle and configuration
 * ============================================================ */

void pin_control_thread();
int mux_init(struct mux_initializer* initializer);
int mux_fini(void);
int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer);
int mux_listen_postprocess(int sockfd);
int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer);
int mux_epoll_timeout(int timeout);
int mux_sync(void);
#if defined(USE_CALADAN) || defined(USE_FSTACK)
/* Receives the frames that wait in the NIC's queue, at most a full one (1,024).
 * On Caladan with DirectPath and on F-Stack no read or write call receives: a
 * caller that is long at them between two waits calls this in between. Calls
 * nothing of the application's; the next wait reports what arrived. 0 or -1. */
int mux_receive(void);
#endif

/* Caladan errors follow the logical worker, not libc's kthread-local errno.
 * Read after a failed mux operation, before another mux operation fails. */
#if defined(USE_CALADAN) || defined(USE_SEASTAR)
int mux_errno(void);
#else
static inline int mux_errno(void) { return errno; }
#endif

/* ============================================================
 * Socket operations
 * ============================================================ */

int mux_socket(int domain, int type, int protocol);
int mux_close(int sockfd);
/* Queue-owned, single-use tokens. Release detaches; acquire returns a destination-local handle and
 * consumes the token. Discard returns 0/-1 and consumes after successful acquire,
 * even if close reports an error. NULL tokens give EINVAL; missing Caladan worker
 * gives EPERM without consuming. Release gives EBUSY for Caladan epoll membership;
 * failures leave *out NULL. No token use after consumption, no concurrent users.
 * Caladan acquire/discard require an initialized worker. Drain before shutdown. */
struct mux_socket_transfer;
int mux_socket_release(int fd, struct mux_socket_transfer **out);
int mux_socket_acquire(struct mux_socket_transfer *token);
int mux_socket_discard(struct mux_socket_transfer *token);
/* Handles belong to the selected network engine's local namespace. Native
 * control/file descriptors must never be passed to userspace-stack operations.
 * Applications close their sockets and epolls before their worker returns. */
int mux_shutdown(int sockfd, int how);
int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_listen(int sockfd, int backlog);
int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

int mux_fcntl(int sockfd, int cmd, ...);
int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen);
/* IX/mTCP support enabling SO_REUSEPORT for per-context listeners; disabling
 * it is unsupported. This does not grant cross-thread descriptor access. */
int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen);

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
/* IX/mTCP: core is the configured context index and must name this owner. */
int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

int mux_getcpu_index(void);
int mux_getcpu(void);
int mux_setport_affinity(int cpu, int port);

/* ============================================================
 * Notification-based API (reactor pattern)
 *
 * Backends: linux, lyco, ix, mtcp, tas, caladan
 * ============================================================ */

/* Standard epoll_event preserves all 64 userdata bits. Only handles from the
 * owning network engine may be registered. mTCP supports one epoll per context. */
int mux_epoll_create(int size);
int mux_epoll_create1(int flags);
int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event);
int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout);
/* Caladan: IN/OUT/RDHUP only (plus unconditional ERR/HUP/NVAL); priority/OOB
 * requests fail EOPNOTSUPP. select exception interests likewise unsupported.
 * select validates nfds <= FD_SETSIZE; Caladan leaves timeout unchanged and rounds
 * up to milliseconds. Linux/native-fd backends use native poll/select semantics.
 * IX/mTCP/TAS currently fail poll/select with ENOTSUP. */
int mux_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int mux_select(int nfds, fd_set *readfds, fd_set *writefds,
               fd_set *exceptfds, struct timeval *timeout);
int mux_socket_process_error(int fd);

ssize_t mux_read(int fd, void *buf, size_t count);
ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags);
ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt);
ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen);
ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags);
ssize_t mux_write(int fd, const void *buf, size_t count);
ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt);
ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags);
ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen);
ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags);

/* Latency-trace framing (MUX_LATENCY_TRACE builds; no code otherwise): an
 * application that knows its protocol's message boundaries calls
 * mux_trace_request_end() after parsing each request with the RX stream
 * offset after it, and mux_trace_response_end() after each response's last
 * byte was sent with the TX stream offset after it; both count bytes from the
 * accept, in order, on the worker's thread. The tracer then writes one record
 * per request with its exact byte offsets. Also declared in src/mux_trace.h. */
#ifdef MUX_LATENCY_TRACE
void mux_trace_request_end(int fd, uint64_t rx_offset);
void mux_trace_response_end(int fd, uint64_t tx_offset);
#else
static inline void mux_trace_request_end(int fd, uint64_t rx_offset) { (void)fd; (void)rx_offset; }
static inline void mux_trace_response_end(int fd, uint64_t tx_offset) { (void)fd; (void)tx_offset; }
#endif

/* ============================================================
 * Completion-based API (proactor pattern)
 *
 * Backends: epoll_uring
 *
 * Usage:
 *   1. Create ring: mux_ring_create()
 *   2. Register fds: mux_ring_register_files() (optional)
 *   3. Submit ops: mux_submit_recv/send/accept()
 *   4. Flush: mux_ring_submit()
 *   5. Poll: mux_ring_poll() or mux_ring_wait()
 *   6. Advance: mux_ring_cq_advance()
 * ============================================================ */

struct mux_ring;

struct mux_cqe {
    void *user_data;
    int32_t res;
    uint32_t flags;
};

enum mux_op {
    MUX_OP_NOP = 0,
    MUX_OP_RECV = 1,
    MUX_OP_SEND = 2,
    MUX_OP_ACCEPT = 3,
    MUX_OP_CONNECT = 4,
    MUX_OP_CLOSE = 5,
};

enum mux_ring_flags {
    MUX_RING_DEFAULT         = 0,
    MUX_RING_SINGLE_THREAD   = (1 << 0),
    MUX_RING_LOW_LATENCY     = (1 << 1),
    MUX_RING_HIGH_THROUGHPUT = (1 << 2),
};

struct mux_ring *mux_ring_create(unsigned entries, unsigned flags);
void mux_ring_destroy(struct mux_ring *ring);

int mux_ring_register_files(struct mux_ring *ring, unsigned nr_files);
int mux_ring_update_file(struct mux_ring *ring, unsigned index, int fd);

int mux_submit_recv(struct mux_ring *ring, int fd, void *buf, size_t len,
                    int flags, void *user_data, int fixed_file);
int mux_submit_send(struct mux_ring *ring, int fd, const void *buf, size_t len,
                    int flags, void *user_data, int fixed_file);
int mux_submit_accept(struct mux_ring *ring, int fd,
                      struct sockaddr *addr, socklen_t *addrlen,
                      int flags, void *user_data);
int mux_ring_submit(struct mux_ring *ring);

int mux_ring_poll(struct mux_ring *ring, struct mux_cqe *cqes, unsigned max_cqes);
int mux_ring_wait(struct mux_ring *ring, struct mux_cqe *cqes, unsigned max_cqes);
void mux_ring_cq_advance(struct mux_ring *ring, unsigned n);

unsigned mux_ring_sq_pending(struct mux_ring *ring);
unsigned mux_ring_cq_ready(struct mux_ring *ring);

#ifdef __cplusplus
}
#endif

#endif /* SOCKET_MUX_H */
