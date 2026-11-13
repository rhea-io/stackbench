#ifndef IX_SOCKET_H
#define IX_SOCKET_H

#include <poll.h>
#include <stdarg.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/epoll.h>

int ix_init_global(int argc, char* argv[]);

#if defined (NO_DUNE)
int ix_init_thread(int batch_depth, int index);
#else
int ix_init_thread(int batch_depth);
#endif

void ix_fini();

/* Polls the calling thread until every descriptor it closed is released: a
 * closed connection's close waits for the peer to acknowledge its data, and
 * each native close's return releases its descriptor. 0, or -ETIMEDOUT if
 * some are still open after timeout_ms (-EINVAL on a thread without IX). */
int ix_close_wait(long timeout_ms);

int ix_socket(int domain, int type, int protocol);

int ix_close(int sockfd);

int ix_shutdown(int sockfd, int how);

int ix_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);

int ix_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);

int ix_listen(int sockfd, int backlog);

int ix_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

int ix_fcntl(int sockfd, int cmd, va_list args);

int ix_getsockopt(int sockfd, int level, int optname, void *optval,
    socklen_t *optlen);

int ix_setsockopt(int sockfd, int level, int optname, const void *optval,
    socklen_t optlen);

int ix_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

int ix_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

ssize_t ix_read(int fd, void *buf, size_t count);

ssize_t ix_recv(int sockfd, void *buf, size_t len, int flags);

ssize_t ix_recvfrom(int sockfd, void *buf, size_t len, int flags,
    struct sockaddr *src_addr, socklen_t *addrlen);

ssize_t ix_recvmsg(int sockfd, struct msghdr *msg, int flags);

ssize_t ix_write(int fd, const void *buf, size_t count);

ssize_t ix_writev(int fd, const struct iovec *iov, int iovcnt);

ssize_t ix_send(int sockfd, const void *buf, size_t len, int flags);

ssize_t ix_sendto(int sockfd, const void *buf, size_t len, int flags,
    const struct sockaddr *dest_addr, socklen_t addrlen);

ssize_t ix_sendmsg(int sockfd, const struct msghdr *msg, int flags);

int ix_epoll_create(int size);

int ix_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);

int ix_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
    int timeout);

typedef void (*sighandler_t)(int);
sighandler_t register_signal(int sig, sighandler_t handler);

int ix_get_coreid();

#endif
