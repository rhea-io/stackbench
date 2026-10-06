/* Explicit networking boundary. Client tools retain native sockets. */
#ifndef REDIS_MUX_H
#define REDIS_MUX_H
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <poll.h>
#ifdef REDIS_SOCKET_MUX
#include <socket_mux.h>
#include <socket_mux_worker.h>
#else
#define mux_socket socket
#define mux_close close
#define mux_shutdown shutdown
#define mux_bind bind
#define mux_connect connect
#define mux_listen listen
#define mux_accept accept
#define mux_fcntl fcntl
#define mux_getsockopt getsockopt
#define mux_setsockopt setsockopt
#define mux_getsockname getsockname
#define mux_getpeername getpeername
#define mux_read read
#define mux_write write
#define mux_writev writev
#define mux_poll poll
#define mux_epoll_create1 epoll_create1
#define mux_epoll_ctl epoll_ctl
#define mux_epoll_ctl_native epoll_ctl
#define mux_epoll_wait epoll_wait
static inline int mux_fd_kind(int fd) { (void)fd; return 0; }
static inline int mux_errno(void) { return errno; }
#endif

/* These two anet helpers also receive native pipes/files. Never send those
 * through the managed socket API, or foreign handles to the kernel. */
static inline int redisFdFcntl(int fd, int cmd, int arg) {
    int kind = mux_fd_kind(fd);
    if (kind < 0) { errno = -kind; return -1; }
    if (!kind) return fcntl(fd, cmd, arg);
    int result = mux_fcntl(fd, cmd, arg);
    if (result < 0) errno = mux_errno();
    return result;
}

static inline int redisEpollCtl(int epfd, int op, int fd, struct epoll_event *event) {
    int kind = mux_fd_kind(fd);
    if (kind < 0) { errno = -kind; return -1; }
    int result = kind ? mux_epoll_ctl(epfd, op, fd, event)
                      : mux_epoll_ctl_native(epfd, op, fd, event);
    if (result < 0) errno = mux_errno();
    return result;
}
#endif
