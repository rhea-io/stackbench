#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

#include "internal.h"
#include "log.h"
#include "syscall.h"


int ix_socket(int domain, int type, int protocol) {
    struct socket* s;
    int fd;
    int nonblocking = 0;

    if ((type & SOCK_NONBLOCK) == SOCK_NONBLOCK) {
        nonblocking = 1;
    }

    if (domain != AF_INET && type != SOCK_STREAM) {
        errno = EINVAL;
        return -1;
    }

    if ((fd = ix_socket_alloc(&s)) < 0) {
        return -1;
    }

    ix_sock_init(s, nonblocking);

    ix_fd_srelease(s);
    return fd;
}

int ix_close(int sockfd) {
    ix_fd_close(sockfd);
    return 0;
}

int ix_shutdown(int sockfd, int how) {
    struct socket* sock;
    int ret;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_shutdown(sock, how);

    ix_fd_srelease(sock);
    return ret;
}

int ix_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno  = EBADF;
        return -1;
    }

    ret = ix_sock_bind(sock, addr, addrlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_connect(sockfd, sock, addr, addrlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_listen(int sockfd, int backlog) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_listen(sockfd, sock, backlog);

    ix_fd_srelease(sock);
    return ret;
}

int ix_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_accept(sock, addr, addrlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_fcntl(int sockfd, int cmd, va_list args) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_fcntl(sock, cmd, args);

    ix_fd_srelease(sock);
    return ret;
}

int ix_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret =ix_sock_getsockopt(sock, level, optname, optval, optlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_setsockopt(sock, level, optname, optval, optlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    struct socket* sock;
    int ret = 0;
    struct sockaddr_in *addr_in;

    assert(addr != NULL);

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    if (sock->type == SOCK_SOCKET && (sock->flags | SOF_BOUND) != SOF_BOUND) {
        errno = ENOTCONN;
        return -1;
    }

    addr_in = (struct sockaddr_in*) addr;

    memcpy(addr, &sock->addr, sizeof(struct sockaddr_in));
    *addrlen = sizeof(struct sockaddr_in);

    ix_fd_srelease(sock);
    return ret;
}

int ix_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    struct socket* sock;
    int ret = 0;
    struct sockaddr_in *addr_in;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    if (sock->type != SOCK_CONNECTION && sock->data.conn.status != SOC_CONNECTED) {
        errno = ENOTCONN;
        return -1;
    }

    assert(addr != NULL);
    addr_in = (struct sockaddr_in*) addr;

    memcpy(addr, &sock->data.conn.remote, sizeof(struct sockaddr_in));
    *addrlen = sizeof(struct sockaddr_in);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_read(int fd, void *buf, size_t count) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(fd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_read(sock, buf, count);

    ix_fd_srelease(sock);
    return ret;
}

// TODO(minhuw): what flags may be?
ssize_t ix_recv(int sockfd, void *buf, size_t len, int flags) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_recv(sock, buf, len, flags);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_recvmsg(sock, msg, flags);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_recvfrom(sock, buf, len, flags, src_addr, addrlen);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_write(int fd, void *buf, size_t count) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(fd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_write(sock, buf, count);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_writev(int fd, const struct iovec *iov, int iovcnt) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(fd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_writev(sock, iov, iovcnt);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_send(int sockfd, void *buf, size_t len, int flags) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_send(sock, buf, len, flags);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_sendmsg(int sockfd, struct msghdr *msg, int flags) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_sendmsg(sock, msg, flags);

    ix_fd_srelease(sock);
    return ret;
}

ssize_t ix_sendto(int sockfd, void *buf, size_t len, int flags, struct sockaddr *dest_addr, socklen_t addrlen) {
    struct socket* sock;
    ssize_t ret = 0;

    if (ix_fd_slookup(sockfd, &sock, 0)) {
        errno = -EBADF;
        return -1;
    }

    ret = ix_sock_sendto(sock, buf, len, flags, dest_addr, addrlen);

    ix_fd_srelease(sock);
    return ret;
}

int ix_epoll_create(int size) {
    int fd;
    struct epoll *ep;

    if ((fd = ix_epoll_alloc(&ep)) < 0) {
        errno = -ENOMEM;
        return -1;
    }

    ix_epoll_init(ep);

    ix_fd_erelease(ep);

    return fd;
}

int ix_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    struct epoll* epoll;
    struct socket* sock;
    int ret = 0;

    if (ix_fd_slookup(fd, &sock, 0)) {
        errno = EBADF;
        return -1;
    }

    if (ix_fd_elookup(epfd, &epoll)) {
        errno = EBADF;
        ix_fd_srelease(sock);
        return -1;
    }

    if (sock->data.conn.status == SOC_CLOSED) {
        log_warn("add closed socket %p to epoll %p\n", sock, epoll);
        raise(SIGABRT);
    }

    ret = ix_sock_epoll_ctl(sock, epoll, op, event);

    ix_fd_srelease(sock);
    ix_fd_erelease(epoll);
    return ret;
}

int ix_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    struct epoll* epoll;
    int ret = 0;

    if (ix_fd_elookup(epfd, &epoll)) {
        errno = EBADF;
        return -1;
    }

    ret = ix_sock_epoll_wait(epoll, events, maxevents, timeout);

    ix_fd_erelease(epoll);
    return ret;
}

sighandler_t register_signal(int sig, sighandler_t handler) {
    log_debug("register signal handler: %p \n", handler);
    return sys_signal(sig, handler);
}

int ix_get_coreid() {
    return sys_coreid();
}
