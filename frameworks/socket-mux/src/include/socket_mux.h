#ifndef SOCKET_MUX_H
#define SOCKET_MUX_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef __cplusplus
extern "C" {
#endif

#include "backend.h"

#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/epoll.h>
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
    MUX_BACKEND_LYCO
};

struct mux_initializer {
    char* program;
    int argc;
    char** argv;
};

int construct_argv(struct mux_initializer* initializer);

void pin_control_thread();
int mux_init(struct mux_initializer* initializer);
int mux_fini(void);
int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer);
int mux_listen_postprocess(int sockfd);
int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer);
int mux_epoll_timeout(int timeout);
int mux_sync(void);

int mux_socket(int domain, int type, int protocol);
int mux_close(int sockfd);
int mux_shutdown(int sockfd, int how);
int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_listen(int sockfd, int backlog);

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

int mux_fcntl(int sockfd, int cmd, ...);
int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen);
int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen);

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);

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

int mux_epoll_create(int size);
int mux_epoll_create1(int flags);
int mux_epoll_ctl(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event);
int mux_epoll_wait(int epfd, EPOLL_EVENT_TYPE *events, int maxevents, int timeout);

int mux_getcpu_index(void);
int mux_getcpu(void);
int mux_setport_affinity(int cpu, int port);

#ifdef __cplusplus
}
#endif

#endif /* SOCKET_MUX_H */
