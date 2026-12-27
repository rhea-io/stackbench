#ifndef GVISOR_NETSTACK_H
#define GVISOR_NETSTACK_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/epoll.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Sockets and pollers share a per-stack descriptor sequence. Negative results are
 * -errno; no libc errno or Go pointers cross the native ABI. */
/* Before gvisor_init: the bytes, in decimal, that every connection's send buffer
 * holds from its start on, all of them payload. NULL is the default, 1 MiB that
 * grows with the congestion window to 4 MiB. */
int gvisor_set_send_buffer(char *bytes);
/* The same for its receive buffer. Netstack offers half of it to the peer as window.
 * NULL is the default, 1 MiB that grows with what the application reads to 32 MiB,
 * or to 64 MiB with a send buffer set. */
int gvisor_set_receive_buffer(char *bytes);
int gvisor_init(char *device, char *address, char *gateway);
int gvisor_fini(void);
int gvisor_socket(int domain, int type, int protocol);
int gvisor_close(int fd);
int gvisor_shutdown(int fd, int how);
int gvisor_bind(int fd, struct sockaddr *address, socklen_t length);
int gvisor_connect(int fd, struct sockaddr *address, socklen_t length);
int gvisor_listen(int fd, int backlog);
int gvisor_accept(int fd, struct sockaddr *address, socklen_t *length);
int gvisor_fcntl(int fd, int command, int value);
int gvisor_getsockname(int fd, struct sockaddr *address, socklen_t *length);
int gvisor_getpeername(int fd, struct sockaddr *address, socklen_t *length);
int gvisor_getsockopt(int fd, int level, int name, void *value, socklen_t *length);
int gvisor_setsockopt(int fd, int level, int name, void *value, socklen_t length);
ssize_t gvisor_recv(int fd, void *buffer, size_t length, int flags);
ssize_t gvisor_send(int fd, void *buffer, size_t length, int flags);
ssize_t gvisor_readv(int fd, struct iovec *vectors, int count);
ssize_t gvisor_writev(int fd, struct iovec *vectors, int count);
ssize_t gvisor_recvfrom(int fd, void *buffer, size_t length, int flags,
                        struct sockaddr *address, socklen_t *address_length);
ssize_t gvisor_sendto(int fd, void *buffer, size_t length, int flags,
                      struct sockaddr *address, socklen_t address_length);
ssize_t gvisor_recvmsg(int fd, struct msghdr *message, int flags);
ssize_t gvisor_sendmsg(int fd, struct msghdr *message, int flags);
int gvisor_epoll_create(int flags);
int gvisor_epoll_ctl(int epfd, int operation, int fd, struct epoll_event *event);
int gvisor_epoll_wait(int epfd, struct epoll_event *events, int count, int timeout);
/* Lets the netstack's ready goroutines run before it returns. A thread that polls with
 * timeout 0 and never waits calls it after a poll that finds nothing: it keeps its P
 * between calls, and with every P kept so the netstack hardly runs. */
void gvisor_yield(void);
#ifdef __cplusplus
}
#endif
#endif
