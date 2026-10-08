#ifndef LIBEVENT_MUX_H
#define LIBEVENT_MUX_H

#include <sys/socket.h>
#include <sys/types.h>
#include "stack_exec.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event_base;
struct lem_socket_transfer;
int event_base_mux_listener(struct event_base *base, int fd,
                            struct stack_worker *worker);
int lem_socket(int domain, int type, int protocol);
int lem_close(int fd);
int lem_bind(int fd, const struct sockaddr *addr, socklen_t len);
int lem_listen(int fd, int backlog);
int lem_accept(int fd, struct sockaddr *addr, socklen_t *len);
int lem_fcntl(int fd, int cmd, ...);
int lem_getsockname(int fd, struct sockaddr *addr, socklen_t *len);
int lem_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
int lem_getsockopt(int fd, int level, int name, void *value, socklen_t *len);
int lem_setsockopt(int fd, int level, int name, const void *value, socklen_t len);
ssize_t lem_read(int fd, void *buf, size_t len);
ssize_t lem_write(int fd, const void *buf, size_t len);
ssize_t lem_recvfrom(int fd, void *buf, size_t len, int flags,
                     struct sockaddr *addr, socklen_t *addrlen);
ssize_t lem_sendmsg(int fd, const struct msghdr *msg, int flags);
int lem_errno(void);
int lem_listen_postprocess(int fd);
int lem_socket_release(int fd, struct lem_socket_transfer **out);
int lem_socket_acquire(struct lem_socket_transfer *token);
int lem_socket_discard(struct lem_socket_transfer *token);

#ifdef __cplusplus
}
#endif
#endif
