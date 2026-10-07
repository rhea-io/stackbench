#ifndef SOCKET_MUX_OWNED_FD_H
#define SOCKET_MUX_OWNED_FD_H

#if defined(USE_IX) || defined(USE_MTCP)
#include <sys/epoll.h>

/* Private IX/mTCP adapter. Socket I/O looks up native-thread-local state only.
 * Proxy descriptors reserve real kernel fd numbers; never use native I/O or
 * native close/dup on them. Backend contexts and their fds never migrate. */
int mux_owned_thread_init(int index);
int mux_owned_thread_index(void);
void mux_owned_thread_fini(void);
int mux_owned_socket(int fd);
int mux_owned_wrap(int backend_fd, int kind, int cloexec);
int mux_owned_close(int fd);
int mux_owned_kind(int fd);
int mux_owned_epoll_create(int size, int flags);
int mux_owned_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int mux_owned_epoll_ctl_native(int epfd, int op, int fd, struct epoll_event *event);
int mux_owned_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
#endif
#endif
