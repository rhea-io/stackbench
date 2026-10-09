#ifndef SOCKET_MUX_SEASTAR_H
#define SOCKET_MUX_SEASTAR_H

struct seastar_thread_initializer { unsigned int index; };
#define BACKEND_THREAD_INITIALIZER struct seastar_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
int mux_seastar_worker_fini(void);
int mux_seastar_error(int error);

#endif
