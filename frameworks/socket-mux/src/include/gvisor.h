#ifndef SOCKET_MUX_GVISOR_H
#define SOCKET_MUX_GVISOR_H
struct gvisor_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct gvisor_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
#ifdef __cplusplus
extern "C" {
#endif
int mux_gvisor_worker_fini(void);
#ifdef __cplusplus
}
#endif
#endif
