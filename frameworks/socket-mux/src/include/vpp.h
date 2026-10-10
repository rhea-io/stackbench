#ifndef SOCKET_MUX_VPP_H
#define SOCKET_MUX_VPP_H

#ifdef __cplusplus
extern "C" {
#endif

struct vpp_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct vpp_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event

/* Native VCL handles retain worker bits (24..31); never index a dense fd array
 * with them. Workers >= 128 cannot fit the signed socket API and are rejected.
 * Each pthread owns its sockets/epolls; create a listener per worker for native
 * VPP application-listener sharing. No descriptor transfer or kernel-fd mux.
 * Configure VCL through VCL_CONFIG/environment, not backend argv.
 * Close sockets/epolls before worker fini; unregister is not a TCP drain.
 * Call mux_fini on the init/controller pthread after all workers join.
 * TCP IPv4/IPv6 only; poll/select, NODELAY, linger and unimplemented options
 * fail explicitly. MSG_DONTWAIT requires an already nonblocking socket. */
int mux_vpp_worker_fini(void);

#ifdef __cplusplus
}
#endif
#endif
