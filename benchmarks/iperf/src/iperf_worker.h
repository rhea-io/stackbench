#ifndef IPERF_WORKER_H
#define IPERF_WORKER_H
#include <socket_mux.h>
#include <signal.h>
#include <socket_mux_worker.h>

struct iperf_test;
struct iperf_stream;
int iperf_worker_validate(struct iperf_test *test);
int iperf_worker_start(struct iperf_stream *sp);
int iperf_worker_stop(struct iperf_stream *sp);
void iperf_stream_close(struct iperf_stream *sp);
struct iperf_stream *iperf_worker_stream(void);
/* Native descriptor features (sendfile, TCP_INFO from the controller, etc.). */
extern int iperf_native_sockets;
extern volatile sig_atomic_t iperf_interrupted;
int iperf_control_select(struct iperf_test *test, fd_set *readfds, fd_set *writefds, struct timeval *timeout);
int iperf_optional_sockopt(int fd, int level, int option, const void *value, socklen_t len);
int iperf_socket_buffer(int fd, int option, int requested, int *actual);
#endif
