#ifndef CLICKHOUSE_NATIVE_OWNER_H
#define CLICKHOUSE_NATIVE_OWNER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ch_net;
struct ch_conn;
struct ch_net_config {
    struct sockaddr_storage address;
    socklen_t address_length;
    unsigned workers;
    unsigned max_connections;
    int backlog;
    int cpu_base;
    int wait_ms;
};
struct ch_conn_info {
    int native_fd;
    unsigned owner;
    struct sockaddr_storage local;
    struct sockaddr_storage peer;
    socklen_t local_length;
    socklen_t peer_length;
};

/* Negative errno results; handles remain native and owner-local. Socket I/O
 * executes on its owner; ordinary ClickHouse threads retain their own TLS. */
int ch_backend_run(int argc, char **argv, int (*entry)(int, char **));
const char *ch_backend_name(void);
int ch_backend_errno(void);
int ch_net_create(struct ch_net **out, const struct ch_net_config *config);
int ch_net_accept(struct ch_net *net, struct ch_conn **out, struct ch_conn_info *info, int timeout_ms);
int ch_net_stop_accept(struct ch_net *net);
int ch_net_close_clients(struct ch_net *net);
int ch_net_destroy(struct ch_net *net);
ssize_t ch_conn_recv(struct ch_conn *conn, void *buffer, size_t length, int flags, int timeout_ms);
ssize_t ch_conn_send(struct ch_conn *conn, const void *buffer, size_t length, int flags, int timeout_ms);
int ch_conn_poll(struct ch_conn *conn, unsigned events, int timeout_ms);
int ch_conn_setsockopt(struct ch_conn *conn, int level, int option, const void *value, socklen_t length);
int ch_conn_getsockopt(struct ch_conn *conn, int level, int option, void *value, socklen_t *length);
int ch_conn_shutdown(struct ch_conn *conn, int how);
int ch_conn_close(struct ch_conn *conn);
int ch_conn_release(struct ch_conn *conn);

#ifdef __cplusplus
}
#endif
#endif
