#ifndef TFS_OWNER_H
#define TFS_OWNER_H

/* Owner core of the TensorFlow Serving gRPC EventEngine over socket-mux.
 *
 * Thread rules:
 * - N owners are stack workers. Only owners call socket-mux; every listening
 *   and connection socket stays on the owner that created or accepted it and
 *   its native handle never leaves that owner. Owners run no application code.
 * - Every other function here is called from ordinary threads (never from an
 *   owner). They hand commands to owners through lock-free queues that owners
 *   drain before each mux_epoll_wait(wait_ms). Owners are never woken: wait_ms
 *   bounds command latency (0 = busy poll).
 * - Socket operations are asynchronous. A call that returns 0 is followed by
 *   exactly one completion; a call that returns a negative errno has none.
 *   Owners push completions onto one queue per net and wake ordinary threads
 *   blocked in tfs_net_wait with a futex. Completions are dequeued in the order
 *   they were pushed; how threads that dequeue them concurrently order their
 *   own processing is up to the caller.
 * - Bind, start, cancel-connect and the net lifecycle wait for owners but never
 *   for network I/O.
 * Errors are negative errno values. */

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TFS_MAX_OWNERS 1024
#define TFS_MAX_CONNECTIONS (1u << 20)

struct tfs_net;
struct tfs_conn;
struct tfs_listener;

struct tfs_net_config {
    unsigned owners;          /* 1..TFS_MAX_OWNERS */
    unsigned max_connections; /* owners..TFS_MAX_CONNECTIONS, split across owners */
    int backlog;              /* > 0, per listening socket */
    int wait_ms;              /* 0..1000, mux_epoll_wait timeout */
    int cpu_base;             /* -1, or owner i runs on CPU cpu_base + i where supported */
    const char *stats_path;   /* NULL, or the stats file (copied by tfs_net_create) */
};

enum tfs_completion_type {
    TFS_ACCEPT = 1,
    TFS_CONNECT,
    TFS_READ,
    TFS_WRITE,
    TFS_LISTENER_SHUTDOWN
};

/* ACCEPT: conn, listener and its cookie, local and peer address; result 0.
 * CONNECT: result 0 with conn and addresses, or -errno (-ECONNREFUSED,
 *   -ETIMEDOUT, -ECANCELED, ...) without a conn; connect_id identifies it.
 * READ: 1..len bytes, 0 at end of stream, or -errno.
 * WRITE: every byte of every slice sent (result = total), or -errno.
 * LISTENER_SHUTDOWN: once per listener, after all its ACCEPT completions.
 * Pending reads and writes cancelled by shutdown, close or destroy complete
 * with -ECANCELED. conn and listener may already be freed when the completion
 * is returned (after close, or for LISTENER_SHUTDOWN): compare, never use. */
struct tfs_completion {
    int type;
    int64_t result;
    void *cookie;
    struct tfs_conn *conn;
    struct tfs_listener *listener;
    uint64_t connect_id;
    struct sockaddr_storage local, peer;
    socklen_t local_length, peer_length; /* 0 when the addresses are not set */
};

struct tfs_owner_stats {
    uint64_t accepted, connected, received_bytes, sent_bytes;
};

/* Process entry: runs entry on the controller of the selected backend with the
 * caller's CPU affinity restored. Arguments after a standalone "--" go to the
 * backend. Returns entry's status or a negative errno. */
int tfs_backend_run(int argc, char **argv, int (*entry)(int, char **));
const char *tfs_backend_name(void);

/* Defaults: 1 owner, 16384 connections, backlog 1024, wait_ms 0, cpu_base -1. */
void tfs_net_config_default(struct tfs_net_config *config);
/* Defaults overridden by TFS_ENGINE_OWNERS (a positive integer), TFS_ENGINE_WAIT_MS
 * (0..1000), TFS_ENGINE_MAX_CONNECTIONS and TFS_ENGINE_STATS (a path). Any
 * invalid value returns -EINVAL with a message in error; report it before doing
 * anything else. stats_path points into the environment. */
int tfs_net_config_from_env(struct tfs_net_config *config, char *error, size_t error_size);

/* Starts the owners (inside tfs_backend_run's entry, on an ordinary thread). */
int tfs_net_create(struct tfs_net **out, const struct tfs_net_config *config);
/* Releases waiters, then stops the owners, which close every socket and cancel
 * every pending operation, joins them, writes the stats file a last time and
 * frees every handle and undelivered completion. No other call on this net may
 * start once destroy has; calls already inside tfs_net_wait return first. */
int tfs_net_destroy(struct tfs_net *net);
unsigned tfs_net_owners(const struct tfs_net *net);
/* Per-owner counters, readable from any thread. Fills min(count, owners)
 * entries and returns the number of owners. */
int tfs_net_stats(const struct tfs_net *net, struct tfs_owner_stats *out, unsigned count);

/* Dequeues up to max completions. timeout_ms < 0 waits forever, 0 polls.
 * Returns the number dequeued, 0 on timeout, or -ECANCELED once waiters were
 * released and no completion is queued. */
int tfs_net_wait(struct tfs_net *net, struct tfs_completion *out, int max, int timeout_ms);
/* Makes every current and later tfs_net_wait return instead of blocking. */
void tfs_net_release_waiters(struct tfs_net *net);

/* A listener is freed once its LISTENER_SHUTDOWN completion was dequeued. */
int tfs_listener_create(struct tfs_net *net, void *cookie, struct tfs_listener **out);
/* Before start only. Every owner binds its own SO_REUSEPORT socket to addr; for
 * port 0 the first owner picks the port and the others bind it. Returns the
 * bound port. */
int tfs_listener_bind(struct tfs_listener *listener, const struct sockaddr *addr, socklen_t length);
/* Every owner starts accepting on its sockets; ACCEPT completions follow. */
int tfs_listener_start(struct tfs_listener *listener);
/* Closes every owner's sockets of this listener and delivers LISTENER_SHUTDOWN
 * after all its ACCEPT completions. -EALREADY when called again. */
int tfs_listener_shutdown(struct tfs_listener *listener);

/* Non-blocking connect on a round-robin owner; timeout_ms < 0 never expires.
 * *id is set before the CONNECT completion can be delivered. */
int tfs_net_connect(struct tfs_net *net, const struct sockaddr *addr, socklen_t length,
                    int timeout_ms, void *cookie, uint64_t *id);
/* Returns 1 when the connect was cancelled (it then delivers no completion and
 * keeps no resources), 0 when it already completed or is unknown. */
int tfs_net_cancel_connect(struct tfs_net *net, uint64_t id);

/* At most one read and one write outstanding per connection (-EBUSY); after
 * shutdown both fail with -ESHUTDOWN. Buffers stay valid until the completion
 * is dequeued; the iovec array itself is copied. */
int tfs_conn_read(struct tfs_conn *conn, void *buffer, size_t length, void *cookie);
int tfs_conn_write(struct tfs_conn *conn, const struct iovec *iov, int iovcnt, void *cookie);
/* Shuts both directions down; the pending read and write complete with
 * -ECANCELED. Idempotent. */
int tfs_conn_shutdown(struct tfs_conn *conn);
/* Cancels pending operations, closes the socket on its owner and frees the
 * handle once all its completions were dequeued. The caller's last use. */
void tfs_conn_close(struct tfs_conn *conn);
unsigned tfs_conn_owner(const struct tfs_conn *conn);

#ifdef __cplusplus
}
#endif
#endif
