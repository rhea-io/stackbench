/*
 * ntcp_mux.h - socket-mux's C ABI over the ntcp TCP stack.
 *
 * Configuration. ntcp_mux_init reads a JSON file (socket-mux takes its path
 * from the environment variable NTCP_MUX_CONFIG):
 *
 *   {"io": "dpdk" | "loopback-pair", "pci": "0000:00:03.0",
 *    "address": "198.18.0.1", "owners": 4, "peer": "198.18.0.2",
 *    "prefix_len": 24, "gateway": "198.18.0.2", "mtu": 1500,
 *    "cpus": [0, 1, 2, 3], "max_connections": 1024, "eal_args": [],
 *    "status": "/run/ntcp-status.json",
 *    "lcores": "main" | "owners",
 *    "rmem_max": 212992, "wmem_max": 212992,
 *    "residence": false, "autocorking": true}
 *
 * "io", "address", "owners", "prefix_len", "mtu" and "max_connections" are
 * required; "pci" is required for, and only allowed with, "dpdk", "peer" for
 * and with "loopback-pair";
 * "gateway", "cpus", "eal_args", "status", "autocorking" (default true, see
 * Execution) and "lcores" (default "main", "dpdk" only; "owners" needs
 * "cpus") are optional, as are "rmem_max" and "wmem_max", both or
 * neither (1 to INT_MAX; default: the kernel's net.core.rmem_max and
 * wmem_max, read from /proc/sys/net/core at ntcp_mux_init, which fails if
 * it cannot read them); unknown keys are errors, "memory_bytes" among them
 * (ntcp works the buffer memory out, see below). "residence"
 * (default false) is a diagnostic: every owner records how long each
 * request stays in it, from the device's RX timestamp of its last byte to
 * the drive that emits its response (the port enables RX timestamps, and
 * ntcp_mux_init fails with -ENOTSUP on a device without them;
 * ntcp_mux_thread_init fails with -ENOTSUP where the queue's device clock
 * cannot be read); on "loopback-pair" a synthetic device clock stamps the
 * packets.
 *
 * The owners share "address": ntcp divides its TCP flows among them by the
 * Toeplitz hash of the 4-tuple through a table of owners (ntcp-native's
 * FlowOwnership::Hash). A packet that reaches an owner for another owner's
 * flow is copied to that owner, which takes it in as it drives. Every owner
 * must run (ntcp_mux_thread_init) before the address serves: a flow whose
 * owner has not joined is lost. Each owner admits up to "max_connections"
 * connections; the address admits up to owners * max_connections in all.
 * The owners share one buffer budget, as Linux's tcp_mem is one for every
 * CPU, against their charges together, each owner publishing its charge in
 * batches of 1 MiB. No key sets it: each owner's limit is what ntcp's
 * NetworkConfig::memory_for gives for "max_connections" connections that all
 * have full buffers, of "send_capacity" and "receive_capacity" octets (both
 * or neither, as src/config.rs says), or without them of the most ntcp tunes a buffer up to or SO_SNDBUF and
 * SO_RCVBUF can ask for, and beside that twice what the owner's handoff
 * inbox and a batch take. Memory pressure begins above 2/3 of the limit and
 * ends at 1/2. The budget has the sum of all owners' limits, from the first
 * ntcp_mux_thread_init on, and the inboxes and what each owner allocates for
 * itself come out of it. It is a limit, not memory taken: "max_connections"
 * far above what the application opens gives one no host can hold.
 * ntcp_mux_thread_init fails with -EINVAL if the sum overflows or the budget
 * has no room for an owner. Owner thread i is pinned to cpus[i]
 * when "cpus" is given (one CPU per owner thread).
 *
 * With "dpdk", ntcp_mux_init starts EAL with
 * "-a <pci>,dv_flow_en=1 --in-memory --lcores=0@<cpus[0]>" and eal_args
 * (the first CPU the caller may run on without "cpus"), restoring the
 * caller's CPU affinity afterwards; each owner thread registers with EAL
 * when it attaches its queue. With "lcores": "owners" EAL gets
 * "--lcores=0@<cpus[0]>,1@<cpus[1]>,..." instead, an lcore per owner, for
 * an application that runs owner i on EAL lcore i (SPDK launches its
 * reactors on EAL's lcores): ntcp_mux_thread_init(i) on any other thread
 * fails with -EINVAL. EAL's worker lcores idle until the application
 * launches work on them. Then ntcp_mux_init starts one port, not isolated
 * and without flow rules, with a queue pair per owner; ntcp answers ARP
 * itself. One
 * owner's queue receives everything. More owners spread the port by RSS, and
 * the table of owners mirrors the key and redirection table the device
 * reports, so that a TCP segment arrives at its owner's queue; a device
 * whose RSS cannot be mirrored (not Toeplitz, no IPv4 TCP hashing, a key
 * below 16 octets, a table that is not a power of two in length or does not
 * name exactly the owners' queues) fails ntcp_mux_init with -ENOTSUP.
 * "loopback-pair" is for tests only: owners 0 to owners-1 on "address" and
 * the peer, owner thread number "owners", on "peer", joined by AF_UNIX
 * datagram socketpairs that carry raw IPv4 packets; the peer sends every
 * packet to owner 0. Every initialization failure is described on stderr.
 *
 * Status file. With "status", the shim keeps a JSON object at that path,
 * rewritten whole (renamed over it) at ntcp_mux_init and whenever an owner
 * starts, changes the ports it listens on or finishes (stacks/ntcp/src/
 * status.rs has its form): per owner thread its state ("waiting",
 * "running", "finished"), once it started its buffer budget (the owners'
 * shared one, whose thresholds and batch the status names once), ntcp's
 * admission floor of its connections and the received frames its Network
 * may hold by reference (rx_frame_budget; an owner on a DPDK queue that
 * allows none fails ntcp_mux_thread_init), the local ports it listens on and
 * each
 * listener's backlog as ntcp took it, and once it
 * finished (ntcp_mux_thread_fini) its ntcp counters (handed_off,
 * handoffs_received, handoffs_dropped, listen_overflows, listen_drops,
 * time_wait_connections, memory_throttled_writes, memory_pressures,
 * memory_refused_opens, memory_refused_growths, buffer_bytes, the receive
 * memory counts prune_called, rcv_pruned, ofo_pruned, rcv_collapsed,
 * rcv_queue_drops and ofo_drops, the received-frame counts rx_frames_held
 * and rx_frames_copied, the ICMP output counts
 * icmp_echo_replies, icmp_errors, icmp_dropped, icmp_unauthorized_routes,
 * icmp_unsent, icmp_rate_limited_global and icmp_rate_limited_host,
 * discarded,
 * drops (every discard by ntcp::DropReason, which discarded sums),
 * drop_events_lost, backend_backpressure, ...), its refusals for room (calls failed with
 * -EMFILE, -ENOMEM, or -EADDRNOTAVAIL for want of an ephemeral port) and the
 * shim's own counts: the epoll_waits that returned events, by how many
 * (1, 2, 3, 4, 5-8, 9-16, 17+), those that returned none, the closes that
 * aborted their connection (SO_LINGER), the sockets whose send or receive
 * direction SO_SNDBUF or SO_RCVBUF locked and the SO_SNDBUF and SO_RCVBUF
 * settings refused with -ENOMEM; the status names the configuration's
 * "lcores" and "autocorking", and the rmem_max and wmem_max in force with where they came from ("socket_buffers"), and with "residence"
 * each owner's shim counts hold what it recorded ("residence"). A port is
 * served once
 * every owner lists it. A status file that
 * cannot be written fails ntcp_mux_init, ntcp_mux_thread_init and
 * ntcp_mux_thread_fini, and a listen or close whose change it cannot
 * record, with its errno.
 *
 * Execution. There is no stack thread and no daemon. Each owner thread calls
 * ntcp_mux_thread_init(owner) once; that builds its own ntcp Network, which
 * only that thread's calls drive. ntcp_mux_epoll_wait and ntcp_mux_sync drive
 * the Network and take its events until a registration is ready or the
 * timeout passes (0: one pass, -1: forever; ntcp_mux_sync makes one pass).
 * Blocking calls drive the Network until they complete. Every write call that
 * ntcp accepts bytes of ends by pushing its connection onto the wire, as
 * Linux's sendmsg ends in tcp_push, and so do setsockopt(TCP_NODELAY, 1) and
 * shutdown(SHUT_WR); no write waits for a later call. With "autocorking"
 * (ntcp's tcp.autocorking, Linux's tcp_autocorking) a push on a device that
 * completes frames later (DPDK) holds a small write while the connection's
 * last data frame is still in the device; the next drive sends it. false is
 * a diagnostic.
 *
 * Descriptors. Sockets and epoll instances are small non-negative integers in
 * a namespace of the owner thread alone: they are not Linux descriptors, and
 * another owner's numbers name other objects. A call from a thread that is
 * not an initialized owner fails with -ENOTSUP.
 *
 * Sockets: AF_INET SOCK_STREAM only (SOCK_NONBLOCK and SOCK_CLOEXEC accepted,
 * protocol 0 or IPPROTO_TCP). bind takes INADDR_ANY or the owner's address,
 * else -EADDRNOTAVAIL; port 0 picks a free port (61000-65535), as does listen
 * on an unbound socket; connect on an unbound socket takes a port from
 * 49152-60999 whose flow to the peer the owner owns, in ntcp's RFC 6056
 * Algorithm 4 order, a port shared by connects to distinct peers as on
 * Linux, and connect from a bound port whose flow another owner owns fails
 * with -EINVAL. A listen backlog is clamped as Linux's __sys_listen does,
 * compared as unsigned against somaxconn (4096): a negative one is 4096, 0
 * stays 0; then to max_connections. ntcp holds up to backlog + 1 half-open
 * and backlog + 1 established connections not yet accepted per listener. A
 * nonblocking connect returns -EINPROGRESS and completes through EPOLLOUT and
 * SO_ERROR. shutdown(SHUT_WR) sends a FIN after the written data; SHUT_RD
 * makes later reads return 0 locally. close frees the descriptor at once
 * and, as Linux's tcp_close, sends a FIN after the written data; with
 * SO_LINGER on and a zero time it aborts the connection instead (ntcp's
 * Network::abort, RFC 9293 ABORT): a reset from SYN-RECEIVED, ESTABLISHED,
 * FIN-WAIT-1/2 (also after shutdown) and CLOSE-WAIT, queued data
 * discarded, no TIME-WAIT; a connection already ended or in TIME-WAIT is
 * left as it is. With SO_LINGER on and a nonzero time, close drives the
 * owner's Network, as a blocking call does, until the FIN is acknowledged,
 * the connection ends or the time passes, then returns 0 while the close
 * carries on, as Linux's sk_stream_wait_close: also on a nonblocking
 * socket, never for a listener. ntcp sends the FIN or reset in the drive
 * after close (the next ntcp_mux_epoll_wait, ntcp_mux_sync or blocking
 * call, or the lingering close itself).
 *
 * Socket options: SO_ERROR (read and cleared), SO_TYPE (read),
 * SO_REUSEADDR and SO_REUSEPORT (accepted and reported; ports are this
 * owner's alone), TCP_NODELAY (ntcp's Nagle off; set before connect or on a
 * listener, it applies to the connection), SO_LINGER (struct linger, as
 * Linux keeps it: l_onoff 0 turns it off and keeps the time getsockopt
 * reports, a negative l_linger is an unbounded time, reported as
 * LONG_MAX / 1000 truncated to an int; setsockopt fails with -EINVAL for an
 * optlen below sizeof(int) or, with -EFAULT for a NULL value checked
 * between, below sizeof(struct linger); getsockopt fails with -EINVAL for a
 * negative *optlen and copies at most sizeof(struct linger)). An accepted
 * socket takes TCP_NODELAY and SO_LINGER from its listener when it is
 * accepted (Linux copies them when the connection is created, before
 * accept). A connection whose TCP_NODELAY ntcp refuses is not left with
 * Nagle on: accept closes it and fails with the errno, and a connect fails
 * with it as SO_ERROR. SO_RCVBUF and SO_SNDBUF as Linux's sk_setsockopt: the int
 * request, clamped as unsigned to rmem_max or wmem_max and to INT_MAX / 2,
 * doubled and raised to SOCK_MIN_RCVBUF (2304) or SOCK_MIN_SNDBUF (4608),
 * is the socket memory, and locks the direction against ntcp's autotuning:
 * a receive window of half that memory (Linux's default scaling ratio,
 * 128 of 256), a send limit of all of it. Set on an unconnected socket, the
 * sizes open its connection, before the SYN sets the window scale, or go
 * to its listener; set on a listener, they go to the connections it
 * accepts from then on (with their SYN-ACK's window scale); set on a
 * connection, they apply now, and a larger receive size whose ring ntcp's
 * buffer budget refuses fails with -ENOMEM (Linux never refuses). getsockopt
 * reports the live sizes as that memory (twice the window, the send
 * limit), autotuned ones too, and after a failed connect the last ones.
 * setsockopt fails with -EINVAL for an optlen below sizeof(int), then
 * -EFAULT for a NULL value; getsockopt copies as for SO_LINGER, at most an
 * int. SO_RCVBUFFORCE, SO_SNDBUFFORCE and every other option fail with
 * -ENOPROTOOPT.
 *
 * epoll: level-triggered by default, EPOLLET and EPOLLONESHOT supported,
 * EPOLLEXCLUSIVE and nested epoll instances are -EINVAL. EPOLLERR and
 * EPOLLHUP are always reported. Masks follow Linux's TCP: EPOLLIN for data,
 * a pending connection, the peer's FIN or an ended connection; EPOLLRDHUP
 * after the peer's FIN; EPOLLOUT while ntcp accepts writes (and on an
 * unconnected, failed, write-shut or ended socket); EPOLLHUP on an
 * unconnected, failed or ended socket; EPOLLERR while SO_ERROR is set. Each
 * wait asks ntcp again whether a level-triggered registration is ready; an
 * EPOLLET one is reported once per change ntcp tells of: data after a read
 * that left none, room after a write that found the send buffer full, a
 * connection joining the accept queue, the end of the stream or of the
 * connection.
 *
 * Errors. Every function returns >= 0 on success and -errno on failure, and
 * never sets errno. ntcp's errors map as follows:
 *
 *   would block (receive, send buffer, accept, connecting)    -EAGAIN
 *   connection or listener table full                          -EMFILE
 *   open or setter refused by the buffer budget or allocator   -ENOMEM
 *   port in use                                                -EADDRINUSE
 *   address not the owner's, no ephemeral port to the peer     -EADDRNOTAVAIL
 *   no route or neighbor for the destination                   -ENETUNREACH
 *   the Network stopped (its packet backend failed)            -ENETDOWN
 *   not connected                                              -ENOTCONN
 *   write after shutdown(SHUT_WR) or after both FINs           -EPIPE
 *   connection reset by the peer                               -ECONNRESET
 *   connection aborted locally                                 -ECONNABORTED
 *   retransmissions timed out                                  -ETIMEDOUT
 *   ICMP error ended the connection                            -EHOSTUNREACH
 *   connection ended without a reason (the Network stopped)    -EIO
 *   a refusal ntcp should have kept to itself (a bug in ntcp)  -EIO
 *   unsupported ntcp operation                                 -EOPNOTSUPP
 *   invalid argument, malformed configuration                  -EINVAL
 *
 * A connect that ends before it is established reports -ECONNREFUSED for a
 * reset (the peer had no listener), -ETIMEDOUT, -ECONNABORTED or
 * -EHOSTUNREACH, from a blocking connect or through SO_ERROR. A read of an
 * ended connection returns the bytes still buffered, then its error once
 * (-ECONNRESET, -ETIMEDOUT, ...), then 0. If the peer's FIN and all before it
 * had arrived, it returns 0 after the bytes and never the error of a later
 * reset or timeout: EPOLLERR, SO_ERROR and writes tell of that one, and
 * nothing does of a reset in TIME_WAIT. Other failures: -EBADF (no such
 * descriptor), -ENOTSOCK (an epoll instance given as a socket), -EFAULT
 * (NULL pointer), -EAFNOSUPPORT, -EPROTONOSUPPORT, -EISCONN, -EALREADY,
 * -EBUSY (initialized twice, an owner taken twice, ntcp_mux_fini with owner
 * threads left), -ENOENT and other errnos of reading the configuration file.
 *
 * Panics abort: no Rust panic unwinds across this interface.
 */
#ifndef NTCP_MUX_H
#define NTCP_MUX_H

#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Process: initialize from the JSON file config_path; the number of owner
 * threads, the owners and loopback-pair's peer (0 before ntcp_mux_init); tear
 * down after every owner's thread_fini. */
int ntcp_mux_init(const char *config_path);
int ntcp_mux_owner_count(void);
int ntcp_mux_fini(void);

/* Owner threads: make the calling thread owner `owner` (-ENOTSUP for
 * owner >= ntcp_mux_owner_count(), -EBUSY if the thread or the owner is
 * initialized already); drop the calling thread's owner, recording its
 * counters in the status file. */
int ntcp_mux_thread_init(int owner);
int ntcp_mux_thread_fini(void);

/* Only in an archive with the event recorder (src/poll.rs): the calling
 * owner's SB_EXTRA_MARKS, how many marks the caller adds per request. Unless
 * it is 0, sets *cursor to the address of the recorder's cursor (store rdtsc's
 * low 32 bits | 3 << 32 at **cursor and advance *cursor by one word); when it
 * is 0, sets *cursor to NULL. Valid on the owner thread between two calls,
 * before ntcp_mux_thread_fini. */
int ntcp_mux_extra_marks(uint64_t ***cursor);

/* Only in an archive with the event recorder (src/poll.rs): 0, and in *cursor
 * the address of the recorder's cursor for the caller's REQUEST marks. *cursor
 * is never NULL, **cursor is NULL outside a stretch of SB_MARK_STRETCH, always
 * without it. Valid on the owner thread between two calls, before
 * ntcp_mux_thread_fini. */
int ntcp_mux_mark_stretch(uint64_t ***cursor);

/* Only in an archive with the event recorder (src/poll.rs): 0, and in *cursor
 * the address of the recorder's cursor in SB_MARK_SET=1 mode, otherwise NULL.
 * Valid on the owner thread between two calls, before ntcp_mux_thread_fini. */
int ntcp_mux_mark_set(uint64_t ***cursor);

/* Only in an archive with the event recorder (src/poll.rs): the calling
 * owner's SB_DELAY=app delay in TSC ticks, 0 without one. */
uint64_t ntcp_mux_request_delay(void);

/* Sockets of the calling owner. */
int ntcp_mux_socket(int domain, int type, int protocol);
int ntcp_mux_bind(int fd, const struct sockaddr *a, socklen_t n);
int ntcp_mux_listen(int fd, int backlog);
int ntcp_mux_accept(int fd, struct sockaddr *a, socklen_t *n, int flags);
int ntcp_mux_connect(int fd, const struct sockaddr *a, socklen_t n);
ssize_t ntcp_mux_read(int fd, void *b, size_t n);
ssize_t ntcp_mux_readv(int fd, const struct iovec *v, int c);
ssize_t ntcp_mux_write(int fd, const void *b, size_t n);
ssize_t ntcp_mux_writev(int fd, const struct iovec *v, int c);
int ntcp_mux_shutdown(int fd, int how);
int ntcp_mux_close(int fd);
int ntcp_mux_setsockopt(int fd, int level, int name, const void *v, socklen_t n);
int ntcp_mux_getsockopt(int fd, int level, int name, void *v, socklen_t *n);
int ntcp_mux_getsockname(int fd, struct sockaddr *a, socklen_t *n);
int ntcp_mux_getpeername(int fd, struct sockaddr *a, socklen_t *n);
int ntcp_mux_get_nonblocking(int fd);
int ntcp_mux_set_nonblocking(int fd, int on);

/* epoll instances of the calling owner. */
int ntcp_mux_epoll_create(void);
int ntcp_mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *e);
int ntcp_mux_epoll_wait(int epfd, struct epoll_event *ev, int max, int timeout_ms);

/* Flush pending writes and drive the calling owner's Network once. */
int ntcp_mux_sync(void);

#ifdef __cplusplus
}
#endif

#endif /* NTCP_MUX_H */
