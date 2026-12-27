#ifndef IX_INTERNAL_H
#define IX_INTERNAL_H

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/queue.h>
#include <time.h>
#include <errno.h>

#include <ix/types.h>
#include <ix/syscall.h>
#include <ix/cfg.h>
#undef TCP_MSS
#include <lwip/lwipopts.h>

#include "log.h"
#include "mempool.h"

enum socket_type {
    SOCK_UNUSED,
    SOCK_SOCKET,
    SOCK_CONNECTION,
    SOCK_LISTENER
};

enum socket_flags {
    SOF_NONBLOCK = 1,
    SOF_BOUND = 2,
    SOF_LINGER = 4,
    SOF_REUSEPORT = 8,
};

enum conn_status {
    SOC_CONNECTING = 0,
    SOC_CONNECTED = 1,
    SOC_FAILED = 2,
    SOC_CLOSED = 3
};

enum listen_status {
    SOL_OPENING = 0,
    SOL_OPEN = 1,
    SOL_FAILED = 2
};

enum conn_close_flags {
	CONN_DUPLEX = 0,
	CONN_RX_CLOSED = 1,
	CONN_TX_CLOSED = 2,
	CONN_TX_CLOSED_ACK = 4,
	CONN_CLOSE_QUEUED = 8,
	/* SHUT_WR waits until every accepted byte is acknowledged. */
	CONN_TX_SHUT_PENDING = 16,
	/* The native shutdown is retried from shutdown_chain. */
	CONN_TX_SHUT_RETRY = 32,
	/* The connect's return is outstanding: there is no native handle yet. */
	CONN_CONNECT_PENDING = 64
};

struct sock_buf {
	void *buf;
	uint64_t len;
	uint64_t off;
	STAILQ_ENTRY(sock_buf) entry;
};

STAILQ_HEAD(sock_buf_list, sock_buf);

/* The socket's send ring matches lwIP's TCP_SND_BUF. */
#define SND_BUF_SIZE (TCP_SND_BUF)

struct socket_conn {
    uint64_t handle;
    struct sockaddr_in remote;

	enum conn_status status;
	enum conn_close_flags flags;
	/* Pending error, reported once by SO_ERROR, recv or send. */
	int error;

	struct sock_buf_list recv;
	/* Bytes read and not reported to IX yet (report_read()). */
	size_t recv_unreported;
	struct sock_buf_list send;

	uint8_t* send_buffer;
	size_t send_buf_len;
	size_t send_buf_off;
    size_t send_buf_start;
    bool pending_send;
    struct sg_entry send_entry[2];

	bool send_hack_sanity;
} __attribute__((__aligned__(64)));

struct socket_pending {
    struct ip_tuple* id;
    uint64_t handle;
	STAILQ_ENTRY(socket_pending) entry;
};

STAILQ_HEAD(pending_list, socket_pending);

struct socket_listen {
    struct ip_tuple id;
    uint64_t handle;
    int backlog;
	struct pending_list pendings;
    int pend_cnt;
} __attribute__((__aligned__(64)));

struct epoll_socket;
TAILQ_HEAD(epoll_socket_list, epoll_socket);

struct socket {
    spinlock_t lock;
    enum socket_type type;
    uint8_t flags;
    uint32_t ep_events;
    struct epoll_socket_list epolls; // socket's epolls
    union {
        struct socket_conn conn;
        struct socket_listen listener;
    } data;
    struct ip_tuple* id;
    struct sockaddr_in addr;
	TAILQ_ENTRY(socket) entry;
    uint8_t allocated;
} __attribute__((__aligned__(64)));

TAILQ_HEAD(socket_list, socket);

struct epoll {
	struct epoll_socket_list inactive;
	struct epoll_socket_list active;

    spinlock_t lock;

    uint32_t num_active;
};

struct epoll_socket {
    struct socket* sock;
    struct epoll* epoll;

	TAILQ_ENTRY(epoll_socket) entry_socket;
	TAILQ_ENTRY(epoll_socket) entry_epoll;

    bool active;
    uint32_t mask;
    epoll_data_t data;
};

enum ix_fd_types {
    FD_UNUSED,
    FD_SOCKET,
    FD_EPOLL,
    FD_RELEASED
};

struct ix_file_handle {
    union {
        struct socket* s;
        struct epoll* e;
    } data;
    spinlock_t lock;
    enum ix_fd_types type;
    int owner;
} __attribute__((__aligned__(64)));

/* The per-CPU descriptor tables and socket chains are indexed by coreid, the
 * Linux CPU id of the thread (dp/core/cpu.c cpu_init_one() sets cpu_id to
 * CFG.cpu[i], which dp/core/cfg.c add_cpu() keeps below cpu_count <= NCPU),
 * not by the worker's index: every CPU id IX accepts has its own. */
#define MAX_CORES NCPU
#define CORE_MAX_SOCKS (32768)
#define MAX_SOCKS (MAX_CORES * CORE_MAX_SOCKS)

extern unsigned long* fds_bitmap[MAX_CORES];
extern struct ix_file_handle* fds;

extern struct socket_list listen_chain[MAX_CORES];
extern struct socket_list active_chain[MAX_CORES];
extern struct socket_list shutdown_chain[MAX_CORES];
extern __thread int coreid;

/* coreid is only set here: a CPU id without per-CPU tables aborts. */
static inline void ix_set_coreid(int cpu) {
    if (cpu < 0 || cpu >= MAX_CORES)
        panic("ix: CPU id %d is outside the socket layer's per-CPU tables [0, %d)\n", cpu, MAX_CORES);
    coreid = cpu;
}

extern __thread struct mempool ix_socket_pool;
extern __thread struct mempool ix_epoll_pool;
extern __thread struct mempool ix_epoll_socket_pool;
extern __thread struct mempool ix_sock_buf_pool;
extern __thread struct mempool ix_ip_tuple_pool;
/* maximum_flow send rings, taken from the datastore itself. */
extern struct mempool_datastore ix_send_buf_datastore;
extern __thread struct mempool ix_socket_pending_pool;

void ix_loop();
void ix_issue_write(struct socket* s);
void ix_issue_writes();

int ix_es_alloc(struct epoll_socket** epoll_socket);
int ix_socket_alloc(struct socket** socket);
int ix_epoll_alloc(struct epoll** epoll);

int ix_fd_slookup(int fd, struct socket** socket, bool released);
int ix_fd_elookup(int fd, struct epoll** epoll);
void ix_fd_srelease(struct socket* s);
void ix_fd_erelease(struct epoll* e);
int ix_fd_remove(int fd);
int ix_fd_close(int fd);

struct socket* listen_chain_search(hid_t handle, struct ip_tuple* id);
void listen_chain_remove(struct socket* l);

void ix_epoll_sock_close(struct socket* s);
void ix_epoll_clear(struct socket *s, uint32_t events);
void ix_epoll_set(struct socket *s, uint32_t events);

int ix_sock_epoll_ctl(struct socket* s, struct epoll* e, int op, struct epoll_event* event);
int ix_sock_epoll_wait(struct epoll* epoll, struct epoll_event *events, int max_events, int timeout);

void ix_sock_init(struct socket* socket, bool nonblocking);
void ix_sock_unchain(struct socket* s);
void ix_sock_fail(struct socket* s, int error);
void ix_epoll_init(struct epoll* e);

int ix_epoll_close(struct epoll* socket);
int ix_sock_close(struct socket* socket);
int ix_sock_shutdown(struct socket* sock, int how);
int ix_sock_bind(struct socket *s, const struct sockaddr *addr, socklen_t addrlen);
int ix_sock_connect(int fd, struct socket* s, const struct sockaddr *addr, socklen_t addrlen);
int ix_sock_listen(int fd, struct socket* s, int backlog);
int ix_sock_accept(struct socket *s, struct sockaddr *addr, socklen_t *addrlen);
int ix_sock_fcntl(struct socket* sock, int cmd, va_list args);
int ix_sock_getsockopt(struct socket* s, int level, int optname, void *optval, socklen_t *optlen);
int ix_sock_setsockopt(struct socket* s, int level, int optname, const void *optval, socklen_t optlen);
ssize_t ix_sock_read(struct socket* sock, void *buf, size_t len);
ssize_t ix_sock_recv(struct socket* sock, void *buf, size_t len, int flags);
ssize_t ix_sock_recvfrom(struct socket* sock, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen);
int ix_sock_recvmsg(struct socket* s, struct msghdr *msg, int flags);
ssize_t ix_sock_write(struct socket *sock, void *buf, size_t len);
ssize_t ix_sock_writev(struct socket *sock, const struct iovec *iov, int iovcnt);
ssize_t ix_sock_send(struct socket *sock, void *buf, size_t len, int flags);
ssize_t ix_sock_sendto(struct socket *sock, void *buf, size_t len, int flags, struct sockaddr *dest_addr, socklen_t addrlen);
ssize_t ix_sock_sendmsg(struct socket *sock, const struct msghdr *msg, int flags);

// XXX: we don't want to handle memory allocation error, just abort.
static inline void* calloc_or_die(const char* name, size_t num, size_t size) {
	void* object;
	if ((object = calloc(num, size)) == NULL) {
		panic("unable to allocate memory for %s (num: %lx, size: %lx) \n", name, num, size);
	}

	return object;
}

static inline void* malloc_or_die(const char* name, unsigned long size) {
    void *object;
    if ((object = malloc(size)) == NULL) {
        panic("unable to allocate memory for %s", name);
    }
    return object;
}

/* A send ring, or NULL once all maximum_flow are taken: the caller fails
 * its connection with ENOBUFS. */
static inline void* allocate_send_buf() {
    void* buf = mempool_datastore_alloc(&ix_send_buf_datastore);

    if (buf == NULL)
        log_warn("sock: all %d send rings (maximum_flow) of %d bytes are taken\n",
                 CFG.maximum_flow, SND_BUF_SIZE);
    return buf;
}

static inline void free_send_buf(void *buf) {
    mempool_datastore_free(&ix_send_buf_datastore, buf);
}

static inline struct socket* allocate_socket() {
    struct socket* s = NULL;
    if ((s = mempool_alloc(&ix_socket_pool)) == NULL) {
        panic("sock: fail to allocate socket\n");
    }
    s->allocated = 1;
    return s;
}

static inline void free_sock_buf(struct sock_buf* buf) {
    mempool_free(&ix_sock_buf_pool, buf);
}

static inline void free_socket(struct socket* sock) {
    struct sock_buf* chunk;

    if (sock->type == SOCK_CONNECTION && sock->data.conn.send_buffer) {
        free_send_buf(sock->data.conn.send_buffer);
        sock->data.conn.send_buffer = NULL;
    }

    if (sock->type == SOCK_CONNECTION) {
        while((chunk = STAILQ_FIRST(&sock->data.conn.recv))) {
            STAILQ_REMOVE_HEAD(&sock->data.conn.recv, entry);
            free_sock_buf(chunk);
        }
    }

    if (!TAILQ_EMPTY(&sock->epolls)) {
        log_warn("sock: free socket %p with non-empty epoll list\n", sock);
        raise(SIGABRT);
    }

    if (sock->allocated == 0) {
        log_err("detect double free of sock %sd!\n", sock);
        raise(SIGABRT);
    }
    sock->allocated = 0;
    mempool_free(&ix_socket_pool, sock);
}

static inline struct epoll* allocate_epoll() {
    struct epoll* ep;
    if ((ep = mempool_alloc(&ix_epoll_pool)) == NULL) {
        panic("sock: fail to allocate epoll");
    }
    return ep;
}

static inline void free_epoll(struct epoll* ep) {
    mempool_free(&ix_epoll_pool, ep);
}

static inline struct epoll_socket* allocate_epoll_socket() {
    struct epoll_socket* es;
    if ((es = mempool_alloc(&ix_epoll_socket_pool)) == NULL) {
        panic("sock: fail to allocate epoll socket");
    }
    return es;
}

static inline void free_epoll_socket(struct epoll_socket* es) {
    mempool_free(&ix_epoll_socket_pool, es);
}

static inline struct sock_buf* allocate_sock_buf() {
	struct sock_buf* sb;
    if ((sb = mempool_alloc(&ix_sock_buf_pool)) == NULL) {
        panic("sock: fail to allocate sock buf\n");
    }
	return sb;
}

static inline struct ip_tuple* allocate_id_tuple() {
    struct ip_tuple* ip;
    if ((ip = mempool_alloc(&ix_ip_tuple_pool)) == NULL) {
        panic("sock: fail to allocate id tuple\n");
    }
    return ip;
}

static inline void free_id_tuple(struct ip_tuple* tuple) {
    mempool_free(&ix_ip_tuple_pool, tuple);
}

static inline struct socket_pending* allocate_socket_pending() {
    struct socket_pending* pending;
    if ((pending = mempool_alloc(&ix_socket_pending_pool)) == NULL) {
        panic("sock: fail to allocate socket pending\n");
    }
    return pending;
}

static inline void free_socket_pending(struct socket_pending* pending) {
    mempool_free(&ix_socket_pending_pool, pending);
}

static inline void socket_lock(struct socket *s) {
#if defined(SOCK_LOCK)
    spin_lock(&(s->lock));
#endif
}

static inline void socket_unlock(struct socket* s) {
#if defined(SOCK_LOCK)
    spin_unlock(&(s->lock));
#endif
}

static inline void epoll_lock(struct epoll* e) {
#if defined(SOCK_LOCK)
    spin_lock(&(e->lock));
#endif
}

static inline void epoll_unlock(struct epoll* e) {
#if defined(SOCK_LOCK)
    spin_unlock(&(e->lock));
#endif
}

static inline uint64_t get_msecs(void)
{
    int ret;
    struct timespec ts;

    ret = clock_gettime(CLOCK_MONOTONIC, &ts);
    if (ret != 0) {
        panic("sock: clock_gettime failed\n");
    }

    return ts.tv_sec * 1000ULL + (ts.tv_nsec / 1000000ULL);
}

static inline void ix_prefetch0(const volatile void *p)
{
	asm volatile ("prefetcht0 %[p]" : : [p] "m" (*(const volatile char *)p));
}

static inline void ix_prefetch1(const volatile void *p)
{
	asm volatile ("prefetcht1 %[p]" : : [p] "m" (*(const volatile char *)p));
}

static inline void ix_prefetch2(const volatile void *p)
{
	asm volatile ("prefetcht2 %[p]" : : [p] "m" (*(const volatile char *)p));
}

static inline void ix_prefetch_non_temporal(const volatile void *p)
{
	asm volatile ("prefetchnta %[p]" : : [p] "m" (*(const volatile char *)p));
}

#endif
