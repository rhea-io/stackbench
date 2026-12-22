#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <unistd.h>

#include <ix/types.h>
#include <ix/syscall.h>
#include <ix/ix_tp.h>

#include "internal.h"
#include "bsyscall.h"
#include "log.h"

/* Per CPU, as the native listener: tcp_listen_with_backlog() registers it on
 * the listening CPU's listen_pcbs only, so only that CPU's SYNs reach it and
 * only that CPU's knocks name it. Each list is its CPU's alone: no lock. */
struct socket_list listen_chain[MAX_CORES];
struct socket_list active_chain[MAX_CORES];
struct socket_list shutdown_chain[MAX_CORES];

static inline bool is_sock_non_blocking(struct socket* sock) {
    return (sock->flags & SOF_NONBLOCK) == SOF_NONBLOCK;
}

static inline bool is_sock_rx_closed(struct socket* sock) {
    return (sock->data.conn.flags & CONN_RX_CLOSED) == CONN_RX_CLOSED;
}

static inline bool is_sock_tx_closed(struct socket* sock) {
    return (sock->data.conn.flags & CONN_TX_CLOSED) == CONN_TX_CLOSED;
}

/* A reset connection still delivers its buffered data, then its error. */
static inline bool is_sock_readable(struct socket* sock) {
    return sock->type == SOCK_CONNECTION &&
        (sock->data.conn.status == SOC_CONNECTED || sock->data.conn.status == SOC_FAILED);
}

static inline int take_error(struct socket* sock) {
    int error = sock->data.conn.error;

    sock->data.conn.error = 0;
    return error;
}

/* End of input: the pending error once, then 0 as on Linux. */
static inline ssize_t recv_eof(struct socket* sock) {
    int error = take_error(sock);

    if (error) {
        errno = error;
        return -1;
    }
    return 0;
}

static int send_errno(struct socket* s) {
    int error;

    if (s->type != SOCK_CONNECTION)
        return ENOTCONN;
    if (s->data.conn.status == SOC_FAILED)
        return (error = take_error(s)) ? error : EPIPE;
    if (s->data.conn.status != SOC_CONNECTED)
        return ENOTCONN;
    return EPIPE;
}

/*
 * s->entry links a connection into at most one per-core list: active_chain
 * while it has unsubmitted data, or shutdown_chain while its FIN is retried.
 * A NULL tqe_prev means neither. shutdown_chain also holds connections
 * closed before their connect returned until their native close is issued;
 * they are CONN_CLOSE_QUEUED, and nothing unchains those.
 */
void ix_sock_unchain(struct socket* s) {
    if (s->entry.tqe_prev == NULL)
        return;

    if (s->data.conn.flags & CONN_TX_SHUT_RETRY) {
        s->data.conn.flags &= ~CONN_TX_SHUT_RETRY;
        TAILQ_REMOVE(&shutdown_chain[coreid], s, entry);
    } else {
        TAILQ_REMOVE(&active_chain[coreid], s, entry);
    }
    s->entry.tqe_prev = NULL;
}

/* The connection cannot send or receive any more; report @error once. */
void ix_sock_fail(struct socket* s, int error) {
    s->data.conn.status = SOC_FAILED;
    s->data.conn.error = error;
    s->data.conn.flags |= CONN_RX_CLOSED | CONN_TX_CLOSED;
    s->data.conn.flags &= ~CONN_TX_SHUT_PENDING;
    /* Unsent data is lost; the socket can be freed by the next close. */
    ix_sock_unchain(s);
    ix_epoll_set(s, EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP);
}

static inline size_t copy_to_buf(struct socket* sock, void *buf, size_t len, int flags) {
    size_t off = 0;
    size_t size;
    struct sock_buf* chunk;

    while(((chunk = STAILQ_FIRST(&sock->data.conn.recv)) != NULL) && off < len) {
        size = min(chunk->len - chunk->off, len - off);
        memcpy(buf + off, chunk->buf + chunk->off, size);
        if (!((flags & MSG_PEEK) == MSG_PEEK)) {
            chunk->off += size;
        }
        off+= size;

        if (chunk->off == chunk->len) {
            STAILQ_REMOVE_HEAD(&sock->data.conn.recv, entry);
            free_sock_buf(chunk);
        }
    }

    assert(off <= len);
    return off;
}

static void listen_chain_add(struct socket* l) {
    assert(l->type == SOCK_LISTENER);
    TAILQ_INSERT_TAIL(&listen_chain[coreid], l, entry);
}

void listen_chain_remove(struct socket* l) {
    assert(l->type == SOCK_LISTENER);
    TAILQ_REMOVE(&listen_chain[coreid], l, entry);
}

struct socket* listen_chain_search(hid_t handle, struct ip_tuple* id) {
    struct socket* c = NULL;

    if (TAILQ_EMPTY(&listen_chain[coreid])) {
        errno = ENOENT;
        goto out;
    }

    TAILQ_FOREACH(c, &listen_chain[coreid], entry) {
        socket_lock(c);


        if (((c->addr.sin_addr.s_addr == INADDR_ANY) || (id->dst_ip == ntohl(c->addr.sin_addr.s_addr))) && id->dst_port == ntohs(c->addr.sin_port) && handle == c->data.listener.handle) {
            // go out with the sock lock held!
            goto out;
        }
        socket_unlock(c);
    }

out:
    return c;
}

void ix_sock_init(struct socket* s, bool nonblocking) {
    s->type = SOCK_SOCKET;
    s->flags = 0;
    s->ep_events = 0;

    memset(&s->data, 0, sizeof(s->data));
    s->entry.tqe_prev = NULL;

    TAILQ_INIT(&s->epolls);

    if (nonblocking) {
        s->flags |= SOF_NONBLOCK;
    }
}

void ix_epoll_init(struct epoll* e) {
    TAILQ_INIT(&e->active);
    TAILQ_INIT(&e->inactive);
    e->num_active = 0;
}

// return non-zero to indicate that this socket should not be freed.
int ix_sock_close(struct socket* s) {
    struct socket_pending* sp;
    int ret = 1;

    ix_epoll_sock_close(s);

    if (s->type == SOCK_CONNECTION) {

        if (s->data.conn.flags & CONN_CLOSE_QUEUED) {
            socket_unlock(s);
            return 1; /* The outstanding close return owns fd/socket cleanup. */
        }

        /* The full close below supersedes a pending write half-close. */
        s->data.conn.flags &= ~CONN_TX_SHUT_PENDING;
        if (s->data.conn.flags & CONN_TX_SHUT_RETRY)
            ix_sock_unchain(s);

        bool close_now = s->data.conn.status == SOC_FAILED || s->data.conn.send_buf_len == 0;
        s->data.conn.status = s->data.conn.status == SOC_FAILED ? SOC_FAILED : SOC_CLOSED;

        if (s->data.conn.flags & CONN_CONNECT_PENDING) {
            /* No handle to close yet, never a guessed one: the connect's
             * return closes the connection it names, or releases the
             * descriptor if there is none. */
            s->data.conn.flags |= CONN_CLOSE_QUEUED;
            socket_unlock(s);
        } else if (close_now && s->data.conn.handle != -1) {
            hid_t handle = s->data.conn.handle;
            int force = (s->flags & SOF_LINGER) ? 1 : 0;

            s->data.conn.flags |= CONN_CLOSE_QUEUED;
            socket_unlock(s);
            ix_tcp_close(handle, force);
        } else {
            if (close_now)
                ret = 0;
            socket_unlock(s);
        }

    } else if (s->type == SOCK_SOCKET) {
        /* Never connected nor listening: no return or event names it. */
        ret = 0;
        socket_unlock(s);
    } else if (s->type == SOCK_LISTENER) {
        ix_fd_srelease(s);
        /* Knocks still queued for it are rejected from now on. */
        listen_chain_remove(s);
        while ((sp = STAILQ_FIRST(&s->data.listener.pendings)) != NULL) {
            // It's safe to held the sock lock because it's now the only user
            // of the sock.
            STAILQ_REMOVE_HEAD(&s->data.listener.pendings, entry);
            ix_tcp_close(sp->handle, 1);
            free_id_tuple(sp->id);
            free_socket_pending(sp);
        }
        s->data.listener.pend_cnt = 0;
        /* After the resets, which name no descriptor: the return of the
         * native close is the last to name this one and releases it. */
        ix_tcp_close(s->data.listener.handle, 0);
    }

    if (ret == 0) {
        free_socket(s);
    }
    return ret;
}

int ix_sock_shutdown(struct socket* sock, int how) {
    hid_t handle;

    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) {
        errno = EINVAL;
        return -1;
    }

    /* Only the native write half-close exists; never substitute a close. */
    if (how != SHUT_WR) {
        errno = EOPNOTSUPP;
        return -1;
    }

    if (sock->type != SOCK_CONNECTION || sock->data.conn.status != SOC_CONNECTED) {
        errno = ENOTCONN;
        return -1;
    }

    if (is_sock_tx_closed(sock)) {
        return 0;
    }

    sock->data.conn.flags |= CONN_TX_CLOSED;
    ix_epoll_set(sock, EPOLLOUT | (is_sock_rx_closed(sock) ? EPOLLHUP : 0));

    /* The FIN follows all accepted data; on_tcp_sent issues it once the
     * last byte is acknowledged. */
    if (sock->data.conn.send_buf_len) {
        sock->data.conn.flags |= CONN_TX_SHUT_PENDING;
        return 0;
    }

    handle = sock->data.conn.handle;
    socket_unlock(sock);
    ix_tcp_shutdown(handle);
    socket_lock(sock);

    return 0;
}

int ix_sock_bind(struct socket *s, const struct sockaddr *addr, socklen_t addrlen) {
    if (addrlen != sizeof(s->addr) || addr->sa_family != AF_INET) {
        errno = EINVAL;
        return -1;
    }

    memcpy(&s->addr, addr, sizeof(s->addr));

    s->flags |= SOF_BOUND;
    return 0;
}

int ix_sock_connect(int fd, struct socket* s, const struct sockaddr *addr, socklen_t addrlen) {
    struct ip_tuple* id;
    struct sockaddr_in* addr_in;
    void *send_buffer;

    if (s->type == SOCK_LISTENER || (s->type == SOCK_CONNECTION && s->data.conn.status == SOC_CONNECTED)) {
        errno = EISCONN;
        return -1;
    }

    if (s->type == SOCK_CONNECTION && s->data.conn.status == SOC_CONNECTING) {
        errno = EALREADY;
        return -1;
    }

    /* As on Linux, a failed attempt reports its error, then ECONNABORTED. */
    if (s->type == SOCK_CONNECTION && s->data.conn.status == SOC_FAILED) {
        errno = take_error(s);
        if (!errno)
            errno = ECONNABORTED;
        return -1;
    }

    if (addrlen != sizeof(s->addr) || addr->sa_family != AF_INET) {
        errno = EINVAL;
        return -1;
    }

    /* All maximum_flow send rings taken: the socket stays as it was. */
    if ((send_buffer = allocate_send_buf()) == NULL) {
        errno = ENOBUFS;
        return -1;
    }

    s->type = SOCK_CONNECTION;
    s->data.conn.status = SOC_CONNECTING;
    /* Until the connect returns: nothing can name the connection yet. */
    s->data.conn.handle = -1;
    s->data.conn.flags = CONN_CONNECT_PENDING;

    memcpy(&s->data.conn.remote, addr, sizeof(struct sockaddr_in));
    s->data.conn.send_buffer = send_buffer;
    s->data.conn.send_buf_start = 0;
    s->data.conn.send_buf_off = 0;
    s->data.conn.send_buf_len = 0;

    STAILQ_INIT(&s->data.conn.recv);

    s->id = allocate_id_tuple();

    addr_in = (struct sockaddr_in*) addr;

    // only dest addr / port are valid.
    s->id->dst_ip = ntohl(addr_in->sin_addr.s_addr);
    s->id->dst_port = ntohs(addr_in->sin_port);

    socket_unlock(s);
    ix_tcp_connect(s->id, fd);
    socket_lock(s);

    if ((s->flags & SOF_NONBLOCK) == SOF_NONBLOCK)  {
        errno  = EINPROGRESS;
        return -1;
    } else {
        do {
            log_debug("blocking connect another try\n");
            socket_unlock(s);
            ix_loop();
            socket_lock(s);
        } while (s->data.conn.status == SOC_CONNECTING);

        if (s->data.conn.status != SOC_CONNECTED) {
            errno = take_error(s);
            if (!errno)
                errno = ECONNABORTED;
            return -1;
        }
    }
    return 0;
}

int ix_sock_listen(int fd, struct socket* s, int backlog) {
    int local;

    if (s->type != SOCK_SOCKET) {
        errno = EOPNOTSUPP;
        return -1;
    }

    if ((s->flags & SOF_BOUND) != SOF_BOUND) {
        errno = EINVAL;
        return -1;
    }

    s->type = SOCK_LISTENER;
    s->data.listener.backlog = backlog;
    STAILQ_INIT(&s->data.listener.pendings);
    s->data.listener.pend_cnt = 0;

    s->data.listener.id.src_port = ntohs(s->addr.sin_port);
    s->data.listener.id.src_ip = ntohl(s->addr.sin_addr.s_addr);

    // Currently listen_chain_add is only used here.
    listen_chain_add(s);

    socket_unlock(s);
    local = ((s->flags & SOF_REUSEPORT) == SOF_REUSEPORT) ? 0 : 1;
    log_info("ix_sock_listen (sock: %p): try to listen on %d, %s \n", s, ntohs(s->addr.sin_port), local ? "locally": "globally");

    ix_tcp_listen(&s->data.listener.id, fd, local);
    ix_flush();

    socket_lock(s);

    return 0;
}

int ix_sock_accept(struct socket *s, struct sockaddr *addr, socklen_t *addrlen) {
    int newfd;
    struct socket* new_sock;
    struct socket_pending* candidate;
    void *send_buffer;

    if (s->type != SOCK_LISTENER) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (s->data.listener.pend_cnt == 0) {
        if ((s->flags & SOF_NONBLOCK) == SOF_NONBLOCK) {
            errno = EAGAIN;
            return -1;
        } else {
            do {
                log_debug("blocking accept another try\n");
                socket_unlock(s);
                ix_loop();
                socket_lock(s);
            } while(s->data.listener.pend_cnt == 0);
        }
    }

    assert(s->data.listener.pend_cnt > 0);
    assert(!STAILQ_EMPTY(&s->data.listener.pendings));

    candidate = STAILQ_FIRST(&s->data.listener.pendings);

    send_buffer = allocate_send_buf();
    if (!send_buffer || (newfd = ix_socket_alloc(&new_sock)) < 0) {
        /* No send ring (ENOBUFS) or no descriptor (EMFILE). lwIP has
         * already established the connection and IX cannot reject it, so
         * it is reset as on_tcp_knock resets one beyond the backlog, never
         * left queued without an owner. */
        int error = send_buffer ? errno : ENOBUFS;
        hid_t handle = candidate->handle;

        if (send_buffer)
            free_send_buf(send_buffer);

        STAILQ_REMOVE_HEAD(&s->data.listener.pendings, entry);
        s->data.listener.pend_cnt--;
        if (s->data.listener.pend_cnt == 0) {
            ix_epoll_clear(s, EPOLLIN);
        }
        free_id_tuple(candidate->id);
        free_socket_pending(candidate);

        socket_unlock(s);
        ix_tcp_close(handle, 1);
        socket_lock(s);

        /* A flush in ix_tcp_close may have set errno. */
        errno = error;
        return -1;
    }

    new_sock->type = SOCK_CONNECTION;
    new_sock->ep_events = 0;
    new_sock->flags = 0;
    new_sock->entry.tqe_prev = NULL;

    memcpy(&new_sock->addr, &s->addr, sizeof(struct sockaddr_in));

    new_sock->data.conn.handle = candidate->handle;
    new_sock->data.conn.status = SOC_CONNECTED;
    new_sock->data.conn.flags = 0;
    new_sock->data.conn.error = 0;

    // TODO(minhuw): consider endian here?
    new_sock->data.conn.remote.sin_family = AF_INET;
    new_sock->data.conn.remote.sin_addr.s_addr = htonl(candidate->id->src_ip);
    new_sock->data.conn.remote.sin_port = htons(candidate->id->src_port);

    new_sock->data.conn.send_buffer = send_buffer;
    new_sock->data.conn.send_buf_start = 0;
    new_sock->data.conn.send_buf_off = 0;
    new_sock->data.conn.send_buf_len = 0;

    STAILQ_INIT(&new_sock->data.conn.recv);

    STAILQ_REMOVE_HEAD(&s->data.listener.pendings, entry);
    s->data.listener.pend_cnt--;
    if (s->data.listener.pend_cnt == 0) {
        ix_epoll_clear(s, EPOLLIN);
    }

    free_id_tuple(candidate->id);
    free_socket_pending(candidate);

    socket_unlock(s);
    socket_unlock(new_sock);

    log_debug("accept handle: %lx with %d \n", new_sock->data.conn.handle, newfd);
    ix_tcp_accept(new_sock->data.conn.handle, newfd);
    socket_lock(s);

    if (addr && addrlen) {
        memcpy(addr, &new_sock->data.conn.remote, sizeof(struct sockaddr_in));
        *addrlen = sizeof(struct sockaddr_in);
    }

    return newfd;
}

int ix_sock_fcntl(struct socket* sock, int cmd, va_list args) {
    int ret = 0;
    int iarg;

    switch(cmd) {
        case F_GETFL:
            if ((sock->flags & SOF_NONBLOCK) == SOF_NONBLOCK) {
                ret |= SOCK_NONBLOCK;
            }
            break;
        case F_SETFL:
            /* update flags */
            iarg = va_arg(args, int);

            if ((iarg & ~(O_NONBLOCK)) != 0) {
                errno = ENOTSUP;
                return -1;
            }

            if ((iarg & O_NONBLOCK) == 0) {
                sock->flags &= ~SOF_NONBLOCK;
            } else {
                sock->flags |= SOF_NONBLOCK;
            }
            break;
        case F_GETFD:
            break;
        default:
            errno = ENOTSUP;
            return -1;
    }

    return ret;
}

int ix_sock_getsockopt(struct socket* s, int level, int optname, void *optval, socklen_t *optlen) {
    int res;
    int ret = 0;

    if (level == IPPROTO_TCP && optname == TCP_NODELAY) {
        res = 1;
    } else if (level == SOL_SOCKET && (optname == SO_RCVBUF || optname == SO_SNDBUF)) {
        res = optname == SO_RCVBUF ? CFG.recv_buffer : CFG.send_buffer;
    } else if (level == SOL_SOCKET && optname == SO_ERROR) {
        res = s->type == SOCK_CONNECTION ? take_error(s) : 0;
    } else {
        errno = ENOTSUP;
        ret = -1;
    }
    // a little bit mess here.
    memcpy(optval, &res, min(*optlen, sizeof(res)));
    *optlen = sizeof(res);
    return ret;
}

int ix_sock_setsockopt(struct socket* s, int level, int optname, const void *optval, socklen_t optlen) {
    int ret = 0;
	struct linger ling;

    if (level == IPPROTO_TCP && optname == TCP_NODELAY) {

    } else if (level == SOL_SOCKET && optname == SO_LINGER) {
        memcpy(&ling, optval, sizeof(ling));
        if (ling.l_onoff) {
            s->flags |= SOF_LINGER;
        } else {
            s->flags &= ~SOF_LINGER;
        }
    } else if (level == SOL_SOCKET && optname == SO_REUSEPORT) {
        s->flags |= SOF_REUSEPORT;
    } else if (level == SOL_SOCKET && optname == SO_REUSEADDR) {
        return 0;
    } else if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        return 0;
    } else if (level == SOL_SOCKET && optname == SO_RCVBUF) {
        return 0;
    } else if (level == SOL_SOCKET && optname == SO_RCVLOWAT) {
        return 0;
    } else { // In fact, we support almost nothing, silent ignore later if test
             // code really ask for them.
        errno = ENOTSUP;
        return -1;
    }

    return ret;
}

int ix_sock_recvmsg(struct socket* s, struct msghdr *msg, int flags) {
    size_t i, ret = 0, len = 0;
    struct iovec* iov;

    if (!is_sock_readable(s)) {
        errno = ENOTCONN;
        return -1;
    }

    if (msg->msg_iovlen == 0) {
        return 0;
    }

    if (STAILQ_EMPTY(&s->data.conn.recv)) {
        if (is_sock_rx_closed(s)) {
            return recv_eof(s);
        }
        if (is_sock_non_blocking(s)) {
            socket_unlock(s);
            ix_loop();
            socket_lock(s);
            errno = EAGAIN;
            return -1;
        } else {
            do {
                log_debug("blocking recvmsg another try\n");
                socket_unlock(s);
                ix_loop();
                socket_lock(s);
            } while (STAILQ_EMPTY(&s->data.conn.recv) && !is_sock_rx_closed(s));

            if (STAILQ_EMPTY(&s->data.conn.recv)) {
                return recv_eof(s);
            }
        }
    }

    for (i = 0; i < msg->msg_iovlen && !STAILQ_EMPTY(&s->data.conn.recv); i++) {
        iov = &msg->msg_iov[i];
        len = copy_to_buf(s, iov->iov_base, iov->iov_len, flags);
        ret += len;

        // There is no enough data to satisfy this call.
        if (len < iov->iov_len) {
            break;
        }
    }

    // Don't clear the EPOLLIN flag if the RX side of the socket is closed.
    if (STAILQ_EMPTY(&s->data.conn.recv) && !is_sock_rx_closed(s)) {
        ix_epoll_clear(s, EPOLLIN);
    }

    socket_unlock(s);
    // TODO(minhuw): check how kernel handles recv_done
    if ((flags & MSG_PEEK) == 0) {
        ix_tcp_recv_done(s->data.conn.handle, ret);
    }
    socket_lock(s);

    return ret;
}

static inline ssize_t send_simple(struct socket* s, void* buf, size_t len, int flags) {
    size_t size, first_step, off;

    if (s->type != SOCK_CONNECTION || s->data.conn.status != SOC_CONNECTED || is_sock_tx_closed(s)) {
        log_info("send error!, s: %p, s->type: %d, s->data.conn.status: %d, sock->data.conn.flags: %d\n", s, s->type, s->data.conn.status, s->data.conn.flags);
        errno = send_errno(s);
        return -1;
    }

    if (len == 0) {
        return 0;
    }


    if (s->data.conn.send_buf_len == SND_BUF_SIZE) {
        // TODO(minhuw): possible bug: application writes to a non-blocking socket
        // with a full sending buffer and gets EAGAIN. It believes that it will
        // finally get the opportunity to pour data in and repeats the operation as
        // shown below:
        // while (sent < len) {
        //     ret = send(fd, buf + sent, len - sent);
        //     if (ret < 0 && errno != EAGAIN) {
        //         break;
        //     }
        //     sent += ret > 0 ? ret : 0;
        // }
        // It works for Linux and userspace stacks with separate network threads.
        // But it traps in a infinite loop in IX......
        if (is_sock_non_blocking(s)) {
            socket_unlock(s);
            ix_loop();
            socket_lock(s);
            errno = EAGAIN;
            return -1;
        } else {
            do {
                socket_unlock(s);
                log_debug("blocking send another try\n");
                ix_loop();
                socket_lock(s);
            } while (s->data.conn.send_buf_len == SND_BUF_SIZE && s->data.conn.status == SOC_CONNECTED);

            if (s->data.conn.status != SOC_CONNECTED) {
                errno = send_errno(s);
                return -1;
            }
        }
    }

    if (s->data.conn.send_buf_start == ((s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE)) {
#if defined (TRACEPOINT_ENABLED)
        static __thread int tx_tracking_idx = 0;
        tx_tracking_idx++;
        if (lttng_ust_tracepoint_enabled(ix, activate)) {
            lttng_ust_do_tracepoint(ix, activate, (uint64_t)s, tx_tracking_idx, len, s->data.conn.send_buf_off, s->data.conn.send_buf_len, s->data.conn.send_buf_start);
        }
#endif
        TAILQ_INSERT_TAIL(&active_chain[coreid], s, entry);
    }

    // log_warn("send simple on %p, start: %d, off: %d, len: %d, send: %d \n", s, s->data.conn.send_buf_start, s->data.conn.send_buf_off, s->data.conn.send_buf_len, len);

    size = min(len, SND_BUF_SIZE - s->data.conn.send_buf_len);
    off = (s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE;

    first_step = min(size, SND_BUF_SIZE - off);

    memcpy(s->data.conn.send_buffer + off, buf, first_step);
    memcpy(s->data.conn.send_buffer, buf + first_step, size - first_step);

    s->data.conn.send_buf_len += size;

#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(ix, send_simple)) {
        lttng_ust_do_tracepoint(ix, send_simple, (uint64_t)s, 0, len, s->data.conn.send_buf_off, s->data.conn.send_buf_len, s->data.conn.send_buf_start);
    }
#endif

    if (s->data.conn.send_buf_len == SND_BUF_SIZE) {
        ix_epoll_clear(s, EPOLLOUT);
    }

    return size;
}

static inline ssize_t sendmsg_simple(struct socket* s, const struct msghdr *msg, int flags) {
    int i;
    size_t ret = 0, total_len = 0, size, off, len, first_step;
    struct iovec* iov;

    if (s->type != SOCK_CONNECTION || s->data.conn.status != SOC_CONNECTED || is_sock_tx_closed(s)) {
        errno = send_errno(s);
        return -1;
    }

    for (i = 0; i < msg->msg_iovlen; i++) {
        total_len += msg->msg_iov[i].iov_len;
    }

    if (msg->msg_iovlen == 0 || total_len == 0) {
        return 0;
    }

    if (s->data.conn.send_buf_len == SND_BUF_SIZE) {
        if (is_sock_non_blocking(s)) {
            socket_unlock(s);
            ix_loop();
            socket_lock(s);
            errno = EAGAIN;
            return -1;
        } else {
            do {
                socket_unlock(s);
                log_debug("blocking sendmsg another try\n");
                ix_loop();
                socket_lock(s);
            } while (s->data.conn.send_buf_len == SND_BUF_SIZE && s->data.conn.status == SOC_CONNECTED);

            if (s->data.conn.status != SOC_CONNECTED) {
                errno = send_errno(s);
                return -1;
            }
        }
    }

    if (s->data.conn.send_buf_start == ((s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE)) {
        TAILQ_INSERT_TAIL(&active_chain[coreid], s, entry);
    }

    for (i = 0; i < msg->msg_iovlen && s->data.conn.send_buf_len < SND_BUF_SIZE; i++) {
        iov = &msg->msg_iov[i];
        len = iov->iov_len;

        size = min(len, SND_BUF_SIZE - s->data.conn.send_buf_len);
        off = (s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE;
        first_step = min(size, SND_BUF_SIZE - off);

        memcpy(s->data.conn.send_buffer + off, iov->iov_base, first_step);
        memcpy(s->data.conn.send_buffer, iov->iov_base + first_step, size - first_step);

        s->data.conn.send_buf_len += size;

        ret += size;
    }

    if (s->data.conn.send_buf_len == SND_BUF_SIZE) {
        ix_epoll_clear(s, EPOLLOUT);
    }

    return ret;
}

static bool rx_closed(struct socket* sock) {
    return STAILQ_EMPTY(&sock->data.conn.recv) && (sock->data.conn.status != SOC_CONNECTED || is_sock_rx_closed(sock));
}

static inline ssize_t recv_simple(struct socket* sock, void* buf, size_t len, int flags) {
    size_t recvd = 0, size;
    struct sock_buf* sb;

    if (!is_sock_readable(sock)) {
        errno = ENOTCONN;
        return -1;
    }

    if (len == 0) {
        return 0;
    }

    if (STAILQ_EMPTY(&sock->data.conn.recv)) {
        if (is_sock_rx_closed(sock)) {
            return recv_eof(sock);
        }
        if (is_sock_non_blocking(sock)) {
            socket_unlock(sock);
            ix_loop();
            socket_lock(sock);
            errno = EAGAIN;
            return -1;
        } else {
            do {
                socket_unlock(sock);
                log_debug("blocking recv another try\n");
                ix_loop();
                socket_lock(sock);
            } while (STAILQ_EMPTY(&sock->data.conn.recv) && !is_sock_rx_closed(sock));

            if (STAILQ_EMPTY(&sock->data.conn.recv)) {
                return recv_eof(sock);
            }
        }
    }

    recvd = copy_to_buf(sock, buf, len, flags);

    // Don't clear the EPOLLIN flag if the RX side of the socket is closed.
    if (STAILQ_EMPTY(&sock->data.conn.recv) && !is_sock_rx_closed(sock)) {
        ix_epoll_clear(sock, EPOLLIN);
    }

    socket_unlock(sock);
    if ((flags & MSG_PEEK) == 0) {
        ix_tcp_recv_done(sock->data.conn.handle, recvd);
    }
    socket_lock(sock);
    return recvd;
}

ssize_t ix_sock_read(struct socket* sock, void *buf, size_t len) {
    return recv_simple(sock, buf, len, 0);
}

ssize_t ix_sock_recv(struct socket* sock, void *buf, size_t len, int flags) {
    return recv_simple(sock, buf, len, flags);
}

ssize_t ix_sock_recvfrom(struct socket* sock, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    ssize_t ret;

    ret = recv_simple(sock, buf, len, flags);

    if (src_addr != NULL) {
        memcpy(src_addr, &sock->data.conn.remote, sizeof(struct sockaddr_in));
        *addrlen = sizeof(struct sockaddr_in);
    }

    return ret;
}

ssize_t ix_sock_write(struct socket *sock, void *buf, size_t len) {
    return send_simple(sock, buf, len, 0);
}

ssize_t ix_sock_writev(struct socket *sock, const struct iovec *iov, int iovcnt) {
    size_t len = 0, ret = 0;
    int i;

    for (i = 0; i < iovcnt; i++) {
        ret = send_simple(sock, iov[i].iov_base, iov[i].iov_len, 0);
        if (ret == -1) {
            // The earlier iovecs' bytes are already in the send ring: return
            // them, as Linux's writev does, or a caller's retry sends them twice.
            return len > 0 ? len : -1;
        }
        len += ret;
        if (ret < iov[i].iov_len) {
            break;
        }
    }

    return len;
}

ssize_t ix_sock_send(struct socket *sock, void *buf, size_t len, int flags) {
    return send_simple(sock, buf, len, flags);
}

ssize_t ix_sock_sendmsg(struct socket *sock, const struct msghdr *msg, int flags) {
    return sendmsg_simple(sock, msg, flags);
}

ssize_t ix_sock_sendto(struct socket *sock, void *buf, size_t len, int flags, struct sockaddr *dest_addr, socklen_t addrlen) {
    return send_simple(sock, buf, len, flags);
}
