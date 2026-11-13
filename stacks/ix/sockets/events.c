#include "events.h"
#include "bsyscall.h"
#include "internal.h"

#include <ix/ix_tp.h>

static void check_seq_invaraince(struct socket* sock) {
    size_t send_buf_off = sock->data.conn.send_buf_off;
    size_t send_buf_start = sock->data.conn.send_buf_start;
    size_t send_buf_end = (sock->data.conn.send_buf_off + sock->data.conn.send_buf_len) % SND_BUF_SIZE;

    assert(((send_buf_off <= send_buf_start) && (send_buf_start <= send_buf_end))
    || ((send_buf_start <= send_buf_end) && (send_buf_end <= send_buf_off))
    || ((send_buf_end <= send_buf_off) && (send_buf_off <= send_buf_start)));
}

static int ret_errno(long ret) {
    switch (-ret) {
    case RET_NOMEM:
        return ENOMEM;
    case RET_NOBUFS:
        return ENOBUFS;
    case RET_INVAL:
        return EINVAL;
    case RET_CONNREFUSED:
        return ECONNREFUSED;
    case RET_ADDRNOTAVAIL:
        return EADDRNOTAVAIL;
    default:
        /* A closed or invalid handle: the connection is gone. */
        return ECONNRESET;
    }
}

/* start of ksys return */
void on_udp_send_return(struct socket* s, int ret) {
    panic("on_udp_send not supported yet.");
}

void on_udp_sendv_return(struct socket* s, int ret) {
    panic("on_udp_sendv not supported yet.");
}

void on_udp_recv_done_return(struct socket* s, int ret) {
    panic("on_udp_recv_done not supported yet.");
}

/* Returns non-zero once it released @fd and freed @s. */
int on_tcp_connect_return(int fd, struct socket* s, long ret) {
    assert(s->id);
    free_id_tuple(s->id);
    s->id = NULL;
    s->data.conn.flags &= ~CONN_CONNECT_PENDING;

    /* Closed before this return, the first to name its connection. */
    if (s->data.conn.flags & CONN_CLOSE_QUEUED) {
        if (ret < 0) {
            /* No native connection: nothing else names the descriptor. */
            if (ix_fd_remove(fd)) {
                log_err("fail to close fd (%d) from on_tcp_connect_return\n", fd);
            }
            ix_fd_srelease(s);
            free_socket(s);
            return 1;
        }
        /* No command can be queued while returns are handled: the next
         * loop pass issues the close (ix_issue_shutdowns), whose return
         * releases the descriptor. */
        s->data.conn.handle = ret;
        TAILQ_INSERT_TAIL(&shutdown_chain[coreid], s, entry);
        return 0;
    }

    if (ret < 0) {
        /* No native connection exists; close frees the socket directly. */
        s->data.conn.handle = -1;
        ix_sock_fail(s, ret_errno(ret));
        return 0;
    }
    s->data.conn.status = SOC_CONNECTING;
    s->data.conn.handle = ret;
    return 0;
}

void on_tcp_accept_return(struct socket* s, long ret) {
    if (ret < 0) {
        ix_sock_fail(s, ret_errno(ret));
        return;
    }
    s->data.conn.status = SOC_CONNECTED;
    ix_epoll_set(s, EPOLLOUT);
}

void on_tcp_send_return(struct socket* s, long ret) {
    panic("dp doesn't support tcp_send");
}

void on_tcp_sendv_return(struct socket* s, long ret) {
    s->data.conn.pending_send = false;

    if (s->data.conn.status == SOC_FAILED) {
        // XXX: epoll must be updated by the function
        // modifies the connection status.
        return;
    }

#if defined (TRACEPOINT_ENABLED)
        static __thread int rx_tracking_idx = 0;
        rx_tracking_idx++;
        if (lttng_ust_tracepoint_enabled(ix, recv_simple)) {
            lttng_ust_do_tracepoint(ix, recv_simple, (uint64_t)s, rx_tracking_idx, ret, s->data.conn.send_buf_off, s->data.conn.send_buf_len, s->data.conn.send_buf_start);
        }
#endif

    /* Without progress (tcp_write() ERR_MEM), the socket stays on the
     * active chain: start == end below also holds for a full ring nothing
     * of which was submitted. */
    if (ret <= 0) {
        if (ret < 0)
            ix_sock_fail(s, ret_errno(ret));
        return;
    }

    s->data.conn.send_buf_start = (s->data.conn.send_buf_start + ret) % SND_BUF_SIZE;

    // nomore to send. remove it from the active chain.
    if (s->data.conn.send_buf_start == ((s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE)) {
#if defined (TRACEPOINT_ENABLED)
        if (lttng_ust_tracepoint_enabled(ix, deactivate)) {
            lttng_ust_do_tracepoint(ix, deactivate, (uint64_t)s, rx_tracking_idx, ret, s->data.conn.send_buf_off, s->data.conn.send_buf_len, s->data.conn.send_buf_start);
        }
#endif
        if (s->entry.tqe_prev == NULL) {
            log_warn("socket %p is not in the active chain, abort\n", s);
            exit(-1);
        }
        TAILQ_REMOVE(&active_chain[coreid], s, entry);
        s->entry.tqe_prev = NULL;
    }

    check_seq_invaraince(s);
}

void on_tcp_recv_done_return(struct socket* s, long ret) {
    if (s->data.conn.status != SOC_CONNECTED) {
        return;
    }

    if (ret < 0) {
        ix_sock_fail(s, ret_errno(ret));
    }
    return;
}

void on_tcp_shutdown_return(struct socket* s, long ret) {
    /* The FIN could not be queued yet; ix_loop retries it once per pass. */
    if ((ret == -RET_NOMEM || ret == -RET_AGAIN) && s->type == SOCK_CONNECTION &&
        s->data.conn.status == SOC_CONNECTED &&
        !(s->data.conn.flags & (CONN_CLOSE_QUEUED | CONN_TX_SHUT_RETRY))) {
        s->data.conn.flags |= CONN_TX_SHUT_RETRY;
        TAILQ_INSERT_TAIL(&shutdown_chain[coreid], s, entry);
    }
}

void on_tcp_close_return(int fd, struct socket* s, long ret) {
    // we have clear all states anyway, no matter what dp says.
    if (ix_fd_remove(fd)) {
        log_err("fail to close fd (%d) from on_tcp_close_return\n", fd);
    }
    ix_fd_srelease(s);
    free_socket(s);

    return;
}

void on_tcp_listen_return(int fd, struct socket* s, long ret) {
    assert(s->type == SOCK_LISTENER);
    if (ret < 0) {
        log_err("fail to register listener %d\n", fd);
        listen_chain_remove(s);
        if (ix_fd_remove(fd)) {
            log_err("fail to close fd from on_tcp_listen_return");
        }
        free_socket(s);
        return;
    }
    s->data.listener.handle = ret;

    return;
}

/* start of usys events */
// TODO(minhuw): add udp support later
void on_udp_recv(void* addr, size_t len, struct ip_tuple *id) {
    // panic("on_udp_recv not supported yet.");
    return;
}

void on_udp_sent(unsigned long cookie) {
    panic("on_udp_sent not supported yet.");
}

void on_tcp_connected(hid_t handle, unsigned long cookie, long ret, struct ip_tuple *id) {
    int fd;
    struct socket* sock;

    fd = cookie;
    if (ix_fd_slookup(fd, &sock, 1)) {
        ix_tcp_close(handle, 1);
        return;
    }

    if ((sock->data.conn.flags & CONN_CLOSE_QUEUED) || sock->data.conn.status == SOC_CLOSED) {
        ix_fd_srelease(sock);
        return;
    }

    switch (ret) {
        case RET_CONNREFUSED:
            ix_sock_fail(sock, ECONNREFUSED);
            break;
        case RET_OK:
            sock->addr.sin_family = AF_INET;
            sock->addr.sin_addr.s_addr = htonl(id->src_ip);
            sock->addr.sin_port = id->src_port;
            sock->data.conn.status = SOC_CONNECTED;
            ix_epoll_set(sock, EPOLLOUT);
            break;
        default:
            panic("on_tcp_connected gets unexpected %d\n", ret);
    }

    ix_fd_srelease(sock);
}

static void reject_conn(hid_t handle) {
    // XXX: should be this, while IX currently doesn't supports.
    // ix_tcp_reject(handle);
    ix_tcp_close(handle, 1);
}

void on_tcp_knock(hid_t listener_handle, hid_t handle, struct ip_tuple *id) {
    struct socket* sock;
    struct socket_pending* pending;
    struct ip_tuple* new_id;

    if ((sock = listen_chain_search(listener_handle, id)) == NULL) {
        // we don't hold any lock.
        reject_conn(handle);
        return;
    }

    if (sock->data.listener.pend_cnt == sock->data.listener.backlog) {
        log_warn("reject conn due to backlog is full (now: %d, max: %d)\n", sock->data.listener.pend_cnt, sock->data.listener.backlog);
        socket_unlock(sock);
        reject_conn(handle);
        return;
    }

    pending = allocate_socket_pending();
    new_id = allocate_id_tuple();

    memcpy(new_id, id, sizeof(struct ip_tuple));

    pending->handle = handle;
    pending->id = new_id;

    sock->data.listener.pend_cnt++;
    STAILQ_INSERT_TAIL(&sock->data.listener.pendings, pending, entry);

    ix_epoll_set(sock, EPOLLIN);

    socket_unlock(sock);
}

void on_tcp_recv(hid_t handle, unsigned long cookie, void* addr, size_t len) {
    int fd;
    struct socket* sock = NULL;
    struct sock_buf* buf = NULL;

    if (len == 0) {
        log_warn("receive an empty USYS_TCP_RECV event. BUG?");
        return;
    }

    fd = cookie;
    if (ix_fd_slookup(fd, &sock, 1)) {
        ix_tcp_close(handle, 1);
        return;
    }

    if ((sock->data.conn.flags & CONN_CLOSE_QUEUED) || sock->data.conn.status == SOC_CLOSED) {
        ix_fd_srelease(sock);
        return;
    }

    assert(sock->type == SOCK_CONNECTION);
    assert(sock->data.conn.handle == handle);

    buf = allocate_sock_buf();

    buf->buf = addr;
    buf->len = len;
    buf->off = 0;

    STAILQ_INSERT_TAIL(&sock->data.conn.recv, buf, entry);
    ix_epoll_set(sock, EPOLLIN);

    ix_fd_srelease(sock);
}

void on_tcp_sent(hid_t handle, unsigned long cookie, size_t win_size) {
    int fd;
    struct socket* sock = NULL;

    if (win_size == 0) {
        log_err("receive an empty USYS_TCP_SENT envent, BUG?");
        return;
    }

    fd = cookie;
    if (ix_fd_slookup(fd, &sock, 1)) {
        ix_tcp_close(handle, 1);
        return;
    }

    if (sock->data.conn.flags & CONN_CLOSE_QUEUED) {
        ix_fd_srelease(sock);
        return;
    }

    assert(sock->type == SOCK_CONNECTION);
    assert(sock->data.conn.handle == handle);

    assert(win_size <= sock->data.conn.send_buf_len);

    if (sock->data.conn.send_buf_len == SND_BUF_SIZE) {
        // now get buffer to send more.
        ix_epoll_set(sock, EPOLLOUT);
    }

    sock->data.conn.send_buf_off = (sock->data.conn.send_buf_off + win_size) % SND_BUF_SIZE;

    if (sock->data.conn.send_buf_len < win_size) {
        log_err("send_buf_len less than zero! send_buf_len: %ld, win_size: %ld \n", sock->data.conn.send_buf_len, win_size);
        exit(-1);
    }

    sock->data.conn.send_buf_len -= win_size;

    check_seq_invaraince(sock);

    if ((sock->data.conn.status == SOC_CLOSED) && (sock->data.conn.send_buf_len == 0)) {
        int force = (sock->flags & SOF_LINGER) ? 1 : 0;

        sock->data.conn.flags |= CONN_CLOSE_QUEUED;
        ix_fd_srelease(sock);
        ix_tcp_close(handle, force);
        return;
    }

    /* SHUT_WR: every accepted byte is acknowledged, send the FIN. */
    if ((sock->data.conn.flags & CONN_TX_SHUT_PENDING) && (sock->data.conn.send_buf_len == 0)) {
        sock->data.conn.flags &= ~CONN_TX_SHUT_PENDING;
        ix_fd_srelease(sock);
        ix_tcp_shutdown(handle);
        return;
    }

    ix_fd_srelease(sock);
}


// TODO(minhuw): we need distinguish between error and peer close.
void on_tcp_dead(hid_t handle, unsigned long cookie, int cause) {
    int fd;
    struct socket* sock = NULL;

    fd = cookie;
    if (ix_fd_slookup(fd, &sock, 1)) {
        ix_tcp_close(handle, 1);
        return;
    }

    if (sock->data.conn.flags & CONN_CLOSE_QUEUED) {
        ix_fd_srelease(sock);
        return;
    }

    assert(sock->type == SOCK_CONNECTION);
    assert(sock->data.conn.handle == handle);

    if (sock->data.conn.status == SOC_CLOSED) {
        /* Closed with data still unsubmitted: leave active_chain first. */
        ix_sock_unchain(sock);
        sock->data.conn.flags |= CONN_CLOSE_QUEUED;
        ix_fd_srelease(sock);
        ix_tcp_close(handle, 1);
        return;
    }

    /* The failure has already been reported. */
    if (sock->data.conn.status == SOC_FAILED) {
        ix_fd_srelease(sock);
        return;
    }

    switch (cause) {
    case TCP_DEAD_FIN:
        /* As on Linux, HUP only once both directions are closed. */
        sock->data.conn.flags |= CONN_RX_CLOSED;
        ix_epoll_set(sock, EPOLLIN | EPOLLRDHUP |
                     ((sock->data.conn.flags & CONN_TX_CLOSED) ? EPOLLHUP : 0));
        break;
    case TCP_DEAD_TIMEOUT:
        /* The SYN, data or FIN went unacknowledged, or LAST_ACK expired. */
        ix_sock_fail(sock, ETIMEDOUT);
        break;
    default:
        /* A reset answering the SYN refuses the connection. */
        ix_sock_fail(sock, sock->data.conn.status == SOC_CONNECTING ? ECONNREFUSED : ECONNRESET);
        break;
    }

    ix_fd_srelease(sock);
}

void on_timer_event(unsigned long cookie) {
    panic("currently timer events are not supported\n");
}
