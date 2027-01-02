/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2018 Intel Corporation. All rights reserved.
 *   Copyright (c) 2020, 2021 Mellanox Technologies LTD. All rights reserved.
 *   Copyright (c) 2021 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#define _GNU_SOURCE
#include "spdk/stdinc.h"

#include <sys/epoll.h>

#if defined(__linux__)
#include <linux/errqueue.h>
#endif

#include "spdk/env.h"
#include "spdk/log.h"
#include "spdk/pdu_record.h"
#include "spdk/pipe.h"
#include "spdk/sock.h"
#include "spdk/string.h"
#include "spdk/util.h"

// copied directly from SPDK
#include "sock_internal.h"
#include "sock_kernel.h"

#include "socket_mux.h"
#include "socket_mux_worker.h"
#include "utcp_stats.h"

#if defined(USE_NTCP) || (defined(USE_CALADAN) && defined(NETSTACKBENCH_FIXED))
#define UTCP_SETTING_FLUSH_BYTES 1
#endif
#if defined(USE_TAS) && defined(NETSTACKBENCH_FIXED)
#define UTCP_SETTING_MAX_EVENTS 1
#endif
#if defined(UTCP_SETTING_FLUSH_BYTES) || defined(UTCP_SETTING_MAX_EVENTS)
#include "sb_settings.h"
#endif
#ifdef UTCP_SETTING_FLUSH_BYTES
static size_t utcp_flush_bytes = 256u << 10;
#endif
#ifdef UTCP_SETTING_MAX_EVENTS
static int utcp_max_events_per_poll = MAX_EVENTS_PER_POLL;
#endif
#if defined(UTCP_SETTING_FLUSH_BYTES) || defined(UTCP_SETTING_MAX_EVENTS)
static void __attribute__((constructor)) utcp_settings_init(void) {
#ifdef UTCP_SETTING_FLUSH_BYTES
    utcp_flush_bytes = (size_t)sb_setting_u64("SB_SET_FLUSH_BYTES", 262144);
    sb_setting_print("flush_bytes", (uint64_t)utcp_flush_bytes);
#endif
#ifdef UTCP_SETTING_MAX_EVENTS
    utcp_max_events_per_poll = (int)sb_setting_u64("SB_SET_MAX_EVENTS_PER_POLL", MAX_EVENTS_PER_POLL);
    sb_setting_print("max_events_per_poll", (uint64_t)utcp_max_events_per_poll);
#endif
}
#endif

#ifdef SPDK_SOCKET_MARKS
#include "sb_marks.h"
#include "stack_exec_backend.h"

/* A recording socket-mux (frameworks/record) marks utcp's calls but for these two: it does not know mux_readv, and one
 * of its events is too small for the bytes that one call can send, several answers of 128 KiB. Its --wrap=mux_sendmsg
 * gives the unmarked call the name __real_mux_sendmsg. */
static ssize_t marked_readv(int fd, const struct iovec *iov, int iovcnt) {
    ssize_t count = mux_readv(fd, iov, iovcnt);

    if (count > 0 && sb_marks_cursor) {
        sb_marks_append(__builtin_ia32_rdtsc(), 1, fd, (size_t)count);
    }
    return count;
}

extern __typeof__(mux_sendmsg) __real_mux_sendmsg;
static ssize_t marked_sendmsg(int fd, const struct msghdr *msg, int flags) {
    const size_t most = 0xfffff; /* an event's 20 bits */
    uint64_t start = sb_marks_begin();
    ssize_t count = __real_mux_sendmsg(fd, msg, flags);

    if (start && count > 0) {
        size_t left = (size_t)count;
        for (; left > most; left -= most) {
            sb_marks_append(start, 2, fd, most);
        }
        sb_marks_append(start, 2, fd, left);
    }
    return count;
}
#define mux_readv marked_readv
#define mux_sendmsg marked_sendmsg
#endif

/* ntcp and IX need each owner's end on its own thread (utcp_owner_fini). On
 * Linux, mTCP and TAS only the marks do. VPP and gVisor end theirs in
 * native_execution.c and the other stacks in the executor. */
#if defined(USE_NTCP) || defined(USE_IX) || \
    (defined(SPDK_SOCKET_MARKS) && (defined(USE_LINUX) || defined(USE_MTCP) || defined(USE_TAS)))
#define UTCP_OWNER_ENDS
#endif

#define MAX_TMPBUF 1024
#define PORTNUMLEN 32

#undef SO_MARK

struct utcp_thread_state;

struct spdk_utcp_sock {
    struct spdk_sock base;
    int fd;

    uint32_t sendmsg_idx;

    struct spdk_pipe *recv_pipe;
    void *recv_buf;
    int recv_buf_sz;
    bool pipe_has_data;
    bool socket_has_data;
    bool zcopy;

    int placement_id;
    bool listener;
    struct utcp_poller *poller;

    struct spdk_utcp_sock_group_impl *group_impl;
    struct utcp_thread_state *owner; /* The owner that opened or accepted it. */

    TAILQ_ENTRY(spdk_utcp_sock) link;
};

TAILQ_HEAD(spdk_has_data_list, spdk_utcp_sock);

struct spdk_utcp_sock_group_impl {
    struct spdk_sock_group_impl base;
    struct utcp_poller *poller;
    struct spdk_has_data_list socks_with_data;
    int placement_id;
    struct utcp_thread_state *owner;
};

/* One network epoll per execution owner, including ungrouped listeners. */
struct utcp_poller {
    int fd;
    unsigned refs;
    int error; /* A failed final close makes the descriptor unsafe to reuse. */
};

static const char utcp_poller_key;

static struct utcp_poller *utcp_poller_get(void) {
    struct utcp_poller *poller =
        mux_worker_local(&utcp_poller_key, sizeof(*poller));

    if (poller == NULL) {
        errno = mux_errno();
        return NULL;
    }
    if (poller->error != 0) {
        errno = poller->error;
        return NULL;
    }
    if (poller->refs == 0) {
        poller->fd = mux_epoll_create1(0);
        if (poller->fd < 0) {
            errno = mux_errno();
            return NULL;
        }
    }
    poller->refs++;
    return poller;
}

static int utcp_poller_put(struct utcp_poller *poller) {
    assert(poller->refs > 0);
    if (--poller->refs == 0 && mux_close(poller->fd) < 0) {
        /* No owner remains. Never retry an ambiguous close or reuse this epoll. */
        poller->error = mux_errno();
        errno = poller->error;
        return -1;
    }
    return 0;
}

#ifdef USE_MTCP
/* An empty poll hands the core to mTCP's engine, a thread on this core that
 * never sleeps, by waiting in mtcp_epoll_wait() for at most 1 ms, its shortest
 * wait. The engine ends that wait when it has published events, with no
 * stream's buffer lock held, while after a blind sleep this thread could spin
 * on such a lock for the rest of its slice, about 3 ms. */
#define UTCP_POLL_WAIT_MS 1
#else
#define UTCP_POLL_WAIT_MS 0
#endif

static int utcp_poller_poll(struct utcp_poller *poller, int max_events) {
    EPOLL_EVENT_TYPE events[MAX_EVENTS_PER_POLL];
#ifdef UTCP_SETTING_MAX_EVENTS
    /* utcp_sock_group_impl_poll() takes the minimum of SPDK's max_events
     * (at most MAX_EVENTS_PER_POLL, lib/sock/sock.c) and utcp_max_events_per_poll;
     * utcp_sock_accept() passes 16. */
    assert(max_events <= MAX_EVENTS_PER_POLL);
    int count = mux_epoll_wait(poller->fd, events, max_events,
                               UTCP_POLL_WAIT_MS);
#else
    int count = mux_epoll_wait(poller->fd, events,
                              spdk_min(max_events, MAX_EVENTS_PER_POLL),
                              UTCP_POLL_WAIT_MS);
#endif

    if (count < 0) {
        errno = mux_errno();
        if (UTCP_POLL_WAIT_MS != 0 && errno == EINTR) {
            return 0;
        }
        return -1;
    }
    for (int i = 0; i < count; i++) {
        struct spdk_utcp_sock *sock = events[i].data.ptr;
        struct spdk_utcp_sock_group_impl *group;

        /* EOF/errors must reach recv even when the backend reports no EPOLLIN.
         * Ungrouped listeners accept directly; route grouped readiness. */
        if (!(events[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP)) ||
            sock->base.group_impl == NULL) {
            continue;
        }
        group = (struct spdk_utcp_sock_group_impl *)sock->base.group_impl;
        if (!sock->socket_has_data && !sock->pipe_has_data) {
            TAILQ_INSERT_TAIL(&group->socks_with_data, sock, link);
        }
        sock->socket_has_data = true;
    }
    return 0;
}

/* Remove the listener's stored pointer before freeing it. If both operations
 * fail, retain the socket and its epoll reference rather than leave a UAF. */
static int utcp_listener_close(struct spdk_utcp_sock *sock) {
    EPOLL_EVENT_TYPE event = {0};
    int removed = mux_epoll_ctl(sock->poller->fd, EPOLL_CTL_DEL, sock->fd, &event);
    int rc = mux_close(sock->fd);

    if (removed < 0 && rc < 0) {
        errno = mux_errno();
        return -1;
    }
    int error = rc < 0 ? mux_errno() : 0;
    if (utcp_poller_put(sock->poller) < 0) {
        error = errno;
    }
    sock->poller = NULL; /* No epoll callback can reference this socket now. */
    if (error != 0) {
        errno = error;
        return -1;
    }
    return 0;
}

static struct spdk_sock_impl_opts g_spdk_utcp_sock_impl_opts = {
    .recv_buf_size = DEFAULT_SO_RCVBUF_SIZE,
    .send_buf_size = DEFAULT_SO_SNDBUF_SIZE,
    .enable_recv_pipe = false,
    .enable_quickack = false,
    .enable_placement_id = PLACEMENT_NONE,
    .enable_zerocopy_send_server = false,
    .enable_zerocopy_send_client = false,
    .zerocopy_threshold = 0,
    .tls_version = 0,
    .enable_ktls = false,
    .psk_key = NULL,
    .psk_key_size = 0,
    .psk_identity = NULL,
    .get_key = NULL,
    .get_key_ctx = NULL,
    .tls_cipher_suites = NULL};

static struct spdk_sock_map g_map = {.entries =
                                         STAILQ_HEAD_INITIALIZER(g_map.entries),
                                     .mtx = PTHREAD_MUTEX_INITIALIZER};

__attribute((destructor)) static void _sock_map_cleanup(void) {
    spdk_sock_map_cleanup(&g_map);
}

#define __utcp_sock(sock) (struct spdk_utcp_sock *)sock
#define __utcp_group_impl(group) (struct spdk_utcp_sock_group_impl *)group


static void utcp_sock_copy_impl_opts(struct spdk_sock_impl_opts *dest,
                                     const struct spdk_sock_impl_opts *src,
                                     size_t len) {
#define FIELD_OK(field)                                                        \
    offsetof(struct spdk_sock_impl_opts, field) + sizeof(src->field) <= len

#define SET_FIELD(field)                                                       \
    if (FIELD_OK(field)) {                                                     \
        dest->field = src->field;                                              \
    }

    SET_FIELD(recv_buf_size);
    SET_FIELD(send_buf_size);
    SET_FIELD(enable_recv_pipe);
    SET_FIELD(enable_zerocopy_send);
    SET_FIELD(enable_quickack);
    SET_FIELD(enable_placement_id);
    SET_FIELD(enable_zerocopy_send_server);
    SET_FIELD(enable_zerocopy_send_client);
    SET_FIELD(zerocopy_threshold);
    SET_FIELD(tls_version);
    SET_FIELD(enable_ktls);
    SET_FIELD(psk_key);
    SET_FIELD(psk_key_size);
    SET_FIELD(psk_identity);
    SET_FIELD(get_key);
    SET_FIELD(get_key_ctx);
    SET_FIELD(tls_cipher_suites);

#undef SET_FIELD
#undef FIELD_OK
}

static int utcp_sock_impl_get_opts(struct spdk_sock_impl_opts *opts,
                                   size_t *len) {
    if (!opts || !len) {
        errno = EINVAL;
        return -1;
    }

    assert(sizeof(*opts) >= *len);
    memset(opts, 0, *len);

    utcp_sock_copy_impl_opts(opts, &g_spdk_utcp_sock_impl_opts, *len);
    *len = spdk_min(*len, sizeof(g_spdk_utcp_sock_impl_opts));

    return 0;
}

/* utcp has no TLS or zero-copy setup/completion implementation.  Reject
 * requests rather than reporting success while sending plaintext/copied data. */
static int utcp_validate_impl_opts(const struct spdk_sock_impl_opts *opts) {
    if (opts->enable_zerocopy_send || opts->enable_zerocopy_send_server ||
        opts->enable_zerocopy_send_client || opts->tls_version ||
        opts->enable_ktls || opts->psk_key || opts->psk_key_size ||
        opts->psk_identity || opts->get_key || opts->tls_cipher_suites) {
        errno = ENOTSUP;
        return -1;
    }
    return 0;
}

static int utcp_sock_impl_set_opts(const struct spdk_sock_impl_opts *opts,
                                   size_t len) {
    if (!opts) {
        errno = EINVAL;
        return -1;
    }

    assert(sizeof(*opts) >= len);
    struct spdk_sock_impl_opts candidate = g_spdk_utcp_sock_impl_opts;
    utcp_sock_copy_impl_opts(&candidate, opts, len);
    if (utcp_validate_impl_opts(&candidate) != 0) {
        return -1;
    }
    g_spdk_utcp_sock_impl_opts = candidate;

    return 0;
}

static void utcp_opts_get_impl_opts(const struct spdk_sock_opts *opts,
                                    struct spdk_sock_impl_opts *dest) {
    /* Copy the default impl_opts first to cover cases when user's impl_opts is
     * smaller */
    memcpy(dest, &g_spdk_utcp_sock_impl_opts, sizeof(*dest));

    if (opts->impl_opts != NULL) {
        assert(sizeof(*dest) >= opts->impl_opts_size);
        utcp_sock_copy_impl_opts(dest, opts->impl_opts, opts->impl_opts_size);
    }
}

static int utcp_sock_getaddr(struct spdk_sock *_sock, char *saddr, int slen,
                             uint16_t *sport, char *caddr, int clen,
                             uint16_t *cport) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct sockaddr_storage sa;
    socklen_t salen;
    int rc;

    assert(sock != NULL);

    memset(&sa, 0, sizeof sa);
    salen = sizeof sa;
    rc = mux_getsockname(sock->fd, (struct sockaddr *)&sa, &salen);
    if (rc != 0) {
        SPDK_ERRLOG("getsockname() failed (errno=%d)\n", errno);
        return -1;
    }

    switch (sa.ss_family) {
    case AF_UNIX:
        /* Acceptable connection types that don't have IPs */
        return 0;
    case AF_INET:
    case AF_INET6:
        /* Code below will get IP addresses */
        break;
    default:
        /* Unsupported socket family */
        return -1;
    }

    rc = get_addr_str((struct sockaddr *)&sa, saddr, slen);
    if (rc != 0) {
        SPDK_ERRLOG("getnameinfo() failed (errno=%d)\n", errno);
        return -1;
    }

    if (sport) {
        if (sa.ss_family == AF_INET) {
            *sport = ntohs(((struct sockaddr_in *)&sa)->sin_port);
        } else if (sa.ss_family == AF_INET6) {
            *sport = ntohs(((struct sockaddr_in6 *)&sa)->sin6_port);
        }
    }

    if (caddr == NULL && cport == NULL) {
        return 0;
    }

    memset(&sa, 0, sizeof sa);
    salen = sizeof sa;
    rc = mux_getpeername(sock->fd, (struct sockaddr *)&sa, &salen);
    if (rc != 0) {
        SPDK_ERRLOG("getpeername() failed (errno=%d)\n", errno);
        return -1;
    }

    rc = get_addr_str((struct sockaddr *)&sa, caddr, clen);
    if (rc != 0) {
        SPDK_ERRLOG("getnameinfo() failed (errno=%d)\n", errno);
        return -1;
    }

    if (cport) {
        if (sa.ss_family == AF_INET) {
            *cport = ntohs(((struct sockaddr_in *)&sa)->sin_port);
        } else if (sa.ss_family == AF_INET6) {
            *cport = ntohs(((struct sockaddr_in6 *)&sa)->sin6_port);
        }
    }

    return 0;
}

enum utcp_sock_create_type {
    SPDK_SOCK_CREATE_LISTEN,
    SPDK_SOCK_CREATE_CONNECT,
};

static int utcp_sock_alloc_pipe(struct spdk_utcp_sock *sock, int sz) {
    uint8_t *new_buf;
    struct spdk_pipe *new_pipe;
    struct iovec siov[2];
    struct iovec diov[2];
    int sbytes;
    ssize_t bytes;
    int rc;

    if (sock->recv_buf_sz == sz) {
        return 0;
    }

    /* If the new size is 0, just free the pipe */
    if (sz == 0) {
        spdk_pipe_destroy(sock->recv_pipe);
        free(sock->recv_buf);
        sock->recv_pipe = NULL;
        sock->recv_buf = NULL;
        return 0;
    } else if (sz < MIN_SOCK_PIPE_SIZE) {
        SPDK_ERRLOG("The size of the pipe must be larger than %d\n",
                    MIN_SOCK_PIPE_SIZE);
        return -1;
    }

    /* Round up to next 64 byte multiple */
    rc = posix_memalign((void **)&new_buf, 64, sz);
    if (rc != 0) {
        SPDK_ERRLOG("socket recv buf allocation failed\n");
        return -ENOMEM;
    }
    memset(new_buf, 0, sz);

    new_pipe = spdk_pipe_create(new_buf, sz);
    if (new_pipe == NULL) {
        SPDK_ERRLOG("socket pipe allocation failed\n");
        free(new_buf);
        return -ENOMEM;
    }

    if (sock->recv_pipe != NULL) {
        /* Pull all of the data out of the old pipe */
        sbytes = spdk_pipe_reader_get_buffer(sock->recv_pipe, sock->recv_buf_sz,
                                             siov);
        if (sbytes > sz) {
            /* Too much data to fit into the new pipe size */
            spdk_pipe_destroy(new_pipe);
            free(new_buf);
            return -EINVAL;
        }

        sbytes = spdk_pipe_writer_get_buffer(new_pipe, sz, diov);
        assert(sbytes == sz);

        bytes = spdk_iovcpy(siov, 2, diov, 2);
        spdk_pipe_writer_advance(new_pipe, bytes);

        spdk_pipe_destroy(sock->recv_pipe);
        free(sock->recv_buf);
    }

    sock->recv_buf_sz = sz;
    sock->recv_buf = new_buf;
    sock->recv_pipe = new_pipe;

    return 0;
}

static int utcp_owner_index(const struct utcp_thread_state *owner);

static int utcp_sock_set_recvbuf(struct spdk_sock *_sock, int sz) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int min_size;
    int rc;

    assert(sock != NULL);

    if (_sock->impl_opts.enable_recv_pipe) {
        rc = utcp_sock_alloc_pipe(sock, sz);
        if (rc) {
            return rc;
        }
    }

    /* Set kernel buffer size to be at least MIN_SO_RCVBUF_SIZE and
     * g_spdk_utcp_sock_impl_opts.recv_buf_size. */
    min_size =
        spdk_max(MIN_SO_RCVBUF_SIZE, g_spdk_utcp_sock_impl_opts.recv_buf_size);

    if (sz < min_size) {
        sz = min_size;
    }

    rc = mux_setsockopt(sock->fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    if (rc < 0) {
        return rc;
    }

    _sock->impl_opts.recv_buf_size = sz;

    /* The sizes the stack took (Linux's sk_rcvbuf and sk_sndbuf: the
     * request clamped and doubled), one line per queue pair, as the accept
     * line: the live tests compare the stacks' (tests/benchmarks/spdk). */
    int rcvbuf = -1, sndbuf = -1;
    socklen_t length = sizeof(rcvbuf);
    int rcv_errno = mux_getsockopt(sock->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &length) ? mux_errno() : 0;
    length = sizeof(sndbuf);
    int snd_errno = mux_getsockopt(sock->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, &length) ? mux_errno() : 0;
    struct sockaddr_in peer;
    socklen_t peer_length = sizeof(peer);
    int port = mux_getpeername(sock->fd, (struct sockaddr *)&peer, &peer_length) ? -1 : ntohs(peer.sin_port);
    fprintf(stderr, "utcp buffers: source port %d owner %d requested %d SO_RCVBUF %d (errno %d) SO_SNDBUF %d (errno %d)\n",
            port, utcp_owner_index(sock->owner), sz, rcvbuf, rcv_errno, sndbuf, snd_errno);

    return 0;
}

static int utcp_sock_set_sendbuf(struct spdk_sock *_sock, int sz) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int min_size;
    int rc;

    assert(sock != NULL);

    /* Set kernel buffer size to be at least MIN_SO_SNDBUF_SIZE and
     * g_spdk_utcp_sock_impl_opts.send_buf_size. */
    min_size =
        spdk_max(MIN_SO_SNDBUF_SIZE, g_spdk_utcp_sock_impl_opts.send_buf_size);

    if (sz < min_size) {
        sz = min_size;
    }

    rc = mux_setsockopt(sock->fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    if (rc < 0) {
        return rc;
    }

    _sock->impl_opts.send_buf_size = sz;

    return 0;
}

static void utcp_sock_init(struct spdk_utcp_sock *sock, bool enable_zero_copy) {
}

static struct spdk_utcp_sock *
utcp_sock_alloc(int fd, struct spdk_sock_impl_opts *impl_opts,
                bool enable_zero_copy) {
    struct spdk_utcp_sock *sock;

    sock = calloc(1, sizeof(*sock));
    if (sock == NULL) {
        SPDK_ERRLOG("sock allocation failed\n");
        return NULL;
    }

    sock->fd = fd;
    sock->placement_id = -1;
    memcpy(&sock->base.impl_opts, impl_opts, sizeof(*impl_opts));
    utcp_sock_init(sock, enable_zero_copy);

    return sock;
}

static int utcp_fd_create(struct addrinfo *res, struct spdk_sock_opts *opts,
                          struct spdk_sock_impl_opts *impl_opts) {
    int fd;
    int val = 1;
    int rc, sz;
#if defined(__linux__)
    int to;
#endif

    /* is_ipv4/is_ipv6 and the userspace backends only implement IPv4. */
    if (res->ai_family != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    fd = mux_socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        /* error */
        return -1;
    }

    /* As SPDK v23.05's posix sock module (module/sock/posix/posix.c:462-472,
     * posix_fd_create): every listen and connect socket requests the impl
     * opts' recv_buf_size and send_buf_size, 2 MiB each unless
     * sock_impl_set_options set them (include/spdk_internal/sock.h:25-26,
     * sock_internal.h here), and a refusal is not fatal; an accepted socket
     * requests none. */
    sz = impl_opts->recv_buf_size;
    rc = mux_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    if (rc) {
        /* Not fatal */
    }

    sz = impl_opts->send_buf_size;
    rc = mux_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    if (rc) {
        /* Not fatal */
    }

    /* Advisory: stacks with native per-executor sharing may not implement
     * SO_REUSEADDR. The actual bind remains mandatory. */
    mux_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof val);

    /* Only a verified single owner needs no cross-owner port sharing. */
    if (spdk_env_get_core_count() != 1) {
        rc = mux_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &val, sizeof val);
        if (rc != 0) {
            mux_close(fd);
            /* error */
            return -1;
        }
    }

    rc = mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &val, sizeof val);
    if (rc != 0) {
        mux_close(fd);
        /* error */
        return -1;
    }

    /* Use native close where abortive linger needs an engine extension. */
    if (mux_backend != MUX_BACKEND_DEMIKERNEL &&
        mux_backend != MUX_BACKEND_SEASTAR && mux_backend != MUX_BACKEND_VPP &&
        mux_backend != MUX_BACKEND_TAS) {
        struct linger linger = {
            .l_onoff = 1,
            .l_linger = 0,
        };
        rc = mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
        if (rc != 0) {
            mux_close(fd);
            /* error */
            return -1;
        }
    }

    if (opts->priority) {
        SPDK_ERRLOG("SO_PRIORITY is not supported.\n");
    }

    if (res->ai_family == AF_INET6) {
        SPDK_ERRLOG("AF_INET6 is not supported.\n");
    }

    if (opts->ack_timeout) {
        SPDK_ERRLOG("TCP_USER_TIMEOUT is not supported.\n");
    }
    return fd;
}

struct utcp_thread_state {
    bool initialized;
    /* Whether this thread is one of SPDK's cores, and its index among them.
     * A thread that is no owner counts nothing (utcp_stats.h); it is marked
     * here rather than left to an index that happens to be out of range. */
    bool is_owner;
    unsigned index;
    BACKEND_THREAD_INITIALIZER initializer;
    /* The owner's open sock groups and sockets (atomic: a socket may close on
     * another thread). */
    unsigned groups, sockets;
};

/* Owners whose end failed, and owners utcp started that did not end yet
 * (utcp_stats.h). */
static unsigned utcp_end_failures, utcp_owners_running;

unsigned utcp_owner_end_failures(void) {
    return __atomic_load_n(&utcp_end_failures, __ATOMIC_RELAXED);
}

unsigned utcp_owners_left(void) {
    return __atomic_load_n(&utcp_owners_running, __ATOMIC_RELAXED);
}

/* An owner's index, -1 for none. */
static int utcp_owner_index(const struct utcp_thread_state *owner) {
    return owner ? (int)owner->index : -1;
}

/* Each owner's accepted connections (utcp_stats.h). */
static uint64_t utcp_accepted[UTCP_STATS_OWNERS];

uint64_t utcp_owner_accepted(unsigned owner) {
    if (owner >= UTCP_STATS_OWNERS) {
        fprintf(stderr, "utcp: no accepted count for owner %u (%d counted)\n", owner, UTCP_STATS_OWNERS);
        abort();
    }
    return __atomic_load_n(&utcp_accepted[owner], __ATOMIC_RELAXED);
}

/* Each owner's send backpressure (utcp_stats.h), a cache line per owner: every
 * flush writes it. */
static struct {
    _Alignas(64) struct utcp_owner_tx tx;
} utcp_tx[UTCP_STATS_OWNERS];

struct utcp_owner_tx utcp_owner_tx(unsigned owner) {
    if (owner >= UTCP_STATS_OWNERS) {
        fprintf(stderr, "utcp: no TX counts for owner %u (%d counted)\n", owner, UTCP_STATS_OWNERS);
        abort();
    }
    const struct utcp_owner_tx *tx = &utcp_tx[owner].tx;
    return (struct utcp_owner_tx){
        .flushes = __atomic_load_n(&tx->flushes, __ATOMIC_RELAXED),
        .eagain = __atomic_load_n(&tx->eagain, __ATOMIC_RELAXED),
        .left_queued = __atomic_load_n(&tx->left_queued, __ATOMIC_RELAXED),
        .bytes = __atomic_load_n(&tx->bytes, __ATOMIC_RELAXED),
    };
}

/* Where a thread that is no owner (utcp_stats.h) flushes: counted nowhere, as
 * no owner is accountable for it, and never read. */
static _Thread_local struct utcp_owner_tx utcp_tx_not_counted;

static void utcp_tx_add(uint64_t *count, uint64_t n) {
    __atomic_store_n(count, __atomic_load_n(count, __ATOMIC_RELAXED) + n, __ATOMIC_RELAXED);
}

static const char utcp_thread_state_key;

static struct utcp_thread_state *ensure_thread_init_barrier(void) {
    struct utcp_thread_state *state =
        mux_worker_local(&utcp_thread_state_key, sizeof(*state));
    if (state == NULL) {
        errno = mux_errno();
        return NULL;
    }
    if (state->initialized) {
        return state;
    }
    unsigned index = 0;
    bool is_owner = false;
    for (uint32_t core = spdk_env_get_first_core(); index < spdk_env_get_core_count();
         core = spdk_env_get_next_core(core)) {
        if (core == spdk_env_get_current_core()) {
            is_owner = true;
            break;
        }
        index++;
    }
    /* A thread that is no SPDK core, as without EAL, is no owner: it is marked
     * as one that counts nothing (utcp_stats.h). Its index would otherwise be
     * the core count, which says nothing about whether it is an owner. */
    state->is_owner = is_owner;
    state->index = index;
#if !defined(USE_TAS)
    state->initializer.index = index;
#endif
#if defined(USE_IX)
    state->initializer.batch_depth = 1024;
#endif
    /* Worker entry has already initialized its native engine context. Native
     * EAL threads still initialize lazily, once per execution owner. */
    if (!mux_worker_active()) {
#ifdef SPDK_SOCKET_MARKS
        /* The same mux_thread_init, in the executor's call that the recording
         * socket-mux wraps to start the marks. */
        struct stack_worker_config config = {.index = index, .cpu = -1};
        int rc = stack_exec_backend_thread_init(&config);
#else
        int rc = mux_thread_init(&state->initializer);
#endif
        if (rc < 0) {
            errno = mux_errno();
            return NULL;
        }
#ifdef UTCP_OWNER_ENDS
        __atomic_add_fetch(&utcp_owners_running, 1, __ATOMIC_RELAXED);
#endif
    }
    state->initialized = true;
    return state;
}

#ifdef UTCP_OWNER_ENDS
/* Ends the calling thread's owner. ntcp's shim records its counters and drops
 * its Network (mux_ntcp_worker_fini), which ntcp_mux_fini needs of every owner.
 * IX gets the owner's last closes only from the owner's own thread (ix_close
 * queues the native close in the thread's batch, which only its polls submit),
 * and closes a connection with unacknowledged data once the peer acknowledged
 * it: mux_ix_worker_fini polls until IX released every socket the owner closed,
 * then ends its context. The others take the executor's end, which is wrapped
 * for the marks as its start is. 0, or -1 with mux_errno(). */
static int utcp_owner_fini(void) {
#if defined(USE_NTCP)
    return mux_ntcp_worker_fini();
#elif defined(USE_IX)
    int rc = mux_ix_worker_fini();
#ifdef SPDK_SOCKET_MARKS
    if (rc == 0) {
        sb_marks_finish();
    }
#endif
    return rc;
#else
    int error = stack_exec_backend_thread_fini();
    if (error != 0) {
        errno = -error;
        return -1;
    }
    return 0;
#endif
}
#endif

/* Closes one of the owner's sock groups (count: &owner->groups) or sockets
 * (&owner->sockets). Once the last of both closed, on its own thread, the
 * owner ends (utcp_owner_fini). In SPDK's target that is each reactor's nvmf
 * poll group teardown: every qpair's socket closed before (lib/nvmf/nvmf.c),
 * nvmf_tcp_poll_group_destroy closes the group's listeners, then its sock
 * group (lib/nvmf/tcp.c). Other backends' owners have no end here: worker
 * execution ends its own, and the rest have none per thread. */
static void utcp_owner_release(struct utcp_thread_state *owner, unsigned *count) {
    unsigned left = __atomic_sub_fetch(count, 1, __ATOMIC_RELAXED);
#ifdef UTCP_OWNER_ENDS
    unsigned groups = __atomic_load_n(&owner->groups, __ATOMIC_RELAXED);
    unsigned sockets = __atomic_load_n(&owner->sockets, __ATOMIC_RELAXED);

    if (mux_worker_active() || !owner->initialized) {
        return;
    }
    if (groups != 0 || sockets != 0) {
        if (count == &owner->groups && left == 0) {
            fprintf(stderr, "utcp: owner %u closed its last sock group with %u sockets open: "
                    "it ends when they close\n", owner->index, sockets);
        }
        return;
    }
    if (mux_worker_local(&utcp_thread_state_key, sizeof(*owner)) != owner) {
        __atomic_add_fetch(&utcp_end_failures, 1, __ATOMIC_RELAXED);
        fprintf(stderr, "utcp: owner %u: its last socket closed on another thread, "
                "where the owner cannot end\n", owner->index);
        return;
    }
    /* ntcp and IX start an owner once: a later use of this thread fails (EBUSY). */
    owner->initialized = false;
    if (utcp_owner_fini() < 0) {
        int error = mux_errno();
        __atomic_add_fetch(&utcp_end_failures, 1, __ATOMIC_RELAXED);
        fprintf(stderr, "utcp: owner %u cannot end: %s\n", owner->index, strerror(error));
        return;
    }
    __atomic_sub_fetch(&utcp_owners_running, 1, __ATOMIC_RELAXED);
    fprintf(stderr, "utcp: owner %u ended\n", owner->index);
#else
    (void)owner;
    (void)left;
#endif
}

static struct spdk_sock *utcp_sock_create(const char *ip, int port,
                                          enum utcp_sock_create_type type,
                                          struct spdk_sock_opts *opts) {
    struct spdk_utcp_sock *sock;
    struct spdk_sock_impl_opts impl_opts;
    char buf[MAX_TMPBUF];
    char portnum[PORTNUMLEN];
    char *p;
    struct addrinfo hints, *res, *res0;
    int fd, flag;
    int rc;

    struct utcp_thread_state *state = ensure_thread_init_barrier();
    if (state == NULL) {
        return NULL;
    }

    assert(opts != NULL);
    utcp_opts_get_impl_opts(opts, &impl_opts);
    if (utcp_validate_impl_opts(&impl_opts) != 0) {
        return NULL;
    }

    if (ip == NULL) {
        return NULL;
    }
    if (ip[0] == '[') {
        snprintf(buf, sizeof(buf), "%s", ip + 1);
        p = strchr(buf, ']');
        if (p != NULL) {
            *p = '\0';
        }
        ip = (const char *)&buf[0];
    }

    snprintf(portnum, sizeof portnum, "%d", port);
    memset(&hints, 0, sizeof hints);
    hints.ai_family = PF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    hints.ai_flags |= AI_PASSIVE;
    hints.ai_flags |= AI_NUMERICHOST;
    rc = getaddrinfo(ip, portnum, &hints, &res0);
    if (rc != 0) {
        SPDK_ERRLOG("getaddrinfo() failed %s (%d)\n", gai_strerror(rc), rc);
        return NULL;
    }

    /* try listen */
    fd = -1;
    for (res = res0; res != NULL; res = res->ai_next) {
    retry:
        fd = utcp_fd_create(res, opts, &impl_opts);
        if (fd < 0) {
            continue;
        }
        if (type == SPDK_SOCK_CREATE_LISTEN) {
            rc = mux_bind(fd, res->ai_addr, res->ai_addrlen);
            if (rc != 0) {
                SPDK_ERRLOG("bind() failed at port %d, errno = %d\n", port,
                            errno);
                switch (errno) {
                case EINTR:
                    /* interrupted? */
                    mux_close(fd);
                    goto retry;
                case EADDRNOTAVAIL:
                    SPDK_ERRLOG("IP address %s not available. "
                                "Verify IP address in config file "
                                "and make sure setup script is "
                                "run before starting spdk app.\n",
                                ip);
                /* FALLTHROUGH */
                default:
                    /* try next family */
                    mux_close(fd);
                    fd = -1;
                    continue;
                }
            }
            /* bind OK */
            rc = mux_listen(fd, 512);
            if (rc == 0) {
                rc = mux_listen_postprocess(fd);
            }

            if (rc != 0) {
                SPDK_ERRLOG("listen() failed, errno = %d\n", errno);
                mux_close(fd);
                fd = -1;
                break;
            }
        } else if (type == SPDK_SOCK_CREATE_CONNECT) {
            rc = mux_connect(fd, res->ai_addr, res->ai_addrlen);
            if (rc != 0) {
                SPDK_ERRLOG("connect() failed, errno = %d\n", errno);
                /* try next family */
                mux_close(fd);
                fd = -1;
                continue;
            }
        }

        flag = mux_fcntl(fd, F_GETFL, 0UL);
        if (flag < 0 || mux_fcntl(fd, F_SETFL, flag | O_NONBLOCK) < 0) {
            SPDK_ERRLOG(
                "fcntl can't set nonblocking mode for socket, fd: %d (%d)\n",
                fd, errno);
            mux_close(fd);
            fd = -1;
            break;
        }
        break;
    }
    freeaddrinfo(res0);

    if (fd < 0) {
        return NULL;
    }

    sock = utcp_sock_alloc(fd, &impl_opts, false);
    if (sock == NULL) {
        SPDK_ERRLOG("sock allocation failed\n");
        mux_close(fd);
        return NULL;
    }

    /* SPDK accepts outside sock groups, but listeners share their owner's
     * epoll with all network groups (mTCP permits only one per context). */
    if (type == SPDK_SOCK_CREATE_LISTEN) {
        EPOLL_EVENT_TYPE event = {.events = EPOLLIN, .data.ptr = sock};
        sock->listener = true;
        sock->poller = utcp_poller_get();
        if (sock->poller == NULL) {
            int error = errno;
            mux_close(fd);
            free(sock);
            errno = error;
            return NULL;
        }
        rc = mux_epoll_ctl(sock->poller->fd, EPOLL_CTL_ADD, fd, &event);
        if (rc < 0) {
            int error = mux_errno();
            mux_close(fd);
            utcp_poller_put(sock->poller);
            free(sock);
            errno = error;
            return NULL;
        }
        rc = mux_listen_epoll_postprocess(fd, sock->poller->fd, &state->initializer);
        if (rc < 0) {
            int error = rc < -1 ? -rc : mux_errno();
            utcp_listener_close(sock);
            if (sock->poller == NULL) {
                free(sock);
            }
            errno = error;
            return NULL;
        }
    }
    sock->owner = state;
    __atomic_add_fetch(&state->sockets, 1, __ATOMIC_RELAXED);
    return &sock->base;
}

static struct spdk_sock *utcp_sock_listen(const char *ip, int port,
                                          struct spdk_sock_opts *opts) {
    return utcp_sock_create(ip, port, SPDK_SOCK_CREATE_LISTEN, opts);
}

static struct spdk_sock *utcp_sock_connect(const char *ip, int port,
                                           struct spdk_sock_opts *opts) {
    return utcp_sock_create(ip, port, SPDK_SOCK_CREATE_CONNECT, opts);
}

static struct spdk_sock *utcp_sock_accept(struct spdk_sock *_sock) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct spdk_utcp_sock_group_impl *group =
        __utcp_group_impl(_sock->group_impl);
    struct sockaddr_storage sa;
    socklen_t salen;
    int rc, fd;
    struct spdk_utcp_sock *new_sock;
    int flag;

    struct utcp_thread_state *state = ensure_thread_init_barrier();
    if (state == NULL) {
        return NULL;
    }
    memset(&sa, 0, sizeof(sa));
    salen = sizeof(sa);

    assert(sock != NULL);
    if (!sock->listener) {
        errno = EINVAL;
        return NULL;
    }

    /* Drive cooperative backends before trying accept. */
    rc = utcp_poller_poll(sock->poller, 16);
    if (rc == -1) {
        SPDK_ERRLOG("epoll_wait() failed\n");
        return NULL;
    }

    rc = mux_accept(sock->fd, (struct sockaddr *)&sa, &salen);

    if (rc == -1) {
        errno = mux_errno();
        if (sock->socket_has_data) {
            sock->socket_has_data = false;
            if (!sock->pipe_has_data) {
                TAILQ_REMOVE(&group->socks_with_data, sock, link);
            }
        }
        return NULL;
    }

    /* A thread that is no owner counts nothing (utcp_stats.h). */
    if (state->is_owner) {
        if (state->index >= UTCP_STATS_OWNERS) {
            fprintf(stderr, "utcp: owner %u accepted, past the %d owners counted\n",
                    state->index, UTCP_STATS_OWNERS);
            abort();
        }
        __atomic_store_n(&utcp_accepted[state->index],
                         __atomic_load_n(&utcp_accepted[state->index], __ATOMIC_RELAXED) + 1,
                         __ATOMIC_RELAXED);
    }

    struct sockaddr_in peer;
    socklen_t peerAddressLength = sizeof(peer);
    mux_getpeername(rc, (struct sockaddr *)&peer, &peerAddressLength);
    fprintf(stderr,
            "accept one connection (source port: %d) on thread %u, index %u \n",
            ntohs(peer.sin_port), gettid(), state->index);

    fd = rc;

    flag = mux_fcntl(fd, F_GETFL, 0UL);
    if (flag < 0 || ((!(flag & O_NONBLOCK)) &&
        (mux_fcntl(fd, F_SETFL, flag | O_NONBLOCK) < 0))) {
        int error = mux_errno();
        SPDK_ERRLOG(
            "fcntl can't set nonblocking mode for socket, fd: %d (%d)\n", fd,
            error);
        mux_close(fd);
        errno = error;
        return NULL;
    }

    /* Inherit the zero copy feature from the listen socket */
    new_sock = utcp_sock_alloc(fd, &sock->base.impl_opts, sock->zcopy);
    if (new_sock == NULL) {
        mux_close(fd);
        return NULL;
    }

    new_sock->group_impl = group;
    new_sock->owner = state;
    __atomic_add_fetch(&state->sockets, 1, __ATOMIC_RELAXED);
    return &new_sock->base;
}

static int utcp_sock_close(struct spdk_sock *_sock) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct utcp_thread_state *owner = sock->owner;
    int error = 0;

    assert(TAILQ_EMPTY(&_sock->pending_reqs));

    /* If the socket fails to close, the best choice is to
     * leak the fd but continue to free the rest of the sock
     * memory. */
    if (sock->listener) {
        if (utcp_listener_close(sock) < 0) {
            if (sock->poller != NULL) {
                return -1; /* Both DEL and close failed: retain the callback object. */
            }
            error = errno;
        }
    } else {
        mux_close(sock->fd);
    }

    spdk_pipe_destroy(sock->recv_pipe);
    free(sock->recv_buf);
    free(sock);
    utcp_owner_release(owner, &owner->sockets);

    if (error != 0) {
        errno = error;
        return -1;
    }
    return 0;
}

#ifdef SPDK_ZEROCOPY
static int _sock_check_zcopy(struct spdk_sock *sock) {
    struct spdk_utcp_sock *psock = __utcp_sock(sock);
    struct msghdr msgh = {};
    uint8_t buf[sizeof(struct cmsghdr) + sizeof(struct sock_extended_err)];
    ssize_t rc;
    struct sock_extended_err *serr;
    struct cmsghdr *cm;
    uint32_t idx;
    struct spdk_sock_request *req, *treq;
    bool found;

    msgh.msg_control = buf;
    msgh.msg_controllen = sizeof(buf);

    while (true) {
        rc = recvmsg(psock->fd, &msgh, MSG_ERRQUEUE);

        if (rc < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                return 0;
            }

            if (!TAILQ_EMPTY(&sock->pending_reqs)) {
                SPDK_ERRLOG(
                    "Attempting to receive from ERRQUEUE yielded error, but "
                    "pending list still has orphaned entries\n");
            } else {
                SPDK_WARNLOG("Recvmsg yielded an error!\n");
            }
            return 0;
        }

        cm = CMSG_FIRSTHDR(&msgh);
        if (!(cm &&
              ((cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_RECVERR) ||
               (cm->cmsg_level == SOL_IPV6 &&
                cm->cmsg_type == IPV6_RECVERR)))) {
            SPDK_WARNLOG("Unexpected cmsg level or type!\n");
            return 0;
        }

        serr = (struct sock_extended_err *)CMSG_DATA(cm);
        if (serr->ee_errno != 0 || serr->ee_origin != SO_EE_ORIGIN_ZEROCOPY) {
            SPDK_WARNLOG("Unexpected extended error origin\n");
            return 0;
        }

        /* Most of the time, the pending_reqs array is in the exact
         * order we need such that all of the requests to complete are
         * in order, in the front. It is guaranteed that all requests
         * belonging to the same sendmsg call are sequential, so once
         * we encounter one match we can stop looping as soon as a
         * non-match is found.
         */
        idx = serr->ee_info;
        while (true) {
            found = false;
            TAILQ_FOREACH_SAFE(req, &sock->pending_reqs, internal.link, treq) {
                if (!req->internal.is_zcopy) {
                    /* This wasn't a zcopy request. It was just waiting in line
                     * to complete */
                    rc = spdk_sock_request_put(sock, req, 0);
                    if (rc < 0) {
                        return rc;
                    }
                } else if (req->internal.offset == idx) {
                    found = true;
                    rc = spdk_sock_request_put(sock, req, 0);
                    if (rc < 0) {
                        return rc;
                    }
                } else if (found) {
                    break;
                }
            }

            if (idx == serr->ee_data) {
                break;
            }

            if (idx == UINT32_MAX) {
                idx = 0;
            } else {
                idx++;
            }
        }
    }

    return 0;
}
#endif

#if defined(USE_NTCP) || defined(USE_CALADAN)
/* These adapters copy and send all that one call offers and receive only
 * between calls: 32 answers of 128 KiB (IOV_BATCH_SIZE) take longer than a
 * receive ring of 1,024 frames lasts at 25 Gb/s (0.5 ms). */
#define FLUSH_BYTES (256u << 10)
#endif

#ifdef SPDK_CONFIG_PDU_RECORD
/* The write of iovcnt elements starts now. The requests whose last byte it is
 * the first to offer all get one clock, whatever the socket takes. A write that
 * only retries reads no clock. */
static void utcp_stamp_offered(struct spdk_sock *sock, int iovcnt) {
    struct spdk_sock_request *req;
    uint64_t now = 0;

    TAILQ_FOREACH(req, &sock->queued_reqs, internal.link) {
        size_t offset = req->internal.offset;
        int i;

        /* Without the elements already sent, as in spdk_sock_prep_req(). */
        for (i = 0; i < req->iovcnt && offset >= SPDK_SOCK_REQUEST_IOV(req, i)->iov_len; i++) {
            offset -= SPDK_SOCK_REQUEST_IOV(req, i)->iov_len;
        }
        iovcnt -= req->iovcnt - i;
        if (iovcnt < 0) {
            return;
        }
        if (req->internal.offered_tsc == 0) {
            if (now == 0) {
                now = __builtin_ia32_rdtsc();
            }
            req->internal.offered_tsc = now;
        }
    }
}
#endif

static int _sock_flush(struct spdk_sock *sock) {
    struct spdk_utcp_sock *psock = __utcp_sock(sock);
    struct msghdr msg = {};
    int flags;
    struct iovec iovs[IOV_BATCH_SIZE];
    int iovcnt;
    int retval;
    struct spdk_sock_request *req;
    int i;
    ssize_t rc, sent;
    unsigned int offset;
    size_t len;
    bool is_zcopy = false;

    /* Can't flush from within a callback or we end up with recursive calls */
    if (sock->cb_cnt > 0) {
        errno = EAGAIN;
        return -1;
    }

#ifdef SPDK_ZEROCOPY
    if (psock->zcopy) {
        flags = MSG_ZEROCOPY | MSG_NOSIGNAL;
    } else
#endif
    {
        flags = MSG_NOSIGNAL;
    }

    iovcnt = spdk_sock_prep_reqs(sock, iovs, 0, NULL, &flags);
    if (iovcnt == 0) {
        return 0;
    }

#ifdef FLUSH_BYTES
    /* Up to the element that reaches FLUSH_BYTES; the rest stays queued for
     * the next flush. */
    size_t taken = 0;
    for (i = 0; i < iovcnt; i++) {
        taken += iovs[i].iov_len;
#ifdef UTCP_SETTING_FLUSH_BYTES
        if (taken >= utcp_flush_bytes) {
#else
        if (taken >= FLUSH_BYTES) {
#endif
            iovcnt = i + 1;
            break;
        }
    }
#endif

#ifdef SPDK_ZEROCOPY
    is_zcopy = flags & MSG_ZEROCOPY;
#endif

    /* Perform the vectored write */
    msg.msg_iov = iovs;
    msg.msg_iovlen = iovcnt;

#ifdef SPDK_CONFIG_PDU_RECORD
    if (g_spdk_pdu_record != NULL) {
        utcp_stamp_offered(sock, iovcnt);
    }
#endif
    rc = mux_sendmsg(psock->fd, &msg, flags);

    if (psock->owner->is_owner && psock->owner->index >= UTCP_STATS_OWNERS) {
        fprintf(stderr, "utcp: owner %u flushed, past the %d owners counted\n",
                psock->owner->index, UTCP_STATS_OWNERS);
        abort();
    }
    /* A thread that is no owner counts nothing (utcp_stats.h). */
    struct utcp_owner_tx *tx = psock->owner->is_owner ?
        &utcp_tx[psock->owner->index].tx : &utcp_tx_not_counted;
    utcp_tx_add(&tx->flushes, 1);

    if (rc <= 0) {
        if (rc == 0 || errno == EAGAIN || errno == EWOULDBLOCK ||
            (errno == ENOBUFS && psock->zcopy)) {
            errno = EAGAIN;
            utcp_tx_add(&tx->eagain, 1);
        }
        return -1;
    }

    sent = rc;
    utcp_tx_add(&tx->bytes, (uint64_t)sent);
    size_t offered = 0;
    for (i = 0; i < iovcnt; i++) {
        offered += iovs[i].iov_len;
    }
    if ((size_t)sent < offered) {
        utcp_tx_add(&tx->left_queued, 1);
    }

    if (is_zcopy) {
        /* Handling overflow case, because we use psock->sendmsg_idx - 1 for the
         * req->internal.offset, so sendmsg_idx should not be zero  */
        if (spdk_unlikely(psock->sendmsg_idx == UINT32_MAX)) {
            psock->sendmsg_idx = 1;
        } else {
            psock->sendmsg_idx++;
        }
    }

    /* Consume the requests that were actually written */
    req = TAILQ_FIRST(&sock->queued_reqs);
    while (req) {
        offset = req->internal.offset;

        /* req->internal.is_zcopy is true when the whole req or part of it is
         * sent with zerocopy */
        req->internal.is_zcopy = is_zcopy;

        for (i = 0; i < req->iovcnt; i++) {
            /* Advance by the offset first */
            if (offset >= SPDK_SOCK_REQUEST_IOV(req, i)->iov_len) {
                offset -= SPDK_SOCK_REQUEST_IOV(req, i)->iov_len;
                continue;
            }

            /* Calculate the remaining length of this element */
            len = SPDK_SOCK_REQUEST_IOV(req, i)->iov_len - offset;

            if (len > (size_t)rc) {
                /* This element was partially sent. */
                req->internal.offset += rc;
                return sent;
            }

            offset = 0;
            req->internal.offset += len;
            rc -= len;
        }

        /* Handled a full request. */
        spdk_sock_request_pend(sock, req);

        if (!req->internal.is_zcopy &&
            req == TAILQ_FIRST(&sock->pending_reqs)) {
            /* The sendmsg syscall above isn't currently asynchronous,
             * so it's already done. */
            retval = spdk_sock_request_put(sock, req, 0);
            if (retval) {
                break;
            }
        } else {
            /* Re-use the offset field to hold the sendmsg call index. The
             * index is 0 based, so subtract one here because we've already
             * incremented above. */
            req->internal.offset = psock->sendmsg_idx - 1;
        }

        if (rc == 0) {
            break;
        }

        req = TAILQ_FIRST(&sock->queued_reqs);
    }

    return sent;
}

static int utcp_sock_flush(struct spdk_sock *sock) {
#ifdef SPDK_ZEROCOPY
    struct spdk_utcp_sock *psock = __utcp_sock(sock);

    if (psock->zcopy && !TAILQ_EMPTY(&sock->pending_reqs)) {
        _sock_check_zcopy(sock);
    }
#endif

    return _sock_flush(sock);
}

static int utcp_sock_set_recvlowat(struct spdk_sock *_sock, int nbytes) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int val;
    int rc;

    assert(sock != NULL);

    /* 1 is every socket's low-water mark from its creation (Linux's sk_rcvlowat)
     * and the only value nvmf/tcp sets: nothing to change. Some stacks (ntcp)
     * take no SO_RCVLOWAT at all, and nvmf/tcp rejects a qpair whose set fails. */
    if (nbytes == 1) {
        return 0;
    }
    val = nbytes;
    rc = mux_setsockopt(sock->fd, SOL_SOCKET, SO_RCVLOWAT, &val, sizeof val);
    if (rc != 0) {
        return -1;
    }
    return 0;
}

static ssize_t utcp_sock_recv_from_pipe(struct spdk_utcp_sock *sock,
                                        struct iovec *diov, int diovcnt) {
    struct iovec siov[2];
    int sbytes;
    ssize_t bytes;
    struct spdk_utcp_sock_group_impl *group;

    sbytes =
        spdk_pipe_reader_get_buffer(sock->recv_pipe, sock->recv_buf_sz, siov);
    if (sbytes < 0) {
        errno = EINVAL;
        return -1;
    } else if (sbytes == 0) {
        errno = EAGAIN;
        return -1;
    }

    bytes = spdk_iovcpy(siov, 2, diov, diovcnt);

    if (bytes == 0) {
        /* The only way this happens is if diov is 0 length */
        errno = EINVAL;
        return -1;
    }

    spdk_pipe_reader_advance(sock->recv_pipe, bytes);

    /* If we drained the pipe, mark it appropriately */
    if (spdk_pipe_reader_bytes_available(sock->recv_pipe) == 0) {
        assert(sock->pipe_has_data == true);

        group = __utcp_group_impl(sock->base.group_impl);
        if (group && !sock->socket_has_data) {
            TAILQ_REMOVE(&group->socks_with_data, sock, link);
        }

        sock->pipe_has_data = false;
    }

    return bytes;
}

static inline ssize_t utcp_sock_read(struct spdk_utcp_sock *sock) {
    struct iovec iov[2];
    int bytes_avail, bytes_recvd;
    struct spdk_utcp_sock_group_impl *group;

    bytes_avail =
        spdk_pipe_writer_get_buffer(sock->recv_pipe, sock->recv_buf_sz, iov);

    if (bytes_avail <= 0) {
        return bytes_avail;
    }

    bytes_recvd = mux_readv(sock->fd, iov, 2);

    assert(sock->pipe_has_data == false);

    if (bytes_recvd <= 0) {
        /* Errors count as draining the socket data */
        if (sock->base.group_impl && sock->socket_has_data) {
            group = __utcp_group_impl(sock->base.group_impl);
            TAILQ_REMOVE(&group->socks_with_data, sock, link);
        }

        sock->socket_has_data = false;

        return bytes_recvd;
    }

    spdk_pipe_writer_advance(sock->recv_pipe, bytes_recvd);

#if DEBUG
    if (sock->base.group_impl) {
        assert(sock->socket_has_data == true);
    }
#endif

    sock->pipe_has_data = true;
    if (bytes_recvd < bytes_avail) {
        /* We drained the kernel socket entirely. */
        sock->socket_has_data = false;
    }

    return bytes_recvd;
}

static ssize_t utcp_sock_readv(struct spdk_sock *_sock, struct iovec *iov,
                               int iovcnt) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct spdk_utcp_sock_group_impl *group =
        __utcp_group_impl(sock->base.group_impl);
    int rc, i;
    size_t len;

    if (sock->recv_pipe == NULL) {
        assert(sock->pipe_has_data == false);
        if (group && sock->socket_has_data) {
            sock->socket_has_data = false;
            TAILQ_REMOVE(&group->socks_with_data, sock, link);
        }

        return mux_readv(sock->fd, iov, iovcnt);
    }

    /* If the socket is not in a group, we must assume it always has
     * data waiting for us because it is not epolled */
    if (!sock->pipe_has_data && (group == NULL || sock->socket_has_data)) {
        /* If the user is receiving a sufficiently large amount of data,
         * receive directly to their buffers. */
        len = 0;
        for (i = 0; i < iovcnt; i++) {
            len += iov[i].iov_len;
        }

        if (len >= MIN_SOCK_PIPE_SIZE) {
            return mux_readv(sock->fd, iov, iovcnt);
        }

        /* Otherwise, do a big read into our pipe */
        rc = utcp_sock_read(sock);
        if (rc <= 0) {
            return rc;
        }
    }

    return utcp_sock_recv_from_pipe(sock, iov, iovcnt);
}

static ssize_t utcp_sock_recv(struct spdk_sock *sock, void *buf, size_t len) {
    struct iovec iov[1];

    iov[0].iov_base = buf;
    iov[0].iov_len = len;

    return utcp_sock_readv(sock, iov, 1);
}

static ssize_t utcp_sock_writev(struct spdk_sock *_sock, struct iovec *iov,
                                int iovcnt) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int rc;

    /* In order to process a writev, we need to flush any asynchronous writes
     * first. */
    rc = _sock_flush(_sock);
    if (rc < 0) {
        return rc;
    }

    if (!TAILQ_EMPTY(&_sock->queued_reqs)) {
        /* We weren't able to flush all requests */
        errno = EAGAIN;
        return -1;
    }

    return mux_writev(sock->fd, iov, iovcnt);
}

static int utcp_sock_recv_next(struct spdk_sock *_sock, void **buf,
                               void **ctx) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct iovec iov;
    ssize_t rc;

    if (sock->recv_pipe != NULL) {
        errno = ENOTSUP;
        return -1;
    }

    iov.iov_len =
        spdk_sock_group_get_buf(_sock->group_impl->group, &iov.iov_base, ctx);
    if (iov.iov_len == 0) {
        errno = ENOBUFS;
        return -1;
    }

    rc = utcp_sock_readv(_sock, &iov, 1);
    if (rc <= 0) {
        spdk_sock_group_provide_buf(_sock->group_impl->group, iov.iov_base,
                                    iov.iov_len, *ctx);
        return rc;
    }

    *buf = iov.iov_base;

    return rc;
}

static void utcp_sock_writev_async(struct spdk_sock *sock,
                                   struct spdk_sock_request *req) {
    int rc;

#ifdef SPDK_CONFIG_PDU_RECORD
    req->internal.offered_tsc = 0;
#endif
    spdk_sock_request_queue(sock, req);

    /* If there are a sufficient number queued, just flush them out immediately.
     */
    if (sock->queued_iovcnt >= IOV_BATCH_SIZE) {
        rc = _sock_flush(sock);
        if (rc < 0 && errno != EAGAIN) {
            spdk_sock_abort_requests(sock);
        }
    }
}

static bool utcp_sock_is_ipv6(struct spdk_sock *_sock) { return false; }

static bool utcp_sock_is_ipv4(struct spdk_sock *_sock) { return true; }

static bool utcp_sock_is_connected(struct spdk_sock *_sock) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    uint8_t byte;
    int rc;

    rc = mux_recv(sock->fd, &byte, 1, MSG_PEEK);
    if (rc == 0) {
        return false;
    }

    if (rc < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return true;
        }
        return false;
    }

    return true;
}

static struct spdk_sock_group_impl *
utcp_sock_group_impl_get_optimal(struct spdk_sock *_sock,
                                 struct spdk_sock_group_impl *hint) {
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    struct spdk_sock_group_impl *group_impl;

    /* Returning the hint marks it as an affinity decision and prevents NVMe/TCP
     * from advancing its round-robin cursor. No assigned group means no preference. */
    return sock->group_impl ? &sock->group_impl->base : NULL;
}

static struct spdk_sock_group_impl *utcp_sock_group_impl_create(void) {
    struct spdk_utcp_sock_group_impl *group_impl;

    struct utcp_thread_state *state = ensure_thread_init_barrier();
    if (state == NULL) {
        return NULL;
    }

    group_impl = calloc(1, sizeof(*group_impl));
    if (group_impl == NULL) {
        SPDK_ERRLOG("group_impl allocation failed\n");
        return NULL;
    }
    group_impl->poller = utcp_poller_get();
    if (group_impl->poller == NULL) {
        free(group_impl);
        return NULL;
    }
    TAILQ_INIT(&group_impl->socks_with_data);
    group_impl->placement_id = -1;
    group_impl->owner = state;
    __atomic_add_fetch(&state->groups, 1, __ATOMIC_RELAXED);

    if (g_spdk_utcp_sock_impl_opts.enable_placement_id == PLACEMENT_CPU) {
        spdk_sock_map_insert(&g_map, spdk_env_get_current_core(),
                             &group_impl->base);
        group_impl->placement_id = spdk_env_get_current_core();
    }

    return &group_impl->base;
}

static void posix_sock_mark(struct spdk_utcp_sock_group_impl *group,
                            struct spdk_utcp_sock *sock, int placement_id) {
#if defined(SO_MARK)
    int rc;

    rc = setsockopt(sock->fd, SOL_SOCKET, SO_MARK, &placement_id,
                    sizeof(placement_id));
    if (rc != 0) {
        /* Not fatal */
        SPDK_ERRLOG("Error setting SO_MARK\n");
        return;
    }

    rc = spdk_sock_map_insert(&g_map, placement_id, &group->base);
    if (rc != 0) {
        /* Not fatal */
        SPDK_ERRLOG("Failed to insert sock group into map: %d\n", rc);
        return;
    }

    sock->placement_id = placement_id;
#endif
}

static void posix_sock_update_mark(struct spdk_sock_group_impl *_group,
                                   struct spdk_sock *_sock) {
    struct spdk_utcp_sock_group_impl *group = __utcp_group_impl(_group);

    if (group->placement_id == -1) {
        group->placement_id = spdk_sock_map_find_free(&g_map);

        /* If a free placement id is found, update existing sockets in this
         * group */
        if (group->placement_id != -1) {
            struct spdk_sock *sock, *tmp;

            TAILQ_FOREACH_SAFE(sock, &_group->socks, link, tmp) {
                posix_sock_mark(group, __utcp_sock(sock), group->placement_id);
            }
        }
    }

    if (group->placement_id != -1) {
        /*
         * group placement id is already determined for this poll group.
         * Mark socket with group's placement id.
         */
        posix_sock_mark(group, __utcp_sock(_sock), group->placement_id);
    }
}

static int utcp_sock_group_impl_add_sock(struct spdk_sock_group_impl *_group,
                                         struct spdk_sock *_sock) {
    struct spdk_utcp_sock_group_impl *group = __utcp_group_impl(_group);
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int rc;

    EPOLL_EVENT_TYPE event;

    memset(&event, 0, sizeof(event));
    /* EPOLLERR is always on even if we don't set it, but be explicit for
     * clarity */
    event.events = EPOLLIN | EPOLLERR;
    event.data.ptr = sock;

    if (sock->listener) {
        if (sock->poller != group->poller) {
            errno = EXDEV;
            return -1;
        }
        rc = 0; /* The listener is already registered until socket close. */
    } else {
        rc = mux_epoll_ctl(group->poller->fd, EPOLL_CTL_ADD, sock->fd, &event);
        if (rc != 0) {
            errno = mux_errno();
            return rc;
        }
    }
    sock->group_impl = group;

    /* switched from another polling group due to scheduling */
    if (spdk_unlikely(
            sock->recv_pipe != NULL &&
            (spdk_pipe_reader_bytes_available(sock->recv_pipe) > 0))) {
        sock->pipe_has_data = true;
        sock->socket_has_data = false;
        TAILQ_INSERT_TAIL(&group->socks_with_data, sock, link);
    }

    return rc;
}

static int utcp_sock_group_impl_remove_sock(struct spdk_sock_group_impl *_group,
                                            struct spdk_sock *_sock) {
    struct spdk_utcp_sock_group_impl *group = __utcp_group_impl(_group);
    struct spdk_utcp_sock *sock = __utcp_sock(_sock);
    int rc;

    EPOLL_EVENT_TYPE event = {0};

    /* SPDK retains membership on failure; leave our readiness state intact. */
    rc = sock->listener ? 0 :
        mux_epoll_ctl(group->poller->fd, EPOLL_CTL_DEL, sock->fd, &event);
    if (rc != 0) {
        errno = mux_errno();
        return rc;
    }

    if (sock->pipe_has_data || sock->socket_has_data) {
        TAILQ_REMOVE(&group->socks_with_data, sock, link);
        sock->pipe_has_data = false;
        sock->socket_has_data = false;
    }

    if (sock->placement_id != -1) {
        spdk_sock_map_release(&g_map, sock->placement_id);
    }

    sock->group_impl = NULL;
    spdk_sock_abort_requests(_sock);

    return rc;
}

static int utcp_sock_group_impl_poll(struct spdk_sock_group_impl *_group,
                                     int max_events, struct spdk_sock **socks) {
    struct spdk_utcp_sock_group_impl *group = __utcp_group_impl(_group);
    struct spdk_sock *sock, *tmp;
    int num_events, rc;
    struct spdk_utcp_sock *psock, *ptmp;

#ifdef UTCP_SETTING_MAX_EVENTS
    max_events = spdk_min(max_events, utcp_max_events_per_poll);
#endif

#ifdef SPDK_ZEROCOPY
    /* When all of the following conditions are met
     * - non-blocking socket
     * - zero copy is enabled
     * - interrupts suppressed (i.e. busy polling)
     * - the NIC tx queue is full at the time sendmsg() is called
     * - epoll_wait determines there is an EPOLLIN event for the socket
     * then we can get into a situation where data we've sent is queued
     * up in the kernel network stack, but interrupts have been suppressed
     * because other traffic is flowing so the kernel misses the signal
     * to flush the software tx queue. If there wasn't incoming data
     * pending on the socket, then epoll_wait would have been sufficient
     * to kick off the send operation, but since there is a pending event
     * epoll_wait does not trigger the necessary operation.
     *
     * We deal with this by checking for all of the above conditions and
     * additionally looking for EPOLLIN events that were not consumed from
     * the last poll loop. We take this to mean that the upper layer is
     * unable to consume them because it is blocked waiting for resources
     * to free up, and those resources are most likely freed in response
     * to a pending asynchronous write completing.
     *
     * Additionally, sockets that have the same placement_id actually share
     * an underlying hardware queue. That means polling one of them is
     * equivalent to polling all of them. As a quick mechanism to avoid
     * making extra poll() calls, stash the last placement_id during the loop
     * and only poll if it's not the same. The overwhelmingly common case
     * is that all sockets in this list have the same placement_id because
     * SPDK is intentionally grouping sockets by that value, so even
     * though this won't stop all extra calls to poll(), it's very fast
     * and will catch all of them in practice.
     */
    int last_placement_id = -1;

    TAILQ_FOREACH(psock, &group->socks_with_data, link) {
        if (psock->zcopy && psock->placement_id >= 0 &&
            psock->placement_id != last_placement_id) {
            struct pollfd pfd = {psock->fd, POLLIN | POLLERR, 0};

            poll(&pfd, 1, 0);
            last_placement_id = psock->placement_id;
        }
    }
#endif

    /* This must be a TAILQ_FOREACH_SAFE because while flushing,
     * a completion callback could remove the sock from the
     * group. */
    TAILQ_FOREACH_SAFE(sock, &_group->socks, link, tmp) {
        rc = _sock_flush(sock);
        if (rc < 0 && errno != EAGAIN) {
            spdk_sock_abort_requests(sock);
        }
    }

    if (utcp_poller_poll(group->poller, max_events) < 0) {
        return -1;
    }

    num_events = 0;

    TAILQ_FOREACH_SAFE(psock, &group->socks_with_data, link, ptmp) {
        if (num_events == max_events) {
            break;
        }

        /* If the socket's cb_fn is NULL, just remove it from the
         * list and do not add it to socks array */
        if (spdk_unlikely(psock->base.cb_fn == NULL)) {
            psock->socket_has_data = false;
            psock->pipe_has_data = false;
            TAILQ_REMOVE(&group->socks_with_data, psock, link);
            continue;
        }

        socks[num_events++] = &psock->base;
    }

    /* Cycle the has_data list so that each time we poll things aren't
     * in the same order. Say we have 6 sockets in the list, named as follows:
     * A B C D E F
     * And all 6 sockets had epoll events, but max_events is only 3. That means
     * psock currently points at D. We want to rearrange the list to the
     * following: D E F A B C
     *
     * The variables below are named according to this example to make it easier
     * to follow the swaps.
     */
    if (psock != NULL) {
        struct spdk_utcp_sock *pa, *pc, *pd, *pf;

        /* Capture pointers to the elements we need */
        pd = psock;
        pc = TAILQ_PREV(pd, spdk_has_data_list, link);
        pa = TAILQ_FIRST(&group->socks_with_data);
        pf = TAILQ_LAST(&group->socks_with_data, spdk_has_data_list);

        /* Break the link between C and D */
        pc->link.tqe_next = NULL;

        /* Connect F to A */
        pf->link.tqe_next = pa;
        pa->link.tqe_prev = &pf->link.tqe_next;

        /* Fix up the list first/last pointers */
        group->socks_with_data.tqh_first = pd;
        group->socks_with_data.tqh_last = &pc->link.tqe_next;

        /* D is in front of the list, make tqe prev pointer point to the head of
         * list */
        pd->link.tqe_prev = &group->socks_with_data.tqh_first;
    }

    return num_events;
}

static int utcp_sock_group_impl_close(struct spdk_sock_group_impl *_group) {
    struct spdk_utcp_sock_group_impl *group = __utcp_group_impl(_group);
    struct utcp_thread_state *owner = group->owner;
    int rc;

    if (g_spdk_utcp_sock_impl_opts.enable_placement_id == PLACEMENT_CPU) {
        spdk_sock_map_release(&g_map, spdk_env_get_current_core());
    }

    assert(TAILQ_EMPTY(&group->socks_with_data));
    rc = utcp_poller_put(group->poller);
    free(group);
    utcp_owner_release(owner, &owner->groups);
    return rc;
}

static struct spdk_net_impl g_utcp_net_impl = {
    .name = "utcp",
    .getaddr = utcp_sock_getaddr,
    .connect = utcp_sock_connect,
    .listen = utcp_sock_listen,
    .accept = utcp_sock_accept,
    .close = utcp_sock_close,
    .recv = utcp_sock_recv,
    .readv = utcp_sock_readv,
    .writev = utcp_sock_writev,
    .recv_next = utcp_sock_recv_next,
    .writev_async = utcp_sock_writev_async,
    .flush = utcp_sock_flush,
    .set_recvlowat = utcp_sock_set_recvlowat,
    .set_recvbuf = utcp_sock_set_recvbuf,
    .set_sendbuf = utcp_sock_set_sendbuf,
    .is_ipv6 = utcp_sock_is_ipv6,
    .is_ipv4 = utcp_sock_is_ipv4,
    .is_connected = utcp_sock_is_connected,
    .group_impl_get_optimal = utcp_sock_group_impl_get_optimal,
    .group_impl_create = utcp_sock_group_impl_create,
    .group_impl_add_sock = utcp_sock_group_impl_add_sock,
    .group_impl_remove_sock = utcp_sock_group_impl_remove_sock,
    .group_impl_poll = utcp_sock_group_impl_poll,
    .group_impl_close = utcp_sock_group_impl_close,
    .get_opts = utcp_sock_impl_get_opts,
    .set_opts = utcp_sock_impl_set_opts,
};

SPDK_NET_IMPL_REGISTER(utcp, &g_utcp_net_impl, DEFAULT_SOCK_PRIORITY + 3);
