#!/usr/bin/env python3
"""Unit test: production listener functions, simulated options, real Linux bind.

Run with python3; needs only a C compiler, not built apps or adapter libraries.
This is NOT native stack compatibility proof. Optional repository root supports
negative controls against isolated source copies without editing the worktree.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[3]


def between(path, start, end):
    source = (root / path).read_text()
    return source[source.index(start):source.index(end, source.index(start))]


common = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
static int count, reject_option, reuse_calls, bind_calls, close_calls;
static int last_fd, nodelay_calls, linger_calls;
static int test_socket(int family, int type, int protocol) {
    return last_fd = socket(family, type, protocol);
}
static int test_close(int fd) { close_calls++; return close(fd); }
static int test_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    bind_calls++;
    return bind(fd, addr, len);
}
/* Deliberately simulated option support, not an adapter implementation. */
static int test_setsockopt(int fd, int level, int option, const void *value, socklen_t len) {
    (void)fd; (void)len;
    if (level == SOL_SOCKET && option == SO_REUSEPORT) reuse_calls++;
    if (level == IPPROTO_TCP && option == TCP_NODELAY) nodelay_calls++;
    if (level == SOL_SOCKET && option == SO_LINGER) {
        linger_calls++;
        const struct linger *l = value;
        assert(l->l_onoff == 1 && l->l_linger == 0);
    }
    if (option == reject_option) { errno = ENOPROTOOPT; return -1; }
    return 0;
}
static void reset(int owners, int reject) {
    count = owners; reject_option = reject;
    reuse_calls = bind_calls = close_calls = nodelay_calls = linger_calls = 0;
}
'''

memcached = r'''
enum network_transport { tcp_transport, udp_transport };
enum protocol { test_protocol };
#define IS_UDP(t) ((t) == udp_transport)
#define STACK_WORKER_NATIVE_SOCKETS 1
#define EV_READ 1
#define EV_PERSIST 2
#define UDP_READ_BUFFER_SIZE 1024
#define conn_read 0
#define conn_listening 1
typedef struct conn conn;
typedef struct { int thread_baseid; void *base, *worker; conn *listeners; } LIBEVENT_THREAD;
struct conn { LIBEVENT_THREAD *thread; conn *next; };
static struct { int num_threads, num_napi_ids, sock_cookie_id, backlog, num_threads_per_udp; } settings;
#define lem_setsockopt test_setsockopt
#define lem_bind test_bind
#define lem_close test_close
#define lem_listen listen
#define lem_getsockname getsockname
#define lem_getsockopt getsockopt
#define lem_errno() errno
#define mc_socket_error(message) ((void)0)
#define stack_worker_capabilities() 0
#define maximize_sndbuf(fd) ((void)0)
#define lem_listen_postprocess(fd) 0
#define event_base_mux_listener(base, fd, worker) 0
#define dispatch_conn_new(...) ((void)0)
static conn listener;
#define conn_new(...) (&listener)
static int new_socket(struct addrinfo *ai) {
    return test_socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
}
'''
memcached += between('benchmarks/memcached/memcached.c',
                     'static int server_socket_addresses(', '\nstatic int server_socket(')
memcached += r'''
static void check(int owners, bool owned, bool collision, bool supported) {
    reset(owners, supported ? 0 : SO_REUSEPORT);
    settings.num_threads = owners;
    settings.backlog = 8;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int blocker = -1;
    if (collision) {
        blocker = socket(AF_INET, SOCK_STREAM, 0);
        assert(bind(blocker, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        assert(getsockname(blocker, (struct sockaddr *)&addr, &len) == 0);
        assert(listen(blocker, 1) == 0);
    }
    struct addrinfo ai = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM,
        .ai_addr = (struct sockaddr *)&addr, .ai_addrlen = sizeof(addr)};
    LIBEVENT_THREAD owner = {0};
    bool bound = false;
    int rc = server_socket_addresses(&ai, owned ? tcp_transport : udp_transport,
        NULL, 0, 0, test_protocol, owned ? &owner : NULL, &bound);
    bool required = owned && owners != 1;
    bool option_failed = required && !supported;
    assert(reuse_calls == required);
    assert(bind_calls == !option_failed);
    assert((rc != 0) == (option_failed || collision));
    assert(close_calls == (option_failed || collision));
    if (!rc) { assert(!owned || bound); close(last_fd); }
    if (blocker >= 0) close(blocker);
}
int main(void) {
    for (int owners = 0; owners <= 2; owners++) {
        check(owners, true, false, false);
        check(owners, true, false, true);
        check(owners, false, false, false); /* Original ownerless UDP path. */
    }
    check(-1, true, false, false);
    check(1, true, true, false); /* Single owner must still reject occupied bind. */
    puts("PASS memcached unit: exact single owner, unknown/multiple, ownerless, real bind rejection");
}
'''

spdk = r'''
enum { MUX_BACKEND_LINUX, MUX_BACKEND_DEMIKERNEL, MUX_BACKEND_SEASTAR,
       MUX_BACKEND_VPP, MUX_BACKEND_TAS, MUX_BACKEND_FSTACK, MUX_BACKEND_GVISOR,
       MUX_BACKEND_OTHER };
static int mux_backend;
#define MAX_TMPBUF 1024
#define PORTNUMLEN 32
#define SPDK_ERRLOG(...) ((void)0)
#define mux_socket test_socket
#define mux_setsockopt test_setsockopt
#define mux_close test_close
#define mux_bind test_bind
#define mux_listen listen
#define mux_connect connect
#define mux_fcntl fcntl
#define mux_errno() errno
#define mux_listen_postprocess(fd) 0
#define mux_epoll_ctl(...) 0
#define mux_listen_epoll_postprocess(...) 0
#define EPOLL_EVENT_TYPE struct epoll_event
struct spdk_sock { int fd; };
struct utcp_poller { int fd; };
struct utcp_thread_state { int initializer; unsigned sockets; };
struct spdk_utcp_sock { struct spdk_sock base; bool listener; struct utcp_poller *poller; struct utcp_thread_state *owner; };
struct spdk_sock_opts { int priority, ack_timeout; };
struct spdk_sock_impl_opts { int recv_buf_size, send_buf_size; };
enum utcp_sock_create_type { SPDK_SOCK_CREATE_LISTEN, SPDK_SOCK_CREATE_CONNECT };
static unsigned spdk_env_get_core_count(void) { return count; }
static struct utcp_thread_state *ensure_thread_init_barrier(void) {
    static struct utcp_thread_state state; return &state;
}
#define utcp_opts_get_impl_opts(opts, impl) memset(impl, 0, sizeof(*(impl)))
#define utcp_validate_impl_opts(impl) 0
static struct spdk_utcp_sock *utcp_sock_alloc(int fd, struct spdk_sock_impl_opts *opts, bool zcopy) {
    (void)opts; (void)zcopy;
    struct spdk_utcp_sock *sock = calloc(1, sizeof(*sock));
    assert(sock); sock->base.fd = fd; return sock;
}
static struct utcp_poller *utcp_poller_get(void) { static struct utcp_poller p; return &p; }
#define utcp_poller_put(p) ((void)0)
#define utcp_listener_close(s) ((void)0)
'''
spdk += between('benchmarks/spdk/src/userspace_tcp/userspace_tcp.c',
                'static int utcp_fd_create(', '\nstruct utcp_thread_state {')
spdk += between('benchmarks/spdk/src/userspace_tcp/userspace_tcp.c',
                'static struct spdk_sock *utcp_sock_create(', '\nstatic struct spdk_sock *utcp_sock_accept(')
spdk += r'''
static void check(int owners, bool connecting, bool collision, int reject) {
    reset(owners, reject);
    int peer = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(peer, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(peer, (struct sockaddr *)&addr, &len) == 0);
    assert(listen(peer, 1) == 0);
    struct spdk_sock_opts opts = {0};
    struct spdk_sock *sock = connecting ? utcp_sock_connect("127.0.0.1", ntohs(addr.sin_port), &opts)
        : utcp_sock_listen("127.0.0.1", collision ? ntohs(addr.sin_port) : 0, &opts);
    bool required = owners != 1;
    bool abortive = mux_backend == MUX_BACKEND_LINUX ||
                    mux_backend == MUX_BACKEND_FSTACK || mux_backend == MUX_BACKEND_GVISOR ||
                    mux_backend == MUX_BACKEND_OTHER;
    bool option_failed = (required && reject == SO_REUSEPORT) || reject == TCP_NODELAY ||
                         (abortive && reject == SO_LINGER);
    assert(reuse_calls == required);
    assert(bind_calls == (!connecting && !option_failed));
    assert((sock == NULL) == (option_failed || collision));
    assert(close_calls == (option_failed || collision));
    if (!option_failed) assert(nodelay_calls == 1 && linger_calls == abortive);
    if (!abortive) assert(linger_calls == 0);
    if (sock) { close(sock->fd); free(sock); }
    close(peer);
}
int main(void) {
    for (mux_backend = MUX_BACKEND_LINUX; mux_backend <= MUX_BACKEND_OTHER; mux_backend++) {
        for (int owners = 0; owners <= 2; owners++) {
            for (int connecting = 0; connecting <= 1; connecting++) {
                check(owners, connecting, false, SO_REUSEPORT);
                check(owners, connecting, false, 0);
                check(owners, connecting, false, TCP_NODELAY);
                check(owners, connecting, false, SO_LINGER);
            }
        }
        check(-1, false, false, SO_REUSEPORT); /* UINT_MAX/unknown is not single owner. */
        check(1, false, true, SO_REUSEPORT);
    }
    puts("PASS SPDK unit: native Catnip/Seastar/VPP/TAS close; other backends require abortive linger; owner/NODELAY/bind guards preserved");
}
'''

with tempfile.TemporaryDirectory(prefix='single-owner-unit-') as directory:
    for name, source in [('memcached', memcached), ('spdk', spdk)]:
        cfile = Path(directory) / (name + '.c')
        binary = Path(directory) / name
        cfile.write_text(common + source)
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-variable', '-Wno-unused-parameter',
                        '-Wno-unused-function', str(cfile), '-o', str(binary)],
                       check=True, timeout=30)
        subprocess.run([str(binary)], check=True, timeout=10)
