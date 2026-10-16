#!/usr/bin/env python3
"""Hardware-free actual h2o_socket_connect fixture: [evloop.c.h]."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[3]
source = Path(sys.argv[1]) if len(sys.argv) > 1 else root / 'benchmarks/h2o/lib/common/socket/evloop.c.h'
text = source.read_text()
connect = 'h2o_socket_t *h2o_socket_connect(' + text.split('h2o_socket_t *h2o_socket_connect(', 1)[1].split(
    '\nvoid h2o_evloop_socket_set_max_read_size', 1)[0]
header = (root / 'frameworks/socket-mux/src/include/socket_mux.h').read_text()
backends = 'enum MUX_BACKEND {' + header.split('enum MUX_BACKEND {', 1)[1].split('};', 1)[0] + '};'
fixture = r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#define H2O_USE_SOCKET_MUX_POLL 1
BACKENDS
static int mux_backend;
typedef int h2o_loop_t;
typedef void (*h2o_socket_cb)(void);
typedef struct { struct { h2o_socket_cb write; } _cb; } h2o_socket_t;
struct st_h2o_evloop_socket_t { h2o_socket_t super; int _flags; };
enum { H2O_SOCKET_FLAG_IS_CONNECTING = 1, H2O_SOCKET_FLAG_IS_WRITE_NOTIFY = 2,
       H2O_SOCKET_FLAG_IS_CONNECTING_CONNECTED = 4 };
static const char *h2o_socket_error_socket_fail = "socket failure";
static const char *h2o_socket_error_conn_fail = "connect failure";
static const char mapped_error[] = "mapped error";
static int socket_failure, connect_error, linger_error, last_error;
static int linger_calls, close_calls, create_calls, pending_calls, notify_calls, nodelay_calls;
static struct st_h2o_evloop_socket_t socket_result;
static int mux_errno(void) { return last_error; }
static int mux_socket(int family, int type, int protocol)
{
    assert(family == AF_INET && type == SOCK_STREAM && protocol == 0);
    return socket_failure ? -1 : 42;
}
static int mux_fcntl(int fd, int cmd, int flags)
{ assert(fd == 42 && cmd == F_SETFL && flags == O_NONBLOCK); return 0; }
static int mux_connect(int fd, struct sockaddr *addr, socklen_t len)
{
    assert(fd == 42 && addr->sa_family == AF_INET && len == sizeof(*addr));
    last_error = connect_error;
    return connect_error ? -1 : 0;
}
static int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    const struct linger *linger = value;
    assert(fd == 42 && level == SOL_SOCKET && option == SO_LINGER);
    assert(len == sizeof(*linger) && linger->l_onoff == 1 && linger->l_linger == 0);
    ++linger_calls;
    last_error = linger_error;
    return linger_error ? -1 : 0;
}
static int mux_close(int fd) { assert(fd == 42); ++close_calls; return 0; }
static const char *h2o_socket_get_error_string(int error, const char *fallback)
{
    assert(error == last_error && error != 0 && fallback == h2o_socket_error_conn_fail);
    return mapped_error;
}
static struct st_h2o_evloop_socket_t *create_socket(h2o_loop_t *loop, int fd, int flags)
{
    assert(loop != NULL && fd == 42 && flags == H2O_SOCKET_FLAG_IS_CONNECTING);
    ++create_calls;
    socket_result = (struct st_h2o_evloop_socket_t){._flags = flags};
    return &socket_result;
}
static void set_nodelay_if_likely_tcp(int fd, struct sockaddr *addr)
{ assert(fd == 42 && addr->sa_family == AF_INET); ++nodelay_calls; }
static void callback(void) {}
static void link_to_pending(struct st_h2o_evloop_socket_t *sock)
{ assert(sock == &socket_result && sock->super._cb.write == callback); ++pending_calls; }
static void h2o_socket_notify_write(h2o_socket_t *sock, h2o_socket_cb cb)
{ assert(sock == &socket_result.super && cb == callback); ++notify_calls; }
CONNECT
int main(void)
{
    /* Every declared backend, plus an unknown backend, must retain the default. */
    for (mux_backend = MUX_BACKEND_NONE; mux_backend <= MUX_BACKEND_GVISOR + 1; ++mux_backend) {
        int skip = mux_backend == MUX_BACKEND_DEMIKERNEL || mux_backend == MUX_BACKEND_SEASTAR ||
                   mux_backend == MUX_BACKEND_VPP;
        for (int scenario = 0; scenario < 6; ++scenario) {
            for (int no_err = 0; no_err < 2; ++no_err) {
                h2o_loop_t loop = 0;
                struct sockaddr addr = {.sa_family = AF_INET};
                const char *err = NULL;
                socket_failure = scenario == 4;
                connect_error = scenario == 5 ? ECONNREFUSED : (scenario % 2 ? EINPROGRESS : 0);
                linger_error = scenario >= 2 ? EOPNOTSUPP : 0;
                linger_calls = close_calls = create_calls = pending_calls = notify_calls = nodelay_calls = 0;
                h2o_socket_t *result = h2o_socket_connect(&loop, &addr, sizeof(addr), callback, no_err ? NULL : &err);
                int early_failure = socket_failure || scenario == 5;
                int failure = early_failure || (!skip && linger_error);
                assert(linger_calls == (!early_failure && !skip));
                assert(close_calls == (failure && !socket_failure));
                assert(create_calls == !failure && nodelay_calls == !failure);
                assert(pending_calls == (!failure && !connect_error));
                assert(notify_calls == (!failure && connect_error == EINPROGRESS));
                assert(result == (failure ? NULL : &socket_result.super));
                assert(err == (no_err || !failure ? NULL : socket_failure ? h2o_socket_error_socket_fail : mapped_error));
                if (!failure && !connect_error)
                    assert(socket_result._flags == (H2O_SOCKET_FLAG_IS_CONNECTING | H2O_SOCKET_FLAG_IS_WRITE_NOTIFY |
                                                    H2O_SOCKET_FLAG_IS_CONNECTING_CONNECTED));
            }
        }
    }
    puts("PASS: all backends, sync/async connect, linger success/rejection, socket/connect errors, optional err");
}
'''.replace('BACKENDS', backends).replace('CONNECT\n', connect + '\n')

with tempfile.TemporaryDirectory(prefix='h2o-connect-linger-') as directory:
    path = Path(directory)
    (path / 'fixture.c').write_text(fixture)
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=c11', '-Wall', '-Wextra', '-Werror',
                    str(path / 'fixture.c'), '-o', str(path / 'fixture')], check=True, timeout=30)
    result = subprocess.run([str(path / 'fixture')], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    print(result.stdout, end='')
