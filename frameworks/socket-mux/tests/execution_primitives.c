/* Installed-package check: the same root/child/local/token API on both stacks. */
#include "socket_mux.h"
#include "socket_mux_worker.h"
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>
#ifdef MUX_TEST_ERRNO
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <sys/ioctl.h>

static void native_errno_check(int sentinel)
{
    int *slot = mux_worker_errno_location();
    assert((slot == NULL) == !!(mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS));
    assert(!slot || slot == &errno);
    int *saved = &errno;
    char byte;
    errno = 0;
    assert(read(-1, &byte, 1) == -1 && errno == EBADF);
    errno = 0;
    assert(fcntl(-1, F_GETFL) == -1 && errno == EBADF); /* no third argument */
    errno = 0;
    assert(ioctl(-1, FIOCLEX) == -1 && errno == EBADF); /* no third argument */
    errno = 0;
    assert(open("/dev/null/socket-mux-no-such-file", O_RDONLY) == -1 && errno == ENOTDIR);
    errno = 0;
    assert(strtol("999999999999999999999999999999999", NULL, 10) == LONG_MAX && errno == ERANGE);
    char message[128];
    errno = ENOENT;
    assert(snprintf(message, sizeof(message), "%m") > 0);
    assert(!strcmp(message, strerror(ENOENT)) && errno == ENOENT);
    volatile size_t impossible = SIZE_MAX;
    errno = 0;
    assert(malloc(impossible) == NULL && errno == ENOMEM);
    int fd = open("/dev/null", O_RDONLY);
    assert(fd >= 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    assert(!close(fd));
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    errno = 0;
    assert(recv(pair[0], &byte, 1, 0) == -1 && errno == EAGAIN);
    assert(!close(pair[0]) && !close(pair[1]));
    for (int i = 0; i < 100; ++i) {
        errno = sentinel;
        mux_worker_yield();
        assert(&errno == saved && errno == sentinel);
    }
}
#endif

static const char key;
struct message { struct mux_socket_transfer *token; int fd; };
static void producer(struct mux_worker *worker, void *arg)
{
    struct message *m = arg;
    assert(mux_worker_join(worker) == -EDEADLK);
    int *local = mux_worker_local(&key, sizeof(int));
    assert(local && !*local);
    *local = 17;
    mux_worker_ready(worker);
#ifdef MUX_TEST_ERRNO
    native_errno_check((int)((uintptr_t)worker & INT_MAX));
#endif
    m->fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(m->fd >= 0);
    assert(!mux_socket_release(m->fd, &m->token));
    mux_worker_yield();
    assert(local == mux_worker_local(&key, sizeof(int)) && *local == 17);
}
static void early(struct mux_worker *worker, void *arg) { (void)worker; (void)arg; }
static uint64_t now_us(void)
{
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
#ifdef USE_LINUX
static void native_tcp(void)
{
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(listener >= 0 && !mux_bind(listener, (void *)&addr, sizeof(addr)));
    assert(!mux_listen(listener, 1));
    socklen_t len = sizeof(addr);
    assert(!mux_getsockname(listener, (void *)&addr, &len));
    int client = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0 && !mux_connect(client, (void *)&addr, sizeof(addr)));
    int server = mux_accept(listener, NULL, NULL);
    assert(server >= 0);
    assert(mux_write(client, "x", 1) == 1);
    struct pollfd fds[] = {{server, POLLIN, 0}, {server, POLLIN, 0}, {-1, POLLIN, 0}};
    assert(mux_poll(fds, 3, 100) == 2);
    assert(fds[0].revents == POLLIN && fds[1].revents == POLLIN && !fds[2].revents);
    fd_set rd; FD_ZERO(&rd); FD_SET(server, &rd);
    struct timeval tv = {0};
    assert(mux_select(server + 1, &rd, NULL, NULL, &tv) == 1);
    int ep = mux_epoll_create1(0);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = UINT64_C(0xfedcba9876543210)}, out;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, server, &ev));
    assert(mux_epoll_wait(ep, &out, 1, 100) == 1 && out.data.u64 == ev.data.u64);
    char byte;
    assert(mux_read(server, &byte, 1) == 1 && byte == 'x');
    uint64_t start = now_us();
    assert(!mux_poll(fds, 3, 4));
    assert(now_us() - start >= 3000);
    assert(!mux_shutdown(client, SHUT_WR));
    assert(mux_epoll_wait(ep, &out, 1, 100) == 1 && out.data.u64 == ev.data.u64);
    assert(!mux_read(server, &byte, 1)); /* TCP EOF remains readable. */
    assert(!mux_socket_process_error(server));
    /* A reset is an error of the connection: EPIPE, as the client had ended its stream before. */
    struct linger reset = {.l_onoff = 1};
    assert(!mux_setsockopt(client, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) && !mux_close(client));
    assert(mux_epoll_wait(ep, &out, 1, 100) == 1 && (out.events & EPOLLERR));
    assert(mux_socket_process_error(server) == -1 && mux_errno() == EPIPE);
    assert(!mux_close(ep));
    assert(!mux_close(server) && !mux_close(listener));
}
#endif
static int entry(int argc, char **argv)
{
    assert(argc == 2 && !strcmp(argv[1], "payload") && !argv[argc]);
    assert(mux_worker_active());
#ifdef MUX_TEST_ERRNO
    native_errno_check(EDOM);
#endif
    int *local = mux_worker_local(&key, sizeof(int));
    assert(local && !*local);
    *local = 9;
    assert(!mux_worker_local(&key, sizeof(int) + 1) && mux_errno() == EINVAL);
    struct mux_worker *children[4];
    struct message messages[4] = {0};
    for (unsigned i = 0; i < 4; ++i) {
        struct mux_worker_config config = {.index = i + 1, .cpu = -1, .arg = &messages[i]};
        assert(!mux_worker_spawn(&children[i], &config, producer));
    }
    for (unsigned i = 0; i < 4; ++i)
        assert(!mux_worker_join(children[i])); /* tokens outlive their source workers */
    for (unsigned i = 0; i < 4; ++i) {
#ifdef USE_LINUX
        assert(fcntl(messages[i].fd, F_GETFD) >= 0);
#endif
        if (i & 1) assert(!mux_socket_discard(messages[i].token));
        else {
            int fd = mux_socket_acquire(messages[i].token);
            assert(fd >= 0);
#ifdef USE_LINUX
            assert(fd == messages[i].fd);
#endif
            assert(!mux_close(fd));
        }
#ifdef USE_LINUX
        assert(fcntl(messages[i].fd, F_GETFD) == -1);
#endif
    }
    struct mux_worker_config config = {.cpu = -1};
    assert(!mux_worker_spawn(&children[0], &config, early));
    assert(mux_worker_join(children[0]) == -ECANCELED);
    assert(local == mux_worker_local(&key, sizeof(int)) && *local == 9);
    assert(!(mux_worker_capabilities() & MUX_WORKER_BUSY_POLL));
    uint64_t start = now_us();
    assert(!mux_poll(NULL, 0, 4));
    assert(now_us() - start >= 3000);
    for (int wait_ms = 4; wait_ms <= 30; wait_ms += 26) {
        struct timeval wait = {.tv_usec = wait_ms * 1000};
        start = now_us();
        assert(!mux_select(0, NULL, NULL, NULL, &wait));
        assert(now_us() - start >= (uint64_t)wait_ms * 1000);
    }
    int closed = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(closed >= 0 && !mux_close(closed));
    struct pollfd fd = {closed, POLLIN, 0};
    assert(mux_poll(&fd, 1, 0) == 1 && fd.revents == POLLNVAL);
    fd_set rd; FD_ZERO(&rd); FD_SET(fd.fd, &rd);
    struct timeval tv = {0};
    assert(mux_select(fd.fd + 1, &rd, NULL, NULL, &tv) == -1 && mux_errno() == EBADF);
    assert(mux_select(FD_SETSIZE + 1, NULL, NULL, NULL, &tv) == -1 && mux_errno() == EINVAL);
#ifdef USE_LINUX
    native_tcp();
#endif
    return 23;
}
int main(int argc, char **argv)
{
    assert(mux_worker_errno_location() == NULL);
    int *local = mux_worker_local(&key, sizeof(int)); /* native fallback */
    assert(local && !*local); *local = 11;
    assert(mux_worker_run(argc, argv, entry) == 23);
    assert(local == mux_worker_local(&key, sizeof(int)) && *local == 11);
    return 0;
}
