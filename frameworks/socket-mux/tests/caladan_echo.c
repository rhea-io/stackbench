/* Operator-run native green-worker probe, not a benchmark or host setup tool.
 * One sequential echo connection per worker; distinct listener ports. */
#include "socket_mux.h"
#include <runtime/thread.h>
#include <runtime/sync.h>
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static unsigned int base_port, workers;
static waitgroup_t done;
static void native_fatal(const char *what) { perror(what); exit(EXIT_FAILURE); }
static void error_fatal(const char *what, int error)
{ fprintf(stderr, "%s: error %d\n", what, error); exit(EXIT_FAILURE); }
static void fatal(const char *what) { error_fatal(what, mux_errno()); }
static void close_socket(int fd) { if (mux_close(fd)) fatal("mux_close"); }
static void wait_ready(int ep, int fd, unsigned int mask)
{
    struct epoll_event ev = {.events = mask, .data.fd = fd};
    if (mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev)) fatal("epoll add");
    if (mux_epoll_wait(ep, &ev, 1, -1) < 0) fatal("epoll wait");
    if (mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL)) fatal("epoll del");
}
static void echo_worker(void *arg)
{
    unsigned int index = (unsigned int)(uintptr_t)arg;
    struct caladan_thread_initializer ti = {index};
    int ret = mux_thread_init(&ti);
    if (ret) error_fatal("mux_thread_init", -ret);
    int ep = mux_epoll_create1(0);
    if (ep < 0) fatal("mux_epoll_create1");
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) fatal("mux_socket");
    struct sockaddr_in addr = {.sin_family = AF_INET,
        .sin_port = htons(base_port + index), .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (mux_bind(listener, (void *)&addr, sizeof(addr)) || mux_listen(listener, 16))
        fatal("listen");
    printf("worker %u listening on port %u\n", index, base_port + index);
    fflush(stdout);
    for (;;) {
        wait_ready(ep, listener, EPOLLIN);
        int fd = mux_accept(listener, NULL, NULL);
        if (fd < 0) {
            if (mux_errno() == EAGAIN) continue;
            fatal("mux_accept");
        }
        char buffer[4096];
        for (;;) {
            wait_ready(ep, fd, EPOLLIN);
            ssize_t n = mux_read(fd, buffer, sizeof(buffer));
            if (!n) break;
            if (n < 0) {
                if (mux_errno() == EAGAIN) continue;
                if (mux_errno() == ECONNRESET) break;
                fatal("mux_read");
            }
            ssize_t off = 0;
            while (off < n) {
                wait_ready(ep, fd, EPOLLOUT);
                ssize_t sent = mux_write(fd, buffer + off, n - off);
                if (sent < 0) {
                    if (mux_errno() == EAGAIN) continue;
                    fatal("mux_write");
                }
                off += sent;
            }
        }
        close_socket(fd);
    }
    if (mux_caladan_worker_fini()) fatal("worker fini");
    waitgroup_done(&done);
}
static void runtime_main(void *arg)
{
    (void)arg;
    waitgroup_init(&done);
    waitgroup_add(&done, workers);
    for (unsigned int i = 0; i < workers; i++) {
        int ret = thread_spawn(echo_worker, (void *)(uintptr_t)i);
        if (ret) error_fatal("thread_spawn", -ret);
    }
    waitgroup_wait(&done); /* Native main must remain alive while workers run. */
}
static unsigned int number(const char *text, unsigned int max)
{
    char *end;
    errno = 0;
    unsigned long n = strtoul(text, &end, 10);
    if (errno || end == text || *end || !n || n > max) {
        fprintf(stderr, "invalid positive integer: %s\n", text);
        exit(EXIT_FAILURE);
    }
    return (unsigned int)n;
}
int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s CONFIG WORKERS BASE_PORT\n", argv[0]);
        return EXIT_FAILURE;
    }
    workers = number(argv[2], 65535);
    base_port = number(argv[3], 65535);
    if (workers > 65536 - base_port) return EXIT_FAILURE;
    char *args[] = {"--config", argv[1]};
    struct mux_initializer init = {.program = argv[0], .argc = 2, .argv = args};
    if (mux_init(&init)) native_fatal("mux_init");
    /* Main is the chosen runtime bootstrap; no adapter-created sidecar. The
     * logical worker count is independent of the runtime kthread allocation. */
    if (mux_caladan_run(runtime_main, NULL)) native_fatal("mux_caladan_run");
    return EXIT_FAILURE;
}
