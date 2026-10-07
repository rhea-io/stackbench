#include "socket_mux.h"
#include "owned_fd.h"

#include <stdio.h>
#include <stdlib.h>


int backend_argc = 0;
char** backend_argv = NULL;
int mux_backend = MUX_BACKEND_NONE;

int construct_argv(struct mux_initializer* initializer) {
    if (backend_argv != NULL) {
        perror("backend argv has been initialized\n");
        return -1;
    }

    backend_argc = initializer->argc + 1;
    backend_argv = calloc(backend_argc, sizeof(char*));

    backend_argv[0] = initializer->program;
    for (int i = 1; i < backend_argc; i++) {
        backend_argv[i] = initializer->argv[i - 1];
    }

    printf("try to parse %d arguments\n", backend_argc);
    for (int i = 0; i < backend_argc; i++) {
        printf("argv[%d] = %s\n", i, backend_argv[i]);
    }

    return 0;
}

void pin_control_thread() {
    cpu_set_t mask;
	CPU_ZERO(&mask);
	CPU_SET(0, &mask);
	int ret = sched_setaffinity(0, sizeof(mask), &mask);
    if (ret == -1) {
        perror("sched_setaffinity");
        exit(-1);
    }
}

#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if defined(USE_CALADAN)
#include <runtime/thread.h>
extern int mux_caladan_error(int error);
static int api_error(int error) { return mux_caladan_error(error); }
static int critical_enter(void)
{
    int green = mux_caladan_in_runtime();
    if (green) preempt_disable();
    return green;
}
static void critical_exit(int green) { if (green) preempt_enable(); }
#else
static int api_error(int error) { errno = error; return -1; }
#endif

#if defined(USE_LINUX) || defined(USE_LYCO) || defined(USE_EPOLL_URING)
#define MUX_NATIVE_FDS 1
#endif
#if !defined(USE_CALADAN)
int mux_fd_kind(int fd)
{
    (void)fd;
#ifdef MUX_NATIVE_FDS
    return 0;
#elif defined(USE_IX) || defined(USE_MTCP)
    return mux_owned_kind(fd);
#else
    return -ENOTSUP;
#endif
}
int mux_epoll_ctl_native(int epfd, int op, int fd, EPOLL_EVENT_TYPE *event)
{
#ifdef MUX_NATIVE_FDS
    return epoll_ctl(epfd, op, fd, event);
#elif defined(USE_IX) || defined(USE_MTCP)
    return mux_owned_epoll_ctl_native(epfd, op, fd, event);
#else
    (void)epfd; (void)op; (void)fd; (void)event;
    return api_error(ENOTSUP);
#endif
}
struct mux_socket_transfer { int fd; };
int mux_socket_release(int fd, struct mux_socket_transfer **out)
{
    if (!out) return api_error(EFAULT);
    *out = NULL;
#ifdef MUX_NATIVE_FDS
    if (fcntl(fd, F_GETFD) < 0) return -1;
    struct mux_socket_transfer *t = malloc(sizeof(*t));
    if (!t) return -1;
    t->fd = fd;
    *out = t;
    return 0;
#else
    (void)fd;
    return api_error(ENOTSUP);
#endif
}
int mux_socket_acquire(struct mux_socket_transfer *token)
{
#ifdef MUX_NATIVE_FDS
    if (!token) return api_error(EINVAL);
    int fd = token->fd;
    free(token);
    return fd;
#else
    (void)token;
    return api_error(ENOTSUP);
#endif
}
int mux_socket_discard(struct mux_socket_transfer *token)
{
    int fd = mux_socket_acquire(token);
    return fd < 0 ? -1 : mux_close(fd);
}
#endif

#if defined(USE_CALADAN)
static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
#endif
int mux_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
#ifdef MUX_NATIVE_FDS
    return poll(fds, nfds, timeout);
#elif defined(USE_CALADAN)
    if (nfds && !fds) return api_error(EFAULT);
    if (nfds > INT_MAX / sizeof(struct epoll_event)) return api_error(EINVAL);
    if (timeout < 0) timeout = -1;
    uint64_t start = monotonic_ns();
    int ready = 0;
    for (nfds_t i = 0; i < nfds; ++i) {
        fds[i].revents = 0;
        if (fds[i].fd < 0) continue;
        int kind = mux_fd_kind(fds[i].fd);
        if (kind == 2) return api_error(EOPNOTSUPP);
        int guard = critical_enter();
        int invalid = kind < 0 || (kind == 0 && fcntl(fds[i].fd, F_GETFD) < 0);
        critical_exit(guard);
        if (invalid) { fds[i].revents = POLLNVAL; ++ready; continue; }
        if (fds[i].events & ~(POLLIN | POLLOUT | POLLRDHUP | POLLERR | POLLHUP | POLLNVAL))
            return api_error(EOPNOTSUPP);
    }
    int ep = mux_epoll_create1(0);
    if (ep < 0) return -1;
    int guard = critical_enter();
    struct epoll_event *events = calloc(nfds ? nfds : 1, sizeof(*events));
    critical_exit(guard);
    int error = events ? 0 : ENOMEM;
    /* ponytail: O(n²) duplicate coalescing; index fds if large poll sets matter. */
    for (nfds_t i = 0; !error && i < nfds; ++i) {
        if (fds[i].fd < 0 || fds[i].revents) continue;
        nfds_t j;
        for (j = 0; j < i; ++j) if (fds[j].fd == fds[i].fd) break;
        if (j != i) continue;
        struct epoll_event ev = {.data.fd = fds[i].fd};
        for (j = i; j < nfds; ++j)
            if (fds[j].fd == fds[i].fd)
                ev.events |= fds[j].events & (POLLIN | POLLOUT | POLLRDHUP);
        int ret = mux_fd_kind(fds[i].fd) == 0 ?
            mux_epoll_ctl_native(ep, EPOLL_CTL_ADD, fds[i].fd, &ev) :
            mux_epoll_ctl(ep, EPOLL_CTL_ADD, fds[i].fd, &ev);
        if (ret) error = mux_errno();
    }
    if (!error) {
        int remaining = timeout;
        if (timeout > 0) {
            uint64_t elapsed = monotonic_ns() - start;
            uint64_t budget = (uint64_t)timeout * 1000000;
            remaining = elapsed >= budget ? 0 : (int)((budget - elapsed + 999999) / 1000000);
        }
        int n = mux_epoll_wait(ep, events, nfds ? (int)nfds : 1, ready ? 0 : remaining);
        if (n < 0) error = mux_errno();
        else for (nfds_t i = 0; i < nfds; ++i) {
            if (fds[i].revents || fds[i].fd < 0) continue;
            for (int j = 0; j < n; ++j)
                if (events[j].data.fd == fds[i].fd)
                    fds[i].revents |= events[j].events & (fds[i].events | POLLERR | POLLHUP);
            ready += !!fds[i].revents;
        }
    }
    mux_close(ep);
    guard = critical_enter();
    free(events);
    critical_exit(guard);
    return error ? api_error(error) : ready;
#else
    (void)fds; (void)nfds; (void)timeout;
    return api_error(ENOTSUP);
#endif
}
int mux_select(int nfds, fd_set *readfds, fd_set *writefds,
               fd_set *exceptfds, struct timeval *timeout)
{
    if (nfds < 0 || nfds > FD_SETSIZE) return api_error(EINVAL);
    if (timeout && (timeout->tv_sec < 0 || timeout->tv_usec < 0 || timeout->tv_usec >= 1000000))
        return api_error(EINVAL);
#ifdef MUX_NATIVE_FDS
    return select(nfds, readfds, writefds, exceptfds, timeout);
#else
    struct pollfd fds[FD_SETSIZE];
    nfds_t count = 0;
    for (int fd = 0; fd < nfds; ++fd) {
        if (exceptfds && FD_ISSET(fd, exceptfds)) return api_error(EOPNOTSUPP);
        short events = 0;
        if (readfds && FD_ISSET(fd, readfds)) events |= POLLIN;
        if (writefds && FD_ISSET(fd, writefds)) events |= POLLOUT;
        if (events) fds[count++] = (struct pollfd){.fd = fd, .events = events};
    }
    int ms = -1;
    if (timeout) {
        if (timeout->tv_sec > INT_MAX / 1000) return api_error(EOVERFLOW);
        uint64_t value = (uint64_t)timeout->tv_sec * 1000 + (timeout->tv_usec + 999) / 1000;
        if (value > INT_MAX) return api_error(EOVERFLOW);
        ms = value;
    }
#if defined(USE_CALADAN)
    uint64_t deadline = timeout ? monotonic_ns() +
        (uint64_t)timeout->tv_sec * 1000000000 + timeout->tv_usec * 1000 : 0;
#endif
    /* fds[].events retains the original interests when poll reports only HUP. */
    for (;;) {
#if defined(USE_CALADAN)
        if (timeout) {
            uint64_t now = monotonic_ns();
            ms = now >= deadline ? 0 : (int)((deadline - now + 999999) / 1000000);
        }
#endif
        int ret = mux_poll(fds, count, ms);
        if (ret < 0) return -1;
        for (nfds_t i = 0; i < count; ++i)
            if (fds[i].revents & POLLNVAL) return api_error(EBADF);
        if (readfds) FD_ZERO(readfds);
        if (writefds) FD_ZERO(writefds);
        if (exceptfds) FD_ZERO(exceptfds);
        ret = 0;
        for (nfds_t i = 0; i < count; ++i) {
            if ((fds[i].events & POLLIN) && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                FD_SET(fds[i].fd, readfds); ++ret;
            }
            if ((fds[i].events & POLLOUT) && (fds[i].revents & (POLLOUT | POLLERR))) {
                FD_SET(fds[i].fd, writefds); ++ret;
            }
        }
#if defined(USE_CALADAN)
        if (ret || (timeout && monotonic_ns() >= deadline)) return ret;
        /* An unconditional HUP need not be select-visible (write-only interest).
         * Park on the timer rather than spin on the persistently ready fd.
         * The remaining budget rounds up to at least one millisecond here. */
        if (mux_poll(NULL, 0, 1) < 0) return -1;
#else
        return ret;
#endif
    }
#endif
}
