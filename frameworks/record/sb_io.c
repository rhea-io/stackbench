/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Starts and finishes the recording with the adapter's worker, and marks the
 * calls an application makes into the adapter: socket-mux, or libevent-mux with
 * SB_LIBEVENT_MUX. Link this object into the executable with
 * --wrap=<function> for every function wrapped below. The linker
 * redirects only undefined references, so a call between two functions of one
 * adapter source stays inside the application's call and gets no mark. */
#define _GNU_SOURCE
#ifdef SB_LIBEVENT_MUX
#include "libevent_mux.h"
#define MUX(name) lem_##name
#define REAL(name) __real_lem_##name
#define WRAP(name) __wrap_lem_##name
#else
#include "socket_mux.h"
#define MUX(name) mux_##name
#define REAL(name) __real_mux_##name
#define WRAP(name) __wrap_mux_##name
#endif
#include "sb_marks.h"
#include "stack_exec_backend.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The executor calls these on the worker's thread, around the application's
 * callback. EAL is up before init, and the stack can still receive during fini.
 * A failed call returns unchanged, errno included, and starts or writes nothing. */
extern __typeof__(stack_exec_backend_thread_init)
    __real_stack_exec_backend_thread_init, __wrap_stack_exec_backend_thread_init;
extern __typeof__(stack_exec_backend_thread_fini)
    __real_stack_exec_backend_thread_fini, __wrap_stack_exec_backend_thread_fini;

int __wrap_stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    int error = __real_stack_exec_backend_thread_init(config);
    if (!error) sb_marks_start();
    return error;
}

int __wrap_stack_exec_backend_thread_fini(void)
{
    int error = __real_stack_exec_backend_thread_fini();
    if (!error) sb_marks_finish();
    return error;
}

/* Both have the adapter header's own type: a changed prototype fails to compile. */
#define DECLARE(name) extern __typeof__(MUX(name)) REAL(name), WRAP(name)

/* A read is stamped once its bytes are taken, a write as it starts. A peek
 * consumes nothing and gets no mark. A failed call's errno is untouched. */
#define WRAP_READ(name, peek, parameters, ...)                                \
    DECLARE(name);                                                            \
    ssize_t WRAP(name) parameters                                             \
    {                                                                         \
        ssize_t count = REAL(name)(fd, __VA_ARGS__);                          \
        if (count > 0 && !(peek) && sb_marks_cursor)                          \
            sb_marks_append(__builtin_ia32_rdtsc(), 1, fd, (size_t)count);    \
        return count;                                                         \
    }
#define WRAP_WRITE(name, parameters, ...)                                     \
    DECLARE(name);                                                            \
    ssize_t WRAP(name) parameters                                             \
    {                                                                         \
        uint64_t start = sb_marks_begin();                                    \
        ssize_t count = REAL(name)(fd, __VA_ARGS__);                          \
        if (start && count > 0) sb_marks_append(start, 2, fd, (size_t)count); \
        return count;                                                         \
    }

WRAP_READ(read, 0, (int fd, void *buf, size_t len), buf, len)
WRAP_WRITE(sendmsg, (int fd, const struct msghdr *msg, int flags), msg, flags)
#ifdef SB_LIBEVENT_MUX
WRAP_WRITE(write, (int fd, const void *buf, size_t len), buf, len)
#else
WRAP_READ(recv, flags & MSG_PEEK, (int fd, void *buf, size_t len, int flags), buf, len, flags)
WRAP_READ(readv, 0, (int fd, const struct iovec *iov, int iovcnt), iov, iovcnt)
WRAP_WRITE(send, (int fd, const void *buf, size_t len, int flags), buf, len, flags)
WRAP_WRITE(writev, (int fd, const struct iovec *iov, int iovcnt), iov, iovcnt)
#endif

DECLARE(accept);
int WRAP(accept)(int listener, struct sockaddr *addr, socklen_t *addrlen)
{
    if (!sb_marks_cursor) return REAL(accept)(listener, addr, addrlen);

    /* The peer comes from the accept itself, wanted by the caller or not: asking
     * for it afterwards can fail on a connection that is reset meanwhile. */
    struct sockaddr_in peer = {0};
    socklen_t peer_len = sizeof(peer);
    int fd = REAL(accept)(listener, (struct sockaddr *)&peer, &peer_len);
    if (fd < 0) return fd;
    int error = errno;
    if (peer_len != sizeof(peer) || peer.sin_family != AF_INET) {
        fprintf(stderr, "sb_io: accepted fd %d has no IPv4 peer: length %u, family %d\n", fd,
                (unsigned)peer_len, peer.sin_family);
        abort();
    }
    sb_marks_accept(fd, &peer);
    if (addr && addrlen) {
        memcpy(addr, &peer, *addrlen < peer_len ? *addrlen : peer_len);
        *addrlen = peer_len;
    }
    errno = error;
    return fd;
}
