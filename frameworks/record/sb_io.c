/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Starts and finishes the recording with the adapter's worker, except on
 * Seastar, whose library does so around its reactor, and marks the calls an
 * application makes into the adapter: socket-mux, or libevent-mux with
 * SB_LIBEVENT_MUX. Link this object into the executable with
 * --wrap=<function> for every function wrapped below. The linker
 * redirects only undefined references, so a call between two functions of one
 * adapter source stays inside the application's call and gets no mark.
 * On mTCP, whose network thread shares the worker's CPU, and on F-Stack it also
 * runs the program that records who else has that CPU. */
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

#if defined(USE_MTCP) || defined(USE_FSTACK)
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

/* SB_RECORD, if set, is the path of stackbench-linux-record (launch/record/linux_record.c).
 * Without a port it writes only its stream T: when this thread didn't have CPU SB_SERVER.
 * It runs on CPU SB_READER and writes to SB_OUT. Any error ends the process. */
static pid_t recorder;

static __attribute__((cold, noreturn)) void recorder_fail(const char *what, const char *why)
{
    fprintf(stderr, "sb_io: recorder: %s: %s\n", what, why);
    if (recorder > 0) {
        kill(recorder, SIGKILL);
        waitpid(recorder, NULL, 0);
    }
    _exit(1); /* as in sb_marks.c */
}

static void recorder_start(void)
{
    char *program = getenv("SB_RECORD"), tid[16], line[8];
    if (!program) return;
    snprintf(tid, sizeof tid, "%d", gettid());
    char *args[] = {program, tid, getenv("SB_SERVER"), getenv("SB_READER"), getenv("SB_OUT"), NULL};

    /* It gets none of the stack's descriptors or blocked signals, and a process group of its own,
     * so that a signal to this one's doesn't end it early. */
    posix_spawn_file_actions_t files;
    posix_spawnattr_t attr;
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    int out[2], error;
    if (pipe2(out, O_CLOEXEC)) recorder_fail("pipe", strerror(errno));
    if ((error = posix_spawn_file_actions_init(&files)) || (error = posix_spawnattr_init(&attr))
        || (error = posix_spawn_file_actions_adddup2(&files, out[1], STDOUT_FILENO))
        || (error = posix_spawn_file_actions_addclosefrom_np(&files, STDERR_FILENO + 1))
        || (error = posix_spawnattr_setsigdefault(&attr, &all))
        || (error = posix_spawnattr_setsigmask(&attr, &none))
        || (error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF
                                                        | POSIX_SPAWN_SETSIGMASK))
        || (error = posix_spawn(&recorder, program, &files, &attr, args, environ))) {
        recorder = 0; /* unspecified after an error */
        recorder_fail(program, strerror(error));
    }
    posix_spawn_file_actions_destroy(&files);
    posix_spawnattr_destroy(&attr);
    close(out[1]);

    FILE *ready = fdopen(out[0], "r");
    if (!ready || !fgets(line, sizeof line, ready) || strcmp(line, "ready\n"))
        recorder_fail(program, "not ready");
    fclose(ready);
}

/* On the worker's thread: the recorder takes that thread's exit for the end. */
static void recorder_stop(void)
{
    if (!recorder) return;
    int status;
    if (waitpid(recorder, &status, WNOHANG)) {
        recorder = 0;
        recorder_fail("stop", "it had ended before");
    }
    if (kill(recorder, SIGTERM)) recorder_fail("SIGTERM", strerror(errno));
    /* It ends at the next interrupt on this CPU, which these wakeups bring. Waiting in waitpid might bring none. */
    for (int i = 0; i < 10000; i++) {
        usleep(1000);
        pid_t done = waitpid(recorder, &status, WNOHANG);
        if (!done) continue;
        recorder = 0;
        if (done < 0 || status) recorder_fail("stop", "its recording is invalid");
        return;
    }
    recorder_fail("stop", "still running after 10 s");
}
#else
static inline void recorder_start(void) {}
static inline void recorder_stop(void) {}
#endif

#ifndef USE_SEASTAR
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
    if (!error) {
        recorder_start();
        sb_marks_start();
    }
    return error;
}

int __wrap_stack_exec_backend_thread_fini(void)
{
    /* The application made its last call. Draining the stack and writing the marks are not its time. */
    recorder_stop();
    int error = __real_stack_exec_backend_thread_fini();
    if (!error) sb_marks_finish();
    return error;
}
#endif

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
WRAP_WRITE(send, (int fd, const void *buf, size_t len, int flags), buf, len, flags)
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
