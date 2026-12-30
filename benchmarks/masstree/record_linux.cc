// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
#include <latency_record.h>
#include <ntcp_mux_record.h>
#include <err.h>
#include <errno.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>
#include "kvio.hh"

// Reserve whole pages for MAP_FIXED. record.hh names the first member directly.
struct Marks {
    struct ntcp_mux_record page;
    uint64_t invalid_admission;
    alignas(4096) uint64_t s[65536], rounds[65536];
    struct X { uint64_t what, tsc, place, served, rounds, a, b, c; } x[4096];
} marks;
static_assert(offsetof(Marks, page.s_at) == 32 && offsetof(Marks, page.r_at) == 56
              && offsetof(Marks, page.x_at) == 64 && offsetof(Marks, page.requests) == 72);
static_assert(offsetof(Marks, page.wanted) == 128 && offsetof(Marks, invalid_admission) == 256);
static_assert(offsetof(Marks, s) == 4096 && offsetof(Marks, rounds) == 528384
              && offsetof(Marks, x) == 1052672 && sizeof(Marks) == 1314816);
asm(".globl ntcp_mux_record\n.set ntcp_mux_record, marks");
static auto& r = marks.page;
static pid_t child;
static uint64_t last_round;
static int recorder_status;
static char* record_program = getenv("SB_RECORD");
uint64_t record_enabled = record_program && *record_program;

// When off, branch straight to the original function, before any prologue.
#define WRAP(name, flag) asm(".text\n.globl __wrap_mux_" #name "\n__wrap_mux_" #name ":\n" \
    "cmpq $0, " #flag "(%rip)\nje __real_mux_" #name "\njmp record_" #name)
WRAP(listen, record_enabled);
WRAP(recv, ntcp_mux_record);
WRAP(epoll_wait, ntcp_mux_record);
extern "C" int __real_mux_listen(int, int);
extern "C" ssize_t __real_mux_recv(int, void*, size_t, int);
extern "C" int __real_mux_epoll_wait(int, epoll_event*, int, int);

extern "C" int record_listen(int fd, int backlog) {
    int mem = memfd_create("marks", 0), pipefd[2];
    if (mem < 0 || ftruncate(mem, sizeof(marks)) || pipe(pipefd)
        || mmap(&marks, sizeof(marks), PROT_READ | PROT_WRITE, MAP_FIXED | MAP_SHARED, mem, 0) == MAP_FAILED)
        err(1, "record: shared memory and pipe");
    r.s = marks.s;
    char tid[16], descriptor[] = "3";
    snprintf(tid, sizeof(tid), "%d", gettid());
    char* args[] = {record_program, tid, getenv("SB_SERVER"), getenv("SB_READER"), getenv("SB_OUT"),
                    getenv("SB_PORT"), descriptor, getenv("SB_INTERFACE"), getenv("SB_AFTER"),
                    getenv("SB_DELAY"), getenv("SB_WINDOW"), nullptr};
    posix_spawn_file_actions_t files;
    posix_spawnattr_t attr;
    sigset_t all, empty;
    sigfillset(&all);
    sigemptyset(&empty);
    int e;
    if ((e = posix_spawn_file_actions_init(&files)) || (e = posix_spawnattr_init(&attr))
        || (e = posix_spawn_file_actions_adddup2(&files, pipefd[1], 1))
        || (e = posix_spawn_file_actions_adddup2(&files, mem, 3))
        || (e = posix_spawn_file_actions_addclosefrom_np(&files, 4))
        || (e = posix_spawnattr_setsigdefault(&attr, &all)) || (e = posix_spawnattr_setsigmask(&attr, &empty))
        || (e = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        || (e = posix_spawn(&child, record_program, &files, &attr, args, environ)))
        errx(1, "%s: %s", record_program, strerror(e));
    recorder_status = 1;
    posix_spawn_file_actions_destroy(&files);
    posix_spawnattr_destroy(&attr);
    close(mem);
    close(pipefd[1]);
    FILE* ready = fdopen(pipefd[0], "r");
    char line[8];
    if (!ready || !fgets(line, sizeof(line), ready) || strcmp(line, "ready\n")) {
        ntcp_mux_record_finish();
        errx(1, "%s: not ready", record_program);
    }
    fclose(ready);
    __atomic_store_n(&r.wanted, 1, __ATOMIC_RELEASE); // record_window installs the freeing hook before the first round.
    return __real_mux_listen(fd, backlog);
}

static pid_t wait_recorder(int* status, int milliseconds) {
    for (;;) {
        pid_t done = waitpid(child, status, milliseconds < 0 ? 0 : WNOHANG);
        if (done < 0 && errno == EINTR)
            continue;
        if (done || !milliseconds)
            return done;
        usleep(1000);
        --milliseconds;
    }
}

int ntcp_mux_record_finish() {
    if (!child)
        return recorder_status;
    bool closed = r.requests && !r.on && !__atomic_load_n(&r.wanted, __ATOMIC_ACQUIRE);
    int status;
    pid_t done = wait_recorder(&status, closed ? 2000 : 0);
    if (!done) {
        kill(child, SIGTERM);
        if (!wait_recorder(&status, 1000)) {
            kill(child, SIGKILL);
            wait_recorder(&status, -1);
        }
        warnx("%s: stopped before the end", record_program);
    } else if (done < 0 || status || !closed || marks.invalid_admission)
        warnx("%s failed", record_program);
    else
        recorder_status = 0;
    child = 0;
    return recorder_status;
}

void ntcp_mux_record_switch(uint64_t) {
    uint64_t wanted = __atomic_load_n(&r.wanted, __ATOMIC_ACQUIRE);
    if (!wanted) {
        // SIGINT can arrive while the reader still needs /proc/<owner> for its
        // final snapshot. Reap before this thread exits, then report after join.
        struct KeepOwner { ~KeepOwner() { ntcp_mux_record_finish(); } };
        static thread_local KeepOwner owner;
    }
    __atomic_store_n(&r.on, wanted, __ATOMIC_RELEASE);
}
void ntcp_mux_record_row(int, uint64_t) {}

void ntcp_mux_record_rare(uint64_t what, uint64_t time, uint64_t a) {
    uint64_t at = r.x_at;
    bool closed = uint32_t(what) == SBL_KIND_CLOSED;
    marks.x[at % 4096] = {what, time, 0, r.s_at, r.r_at, closed ? 0 : a, 0, closed ? a : 0};
    __atomic_store_n(&r.x_at, at + 1, __ATOMIC_RELEASE);
}

void ntcp_mux_record_opened(int fd) {
    if (!r.on)
        return;
    sockaddr_in peer, local;
    socklen_t n = sizeof(peer);
    if (getpeername(fd, (sockaddr*)&peer, &n))
        err(1, "record: getpeername");
    if (getsockname(fd, (sockaddr*)&local, &n))
        err(1, "record: getsockname");
    uint64_t at = r.x_at, what = SBL_KIND_OPENED | uint64_t(fd) << 32 | uint64_t(peer.sin_port) << 48;
    marks.x[at % 4096] = {what, __rdtsc(), 0, r.s_at, r.r_at,
                          peer.sin_addr.s_addr | uint64_t(local.sin_addr.s_addr) << 32, local.sin_port, SBL_LINUX_VERSION};
    __atomic_store_n(&r.x_at, at + 1, __ATOMIC_RELEASE);
}

void ntcp_mux_record_closed(int fd, uint64_t served) {
    if (r.on) {
        r.read_clock = 0;
        ntcp_mux_record_rare(SBL_KIND_CLOSED | uint64_t(fd) << 32, __rdtsc(), served);
    }
}

extern "C" ssize_t record_recv(int fd, void* buf, size_t size, int flags) {
    if (!r.read_clock)
        r.read_clock = __rdtsc();
    return __real_mux_recv(fd, buf, size, flags);
}

static inline void record_round(uint64_t now, uint64_t bits) {
    if (__builtin_expect((now - last_round) >> 31, 0))
        ntcp_mux_record_rare(SBL_KIND_TIME, now, 0);
    last_round = now;
    uint64_t at = r.r_at;
    marks.rounds[at % 65536] = uint32_t(now) | bits;
    __atomic_store_n(&r.r_at, at + 1, __ATOMIC_RELEASE);
}

// Fail the recording, preserving the socket's own error handling and shutdown.
__attribute__((cold)) void kvout::record_failed(const char* why) const {
    if (r.on && !marks.invalid_admission) {
        __atomic_store_n(&marks.invalid_admission, 1, __ATOMIC_RELEASE);
        warnx("record: fd %d: %s", fd, why);
    }
}

static constexpr unsigned max_replies = (1U << 15) - 1;

void kvout::record_open() {
    if (!r.on)
        return;
    if (unsigned(fd) >= 1U << 14)
        return record_failed("fd does not fit a send mark");
    // One allocation per recorded connection. Only touch the entries in use.
    reply_ends = static_cast<unsigned*>(malloc(max_replies * sizeof(*reply_ends)));
    if (!reply_ends)
        record_failed("cannot allocate reply ends");
}

void kvout::record_reply() {
    if (!r.on)
        return;
    if (!serializing || !n || (nreplies && reply_ends[nreplies - 1] >= n))
        return record_failed("invalid reply end");
    if (nreplies == max_replies || n > UINT64_MAX - admitted)
        return record_failed("reply count or offset overflow");
    reply_ends[nreplies++] = n;
    serializing = false;
}

// Called at each positive mux_send return, including short sends and growth.
// A growth flush cannot complete the reply still being serialized.
void kvout::record_send(uint64_t now, size_t sent, size_t count) {
    if (!r.on)
        return;
    if (sent >= n || count > n - sent || count > UINT64_MAX - admitted)
        return record_failed("invalid admitted prefix");
    if (!serializing && (!nreplies || reply_ends[nreplies - 1] != n))
        return record_failed("send without reply end");
    admitted += count;
    const unsigned before = first_reply;
    const bool partial = sent + count < n;
    if (partial) {
        while (first_reply < nreplies && reply_ends[first_reply] <= sent + count)
            ++first_reply;
    } else
        first_reply = nreplies;
    const unsigned completed = first_reply - before;
    if (!partial)
        first_reply = nreplies = 0;
    record_round(now, SBL_PUT(SBL_R_SEND_FD, fd) | SBL_PUT(SBL_R_SEND_COUNT, completed)
                 | SBL_PUT(SBL_R_SEND_MORE, partial || serializing)
                 | SBL_PUT(SBL_R_SEND, 1) | SBL_PUT(SBL_R_ADMISSION, 1));
}

void kvout::record_close() {
    if (r.on && reply_ends && (failed || n || nreplies || serializing))
        record_failed("unresolved reply at close");
    free(reply_ends);
}

extern "C" int record_epoll_wait(int fd, epoll_event* events, int max, int timeout) {
    r.read_clock = 0;
    uint64_t now = __rdtsc();
    int n = __real_mux_epoll_wait(fd, events, max, timeout);
    record_round(now, uint64_t(n < 0 ? 0 : n) << 48);
    return n;
}
