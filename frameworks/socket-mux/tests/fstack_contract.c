#ifdef FSTACK_SIMULATED_EVENTS
/* SIMULATED readiness conversion, not native transport, DPDK or F-Stack
 * evidence. Compiles the real adapter source with its native init, run, ctl
 * and wait hooks renamed to local doubles; EAL and devices are never touched.
 * Crafted kevents mirror filt_soread/filt_sowrite: EV_EOF marks only the
 * event's own direction and fflags carries so_error (FreeBSD errno values). */
#define ff_init_single simulated_init_single
#define ff_getsockopt_freebsd simulated_getsockopt_freebsd
#define ff_sysctl simulated_sysctl
#define ff_fcntl simulated_fcntl
#define ff_run_once simulated_run_once
#define ff_stop_run simulated_stop_run
#define ff_run_fini simulated_run_fini
#define dpdk_argc simulated_argc
#define ff_epoll_ctl simulated_epoll_ctl
#define ff_kevent_do_each simulated_kevent_do_each
#define ff_send simulated_send
#define ff_write simulated_write
#define ff_writev simulated_writev
#define ff_sendto simulated_sendto
#define ff_sendmsg simulated_sendmsg
#define pcurthread simulated_curthread
#include "../src/fstack.c"
#include <assert.h>
#include <stdio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
#define UDATA UINT64_C(0xfedcba9876543210)
#define KEV(f, fl, ff, d, u) {.ident = FD, .filter = (f), .flags = (fl), .fflags = (ff), \
                              .data = (d), .udata = (void *)(uintptr_t)(u)}
enum { BSD_EBADF = 9, BSD_ECONNRESET = 54, BSD_ETIMEDOUT = 60, BSD_ECONNREFUSED = 61, EP = 7, FD = 9 };
int mux_backend;
__thread struct thread *simulated_curthread;
static char thread_marker;
int simulated_argc = 4;
static int stopped, finalized, status;
void simulated_stop_run(void) { assert(!stopped++); }
int simulated_run_fini(void)
{
    assert(stopped && !simulated_argc && !finalized++);
    return status;
}
static int runs, waits, ctls, native_op, native_null, crafted_count;
static struct epoll_event native_event;
static struct kevent *crafted;
/* One connection's so_snd of SNDBUF bytes. Only a native run drains it to the
 * wire (transmitted and acknowledged), unless the peer's window is closed. */
enum { SNDBUF = 8 };
static char so_snd[SNDBUF], wire[64];
static size_t queued, sent;
static int window_closed, run_error;

int simulated_init_single(int argc, char *const argv[])
{
    assert(argc == 4 && !argv[argc]);
    assert(!strcmp(argv[0], "simulated") && !strcmp(argv[1], "--conf=fstack.ini"));
    assert(!strcmp(argv[2], "--proc-id=0") && !strcmp(argv[3], "--proc-type=primary"));
    return 0;
}
/* FreeBSD's handler finds a setting's number by name, and its value by number. */
static int persmin = 230;
int simulated_sysctl(const int *name, unsigned count, void *old, size_t *len, const void *new, size_t newlen)
{
    if (count == 2 && !name[0] && name[1] == 3) {
        int stream = newlen == 29 && !memcmp(new, "net.inet.tcp.soreceive_stream", newlen);
        assert(stream || (newlen == 20 && !memcmp(new, "net.inet.tcp.persmin", newlen)));
        assert(*len >= 4 * sizeof(int));
        memcpy(old, (int[]){4, 2, 6, 1000 + stream}, *len = 4 * sizeof(int));
        return 0;
    }
    assert(count == 4 && (name[3] == 1000 || name[3] == 1001) && !new && !newlen && *len == sizeof(int));
    memcpy(old, name[3] == 1000 ? &persmin : &(int){0}, sizeof(int));
    return 0;
}
static int pending, reads;
int simulated_getsockopt_freebsd(int fd, int level, int opt, void *value, socklen_t *len)
{
    assert(level == 0xffff && opt == 0x1007 && *len == sizeof(int));
    ++reads;
    if (fd != FD) return fail(EBADF);
    memcpy(value, &pending, sizeof(pending));
    pending = 0;
    return 0;
}
int simulated_fcntl(int fd, int cmd, ...)
{
    if (fd != FD) return fail(EBADF);
    assert(cmd == F_GETFL || cmd == F_SETFL || cmd == F_SETFD);
    return O_RDWR;
}
int simulated_run_once(void)
{
    ++runs;
    if (run_error) return run_error;
    if (window_closed) return 0;
    assert(sent + queued <= sizeof(wire));
    memcpy(wire + sent, so_snd, queued);
    sent += queued; queued = 0;
    return 0;
}
/* A nonblocking stream send takes what fits in so_snd, or fails with EAGAIN
 * when it is full (sosend_generic). */
static ssize_t enqueue(int fd, const struct iovec *iov, int count)
{
    assert(fd == FD);
    if (queued == SNDBUF) { errno = EAGAIN; return -1; }
    size_t done = 0;
    for (int i = 0; i < count && queued < SNDBUF; ++i) {
        size_t n = iov[i].iov_len < SNDBUF - queued ? iov[i].iov_len : SNDBUF - queued;
        memcpy(so_snd + queued, iov[i].iov_base, n);
        queued += n; done += n;
    }
    return done;
}
ssize_t simulated_send(int s, const void *buf, size_t len, int flags)
{ (void)flags; struct iovec v = {(void *)buf, len}; return enqueue(s, &v, 1); }
ssize_t simulated_write(int fd, const void *buf, size_t nbytes)
{ struct iovec v = {(void *)buf, nbytes}; return enqueue(fd, &v, 1); }
ssize_t simulated_writev(int fd, const struct iovec *iov, int iovcnt) { return enqueue(fd, iov, iovcnt); }
ssize_t simulated_sendto(int s, const void *buf, size_t len, int flags,
                         const struct linux_sockaddr *to, socklen_t tolen)
{ assert(!to && !tolen); return simulated_send(s, buf, len, flags); }
ssize_t simulated_sendmsg(int s, const struct msghdr *msg, int flags)
{ (void)flags; return enqueue(s, msg->msg_iov, (int)msg->msg_iovlen); }
int simulated_epoll_ctl(int ep, int op, int fd, struct epoll_event *event)
{
    assert(ep == EP && fd == FD);
    ++ctls; native_op = op; native_null = !event;
    if (event) native_event = *event;
    return 0;
}
int simulated_kevent_do_each(int kq, const struct kevent *changes, int nchanges, void *list,
                             int count, const struct timespec *timeout,
                             void (*each)(void **, struct kevent *))
{
    assert(kq == EP && !changes && !nchanges && !timeout && each == kevent_to_epoll);
    assert(crafted_count <= count);
    ++waits;
    for (int i = 0; i < crafted_count; ++i) each(&list, &crafted[i]);
    return crafted_count;
}

static const struct { const char *name; struct kevent kev; uint32_t expected; } cases[] = {
    {"readable data", KEV(EVFILT_READ, 0, 0, 3, UDATA), EPOLLIN},
    {"writable", KEV(EVFILT_WRITE, 0, 0, 4096, 0), EPOLLOUT},
    {"peer FIN, no unread data", KEV(EVFILT_READ, EV_EOF, 0, 0, 0), EPOLLIN | EPOLLRDHUP},
    {"peer FIN with unread data", KEV(EVFILT_READ, EV_EOF, 0, 5, UDATA), EPOLLIN | EPOLLRDHUP},
    {"peer FIN, EPOLLET registration", KEV(EVFILT_READ, EV_EOF | EV_CLEAR, 0, 0, UDATA),
     EPOLLIN | EPOLLRDHUP},
    {"local SHUT_WR", KEV(EVFILT_WRITE, EV_EOF, 0, 4096, UDATA), EPOLLOUT},
    /* Both entries of one descriptor in one wait: never merged. */
    {"graceful full close, read", KEV(EVFILT_READ, EV_EOF, 0, 0, UDATA), EPOLLIN | EPOLLRDHUP},
    {"graceful full close, write", KEV(EVFILT_WRITE, EV_EOF, 0, 4096, UDATA), EPOLLOUT},
    {"refused connect, read", KEV(EVFILT_READ, EV_EOF, BSD_ECONNREFUSED, 0, UDATA),
     EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP},
    {"refused connect, write", KEV(EVFILT_WRITE, EV_EOF, BSD_ECONNREFUSED, 0, UDATA),
     EPOLLOUT | EPOLLERR | EPOLLHUP},
    {"reset with unread data, read", KEV(EVFILT_READ, EV_EOF, BSD_ECONNRESET, 2, 0),
     EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP},
    {"reset, write", KEV(EVFILT_WRITE, EV_EOF, BSD_ECONNRESET, 4096, 0),
     EPOLLOUT | EPOLLERR | EPOLLHUP},
    {"connect timeout, EPOLLONESHOT write", KEV(EVFILT_WRITE, EV_EOF | EV_ONESHOT, BSD_ETIMEDOUT, 0, UDATA),
     EPOLLOUT | EPOLLERR | EPOLLHUP},
    {"EV_ERROR", KEV(EVFILT_READ, EV_ERROR, 0, BSD_EBADF, UDATA), EPOLLERR},
};

static void check_ctl(void)
{
    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP, .data.u64 = 0};
    assert(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev) == 0);
    assert(native_op == EPOLL_CTL_ADD && !native_null);
    assert(native_event.events == EPOLLIN && native_event.data.u64 == 0);
    assert(ev.events == (EPOLLIN | EPOLLRDHUP)); /* caller's event untouched */
    ev = (struct epoll_event){.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLERR | EPOLLHUP |
                                        EPOLLET | EPOLLONESHOT, .data.u64 = UDATA};
    assert(mux_epoll_ctl(EP, EPOLL_CTL_MOD, FD, &ev) == 0 && native_op == EPOLL_CTL_MOD);
    assert(native_event.events == (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLET | EPOLLONESHOT));
    assert(native_event.data.u64 == UDATA);
    /* Only the read filter (EPOLLIN) sees a peer FIN, so EPOLLRDHUP without
     * EPOLLIN could never fire: refused before any native call. */
    static const uint32_t rdhup_without_in[] = {
        EPOLLRDHUP, EPOLLRDHUP | EPOLLOUT, EPOLLRDHUP | EPOLLERR | EPOLLHUP,
        EPOLLRDHUP | EPOLLET, EPOLLRDHUP | EPOLLOUT | EPOLLONESHOT};
    int refused = ctls;
    for (size_t i = 0; i < sizeof(rdhup_without_in) / sizeof(rdhup_without_in[0]); ++i) {
        ev.events = rdhup_without_in[i];
        ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), EOPNOTSUPP);
        ERROR(mux_epoll_ctl(EP, EPOLL_CTL_MOD, FD, &ev), EOPNOTSUPP);
    }
    assert(ctls == refused);
    /* Interest without EPOLLRDHUP is forwarded unchanged, including none. */
    ev.events = EPOLLOUT;
    assert(mux_epoll_ctl(EP, EPOLL_CTL_MOD, FD, &ev) == 0 && native_event.events == EPOLLOUT);
    ev.events = 0;
    assert(mux_epoll_ctl(EP, EPOLL_CTL_MOD, FD, &ev) == 0 && native_event.events == 0);
    ev.events = EPOLLRDHUP; /* DEL ignores the event, as natively */
    assert(mux_epoll_ctl(EP, EPOLL_CTL_DEL, FD, &ev) == 0 && native_op == EPOLL_CTL_DEL && native_null);
    ev.events = EPOLLIN | EPOLLRDHUP;
    assert(mux_epoll_ctl(EP, EPOLL_CTL_DEL, FD, &ev) == 0 && native_op == EPOLL_CTL_DEL && native_null);
    assert(mux_epoll_ctl(EP, EPOLL_CTL_DEL, FD, NULL) == 0 && native_null);
    int calls = ctls;
    ev.events = EPOLLIN | EPOLLPRI; ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), EOPNOTSUPP);
    ev.events = EPOLLIN | EPOLLEXCLUSIVE; ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), EOPNOTSUPP);
    ev.events = EPOLLIN | EPOLLWAKEUP; ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), EOPNOTSUPP);
    ev.events = EPOLLIN | EPOLLRDHUP; ERROR(mux_epoll_ctl(EP, -1, FD, &ev), EINVAL);
    ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, NULL), EFAULT);
    ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, -1, &ev), EBADF);
    assert(ctls == calls);
}

static void check_wait(void)
{
    enum { N = sizeof(cases) / sizeof(cases[0]) };
    struct kevent kevs[N];
    struct epoll_event out[N + 1], sentinel;
    for (int i = 0; i < N; ++i) kevs[i] = cases[i].kev;
    memset(out, 0xa5, sizeof(out));
    memset(&sentinel, 0xa5, sizeof(sentinel));
    crafted = kevs; crafted_count = N;
    int before_runs = runs, before_waits = waits;
    assert(mux_epoll_wait(EP, out, N + 1, -1) == N);
    assert(runs == before_runs + 1 && waits == before_waits + 1); /* one native wait */
    int failures = 0;
    for (int i = 0; i < N; ++i) {
        uint64_t udata = (uint64_t)(uintptr_t)cases[i].kev.udata;
        if (out[i].events == cases[i].expected && out[i].data.u64 == udata) continue;
        fprintf(stderr, "SIMULATED mismatch: %s: events 0x%x, expected 0x%x; data 0x%llx, expected 0x%llx\n",
                cases[i].name, (unsigned)out[i].events, (unsigned)cases[i].expected,
                (unsigned long long)out[i].data.u64, (unsigned long long)udata);
        ++failures;
    }
    assert(!failures);
    assert(!memcmp(&out[N], &sentinel, sizeof(sentinel)));
}

enum { VIA_SEND, VIA_WRITE, VIA_WRITEV, VIA_SENDTO, VIA_SENDMSG, VIAS };
static const char *const via_names[VIAS] = {"send", "write", "writev", "sendto", "sendmsg"};
static ssize_t send_via(int via, const char *data, size_t len)
{
    struct iovec iov[2] = {{(void *)data, len / 2}, {(void *)(data + len / 2), len - len / 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    switch (via) {
    case VIA_SEND: return mux_send(FD, data, len, MSG_NOSIGNAL);
    case VIA_WRITE: return mux_write(FD, data, len);
    case VIA_WRITEV: return mux_writev(FD, iov, 2);
    case VIA_SENDTO: return mux_sendto(FD, data, len, MSG_NOSIGNAL, NULL, 0);
    default: return mux_sendmsg(FD, &msg, MSG_NOSIGNAL);
    }
}
/* mtd's kvflush: on EAGAIN only retry, with nothing else driving the stack.
 * Every retry that cannot make progress is the livelock. */
static void flush(int via, const char *data, size_t len)
{
    enum { RETRIES = 100000 };
    for (int retries = 0; len; ) {
        ssize_t rc = send_via(via, data, len);
        if (rc < 0) {
            assert(errno == EAGAIN);
            if (++retries == RETRIES) {
                fprintf(stderr, "SIMULATED livelock: mux_%s still EAGAIN after %d retries\n",
                        via_names[via], RETRIES);
                abort();
            }
            continue;
        }
        data += rc; len -= (size_t)rc;
    }
}
/* Two responses back to back on one connection, as for two pipelined
 * requests in one recv: the first fills so_snd, the second needs a run. */
static void check_pipelined_send(void)
{
    for (int via = 0; via < VIAS; ++via) {
        sent = queued = 0;
        int before = runs;
        flush(via, "resp-one", SNDBUF);
        assert(runs == before && queued == SNDBUF); /* no run while so_snd has room */
        flush(via, "resp-two", SNDBUF);
        assert(runs == before + 1 && queued == SNDBUF); /* one run, one retry */
        assert(mux_sync() == 0);
        assert(sent == 2 * SNDBUF && !memcmp(wire, "resp-oneresp-two", 2 * SNDBUF));
        /* A run that cannot drain so_snd still ends the send with EAGAIN. */
        flush(via, "resp-3rd", SNDBUF);
        window_closed = 1; before = runs;
        ERROR(send_via(via, "x", 1), EAGAIN);
        assert(runs == before + 1 && queued == SNDBUF);
        window_closed = 0;
        /* A failed run reports its own error. */
        run_error = -EIO;
        ERROR(send_via(via, "x", 1), EIO);
        run_error = 0;
        assert(mux_sync() == 0 && !queued);
    }
}

int main(int argc, char **argv)
{
    int refused = argc == 2 && !strcmp(argv[1], "refused"), missing = argc == 2 && !strcmp(argv[1], "missing");
    assert(argc == 1 || (argc == 2 && (refused || missing || !strcmp(argv[1], "pipeline"))));
    if (argc == 2) puts("SIMULATED: F-Stack socket-mux pipelined sends on a bounded so_snd double "
                        "(adapter source with native hooks replaced; no EAL, no native stack)");
    else puts("SIMULATED: F-Stack socket-mux readiness conversion fed with crafted kevents "
              "(adapter source with native hooks replaced; no EAL, no native wait)");
    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP};
    ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), ENODEV); /* accepted, then lifecycle */
    ev.events = EPOLLRDHUP;
    ERROR(mux_epoll_ctl(EP, EPOLL_CTL_ADD, FD, &ev), EOPNOTSUPP); /* refused first */
    simulated_curthread = (struct thread *)(void *)&thread_marker;
    char program[] = "simulated";
    char *args[] = {"--conf=fstack.ini", "--proc-id=0", "--proc-type=primary"};
    struct mux_initializer init = {.program = program, .argc = 3, .argv = args};
    static struct ff_freebsd_cfg other = {.name = "net.inet.tcp.msl", .str = "2000"},
                                 set = {.name = "net.inet.tcp.persmin", .str = "230", .next = &other};
    ff_global_cfg.freebsd.sysctl = missing ? &other : &set;
    if (refused) persmin = 5000;
#ifdef NETSTACKBENCH_FIXED
    if (refused || missing) { /* the start ends, and no connection can follow */
        ERROR(mux_init(&init), EINVAL);
        ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
        return 0;
    }
#endif
    assert(mux_init(&init) == 0); /* the original never reads the setting back */
    if (refused || missing) return 0;
    struct fstack_thread_initializer worker = {.index = 0};
    assert(mux_thread_init(&worker) == 0);
    if (argc == 2) {
        check_pipelined_send();
        /* The packet buffers ran out: that is the end's result, and still the end. */
        status = 97;
        assert(!mux_fstack_worker_fini());
        assert(mux_fini() == 97 && finalized == 1);
        ERROR(mux_fini(), ESHUTDOWN);
        puts("SIMULATED: pipelined send cases passed");
        return 0;
    }
    assert(mux_fcntl(FD, F_GETFL) == O_RDWR);
    assert(mux_fcntl(FD, F_SETFL, O_RDWR | O_NONBLOCK) == 0);
    assert(mux_fcntl(FD, F_SETFD, FD_CLOEXEC) == 0);
    ERROR(mux_fcntl(FD + 1, F_SETFL, O_NONBLOCK), EBADF);
    pending = BSD_ECONNREFUSED;
    errno = EDOM;
    unsigned char byte[2] = {0, 0xa5};
    socklen_t len = 1;
    assert(!mux_getsockopt(FD, SOL_SOCKET, SO_ERROR, byte, &len));
    assert(byte[0] == ECONNREFUSED && byte[1] == 0xa5 && len == 1 && errno == EDOM && reads == 1);
    assert(!mux_socket_process_error(FD) && reads == 2);
    pending = BSD_ETIMEDOUT;
    ERROR(mux_socket_process_error(FD), ETIMEDOUT);
    pending = ff_EAGAIN; /* A second translation would turn Linux EAGAIN into EDEADLK. */
    ERROR(mux_socket_process_error(FD), EAGAIN);
    ERROR(mux_getsockopt(FD + 1, SOL_SOCKET, SO_ERROR, byte, &len), EBADF);
    assert(reads == 5 && byte[0] == ECONNREFUSED && byte[1] == 0xa5);
    check_ctl();
    check_wait();
    assert(!mux_fstack_worker_fini());
    assert(!mux_fini() && finalized == 1);
    ERROR(mux_fini(), ESHUTDOWN);
    puts("SIMULATED: EPOLLRDHUP ctl (EPOLLRDHUP without EPOLLIN refused with EOPNOTSUPP)"
         " and kevent conversion checks passed");
    return 0;
}
#else
#include "socket_mux.h"
#include "stack_exec_backend.h"
#include <assert.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

static void *wrong_thread(void *initialized)
{
    int error = initialized ? EPERM : ENODEV;
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), error);
    ERROR(mux_fcntl(0, F_GETFL), error);
    ERROR(mux_sync(), error);
    ERROR(mux_fstack_worker_fini(), error);
    ERROR(mux_fini(), error);
    assert(stack_exec_fstack_global_fini() == -error);
    return NULL;
}
static void check_thread(void *initialized)
{
    pthread_t thread;
    assert(pthread_create(&thread, NULL, wrong_thread, initialized) == 0);
    assert(pthread_join(thread, NULL) == 0);
}

/* Optional real-engine check, never invoked by CTest:
 * fstack_contract --live LOCAL_IPV4 --conf=... --proc-type=primary ...
 * Requires an isolated configured engine (single lcore, idle_sleep=0), native
 * local-address routing, and the native recvmsg condition-order fix. */
static int live(int argc, char **argv)
{
    alarm(30);
    struct mux_initializer init = {.program = argv[0], .argc = argc - 3, .argv = argv + 3};
    assert(mux_init(&init) == 0);
    struct fstack_thread_initializer worker = {.index = 0};
    assert(mux_thread_init(&worker) == 0);
    check_thread(&worker);
    ERROR(mux_thread_init(&worker), EALREADY);
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    assert(mux_fcntl(listener, F_GETFL) & O_NONBLOCK);
    ERROR(mux_fcntl(listener, F_SETFL, 0), EOPNOTSUPP);
    int one = 1;
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0);
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_RCVLOWAT, &one, sizeof(one)) == 0);
    assert(mux_setsockopt(listener, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    assert(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1);
    assert(mux_bind(listener, (void *)&addr, sizeof(addr)) == 0);
    socklen_t size = sizeof(addr);
    assert(mux_getsockname(listener, (void *)&addr, &size) == 0);
    assert(mux_listen(listener, 4) == 0);
    int client = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(client >= 0);
    int rc = mux_connect(client, (void *)&addr, size);
    assert(rc == 0 || (rc == -1 && errno == EINPROGRESS));
    int accepted;
    struct { unsigned char address; unsigned char canary; } small = {0, 0xa5};
    size = 1;
    while ((accepted = mux_accept(listener, (void *)&small, &size)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(mux_sync() == 0);
    }
    assert(small.canary == 0xa5 && size == sizeof(addr));
    assert(mux_fcntl(accepted, F_GETFL) & O_NONBLOCK);
    ERROR(mux_fstack_worker_fini(), EBUSY);
    assert(stack_exec_fstack_global_fini() == -EBUSY);
    char data[] = "AB", received[2] = {0};
    struct iovec out[2] = {{data, 1}, {data + 1, 1}};
    struct iovec saved[2]; memcpy(saved, out, sizeof(saved));
    struct msghdr message = {.msg_iov = out, .msg_iovlen = 2};
    while ((rc = mux_sendmsg(client, &message, MSG_DONTWAIT | MSG_NOSIGNAL)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOTCONN);
        assert(memcmp(saved, out, sizeof(saved)) == 0);
        assert(mux_sync() == 0);
    }
    assert(rc == 2 && memcmp(saved, out, sizeof(saved)) == 0);
    char peek;
    while (mux_recv(accepted, &peek, 1, MSG_PEEK | MSG_DONTWAIT) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(mux_sync() == 0);
    }
    assert(peek == 'A');
    struct iovec in[2] = {{received, 1}, {received + 1, 1}};
    message = (struct msghdr){.msg_iov = in, .msg_iovlen = 2};
    assert(mux_recvmsg(accepted, &message, MSG_DONTWAIT) == 2);
    assert(!memcmp(received, "AB", 2));
    memcpy(saved, in, sizeof(saved));
    ERROR(mux_readv(accepted, in, 2), EAGAIN);
    assert(memcmp(saved, in, sizeof(saved)) == 0);
    int ep = mux_epoll_create1(EPOLL_CLOEXEC);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = 0};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, client, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, -1) == 1 && ev.data.u64 == 0);
    ev = (struct epoll_event){.events = EPOLLOUT, .data.u64 = UINT64_C(0xfedcba9876543210)};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_MOD, client, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.u64 == UINT64_C(0xfedcba9876543210));
    assert(mux_close(ep) == 0);
    /* UDP preserves sender length while bounding output, and BSD TRUNC must
     * become Linux MSG_TRUNC (the two constants have different bit values). */
    int datagram = mux_socket(AF_INET, SOCK_DGRAM, 0);
    assert(datagram >= 0);
    addr.sin_port = 0;
    assert(mux_bind(datagram, (void *)&addr, sizeof(addr)) == 0);
    size = sizeof(addr);
    assert(mux_getsockname(datagram, (void *)&addr, &size) == 0);
    assert(mux_sendto(datagram, data, 2, MSG_DONTWAIT, (void *)&addr, size) == 2);
    small.canary = 0xa5;
    message = (struct msghdr){.msg_name = &small, .msg_namelen = 1,
                             .msg_iov = in, .msg_iovlen = 1};
    while ((rc = mux_recvmsg(datagram, &message, MSG_DONTWAIT)) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(message.msg_namelen == 1 && small.canary == 0xa5);
        assert(mux_sync() == 0);
    }
    assert(rc == 1 && received[0] == 'A');
    assert(message.msg_flags == MSG_TRUNC);
    assert(message.msg_namelen == sizeof(addr) && small.canary == 0xa5);
    assert(mux_close(datagram) == 0);
    /* Half-close: peer FIN is IN|RDHUP without HUP, local SHUT_WR is OUT
     * only, and the reverse direction keeps working. */
    ep = mux_epoll_create1(0);
    assert(ep >= 0);
    ev = (struct epoll_event){.events = EPOLLIN | EPOLLRDHUP, .data.u64 = 1};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, accepted, &ev) == 0);
    assert(mux_shutdown(client, SHUT_WR) == 0);
    while ((rc = mux_epoll_wait(ep, &ev, 1, 0)) == 0) {}
    assert(rc == 1 && ev.data.u64 == 1 && ev.events == (EPOLLIN | EPOLLRDHUP));
    assert(mux_recv(accepted, &peek, 1, MSG_DONTWAIT) == 0);
    assert(mux_epoll_ctl(ep, EPOLL_CTL_DEL, accepted, NULL) == 0);
    ev = (struct epoll_event){.events = EPOLLOUT, .data.u64 = 2};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, client, &ev) == 0);
    while ((rc = mux_epoll_wait(ep, &ev, 1, 0)) == 0) {}
    assert(rc == 1 && ev.data.u64 == 2 && ev.events == EPOLLOUT);
    assert(mux_send(accepted, "Z", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1);
    while (mux_recv(client, &peek, 1, MSG_DONTWAIT) < 0) {
        assert(errno == EAGAIN || errno == EWOULDBLOCK);
        assert(mux_sync() == 0);
    }
    assert(peek == 'Z');
    assert(mux_close(ep) == 0);
    assert(mux_close(accepted) == 0);
    assert(mux_close(client) == 0);
    assert(mux_close(listener) == 0);
    assert(mux_fstack_worker_fini() == 0);
    ERROR(mux_thread_init(&worker), EALREADY);
    assert(stack_exec_fstack_global_fini() == 0);
    ERROR(mux_sync(), ESHUTDOWN);
    ERROR(mux_fini(), ESHUTDOWN);
    alarm(0);
    return 0;
}

/* Link the real provider/native archive, but never initialize EAL/NICs. */
int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--live")) return live(argc, argv);
    assert(argc == 1);
    ERROR(mux_init(NULL), EINVAL);
    assert(stack_exec_backend_init(NULL, 0, NULL) == -EINVAL);
    struct mux_initializer init = {.program = "contract", .argc = -1};
    ERROR(mux_init(&init), EINVAL);
    init.argc = INT_MAX; ERROR(mux_init(&init), EINVAL);
    init.argc = 1; ERROR(mux_init(&init), EINVAL);
    char *missing[] = {NULL}; init.argv = missing; ERROR(mux_init(&init), EINVAL);
    struct fstack_thread_initializer worker = {.index = 1};
    ERROR(mux_thread_init(&worker), EINVAL);
    worker.index = 0; ERROR(mux_thread_init(&worker), ENODEV);
    struct stack_worker_config config = {.index = 1, .cpu = -1};
    assert(stack_exec_backend_thread_init(&config) == -EINVAL);
    config.index = 0; config.cpu = 0;
    assert(stack_exec_backend_thread_init(&config) == -EINVAL);
    config.cpu = -1;
    assert(stack_exec_backend_thread_init(&config) == -ENODEV);
    assert(stack_exec_backend_listen(0, 1, &config) == -ENODEV);
    assert(stack_exec_backend_listen(0, 1, NULL) == -EINVAL);
    assert(stack_exec_backend_thread_fini() == -ENODEV);
    ERROR(mux_fini(), ENODEV);
    assert(stack_exec_fstack_global_fini() == -ENODEV);
    check_thread(NULL);
    ERROR(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_RAW, 0), ESOCKTNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(mux_close(0), ENODEV);
    ERROR(mux_fcntl(0, F_GETFL), ENODEV);
    ERROR(mux_fcntl(0, F_SETFL, 0), EOPNOTSUPP);
    ERROR(mux_fcntl(0, F_SETFL, O_NONBLOCK), ENODEV);
    ERROR(mux_shutdown(0, 3), EINVAL);
    ERROR(mux_bind(0, NULL, 0), EFAULT);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_bind(0, (void *)&addr, 1), EINVAL);
    ERROR(mux_bind(0, (void *)&addr, sizeof(struct sockaddr_storage) + 1), EINVAL);
    ERROR(mux_connect(0, (void *)&addr, sizeof(addr)), ENODEV);
    ERROR(mux_accept(0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_accept(0, NULL, NULL), ENODEV);
    ERROR(mux_getsockname(0, NULL, NULL), EFAULT);
    ERROR(mux_remote_getsockname(1, 0, NULL, NULL), EXDEV);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, sizeof(int)), EFAULT);
    int value = 1;
    ERROR(mux_setsockopt(0, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, &value, sizeof(value)), ENODEV);
    struct linger linger = {.l_onoff = 1, .l_linger = 1};
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_linger = 0;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), ENODEV);
    ERROR(mux_getsockopt(0, SOL_SOCKET, SO_ERROR, &value, NULL), EFAULT);
    char byte = 0;
    ERROR(mux_read(0, &byte, (size_t)INT_MAX + 1), EINVAL);
    ERROR(mux_write(0, NULL, 1), EFAULT);
    ERROR(mux_recv(0, &byte, 1, MSG_WAITALL), EOPNOTSUPP);
    ERROR(mux_recv(0, &byte, 1, MSG_PEEK | MSG_DONTWAIT), ENODEV);
    ERROR(mux_send(0, &byte, 1, MSG_MORE), EOPNOTSUPP);
    ERROR(mux_send(0, &byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL), ENODEV);
    ERROR(mux_readv(0, NULL, -1), EINVAL);
    ERROR(mux_writev(0, NULL, 1), EFAULT);
    struct iovec iov[2] = {{&byte, INT_MAX}, {&byte, 1}};
    ERROR(mux_writev(0, iov, 2), EINVAL);
    ERROR(mux_sendmsg(0, NULL, 0), EFAULT);
    struct msghdr msg = {.msg_iovlen = SIZE_MAX};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    msg = (struct msghdr){.msg_control = &byte};
    ERROR(mux_sendmsg(0, &msg, 0), ENOTSUP);
    ERROR(mux_recvmsg(0, &msg, 0), ENOTSUP);
    msg = (struct msghdr){.msg_iov = iov, .msg_iovlen = 2};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    iov[0].iov_len = 1;
    struct iovec original[2]; memcpy(original, iov, sizeof(iov));
    ERROR(mux_recvmsg(0, &msg, MSG_PEEK), ENODEV);
    ERROR(mux_sendmsg(0, &msg, MSG_NOSIGNAL), ENODEV);
    assert(memcmp(original, iov, sizeof(iov)) == 0);
    ERROR(mux_sendto(0, &byte, 1, 0, NULL, 1), EINVAL);
    ERROR(mux_recvfrom(0, &byte, 1, 0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_epoll_create(0), EINVAL);
    ERROR(mux_epoll_create1(1), EINVAL);
    ERROR(mux_epoll_ctl(0, -1, 1, NULL), EINVAL);
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, NULL), EFAULT);
    struct epoll_event interest = {.events = EPOLLIN | EPOLLRDHUP};
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, &interest), ENODEV); /* accepted */
    interest.events = EPOLLRDHUP;
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, &interest), EOPNOTSUPP);
    interest.events = EPOLLOUT | EPOLLRDHUP;
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_MOD, 1, &interest), EOPNOTSUPP);
    interest.events = EPOLLIN | EPOLLPRI;
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, &interest), EOPNOTSUPP);
    ERROR(mux_epoll_wait(0, NULL, 0, 0), EINVAL);
    ERROR(mux_epoll_wait(0, NULL, 1, 0), EFAULT);
    struct epoll_event event = {.data.u64 = UINT64_MAX};
    ERROR(mux_epoll_wait(0, &event, 1, 0), ENODEV);
    assert(event.data.u64 == UINT64_MAX);
    ERROR(mux_poll(NULL, 0, 0), ENOTSUP);
    ERROR(mux_select(0, NULL, NULL, NULL, NULL), ENOTSUP);
    ERROR(mux_sync(), ENODEV);
    return 0;
}
#endif
