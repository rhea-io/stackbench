/* SIMULATED: utcp (userspace_tcp.c, the real source) on doubles of socket-mux,
 * with a clock that only reads and writes move: no stack, EAL or NIC. As on
 * Caladan with DirectPath and on F-Stack, nothing is received but in a wait and
 * in mux_receive(). A full-size frame arrives every 0.5 us (25 Gb/s) and the
 * NIC's queue holds 1,024: utcp must never leave it alone for longer, neither
 * while the null bdev's answers go out on every socket of a group nor while the
 * sockets are read until they are empty. */
#define _GNU_SOURCE
#include "spdk/stdinc.h"
#include "spdk/env.h"
#include "spdk/sock.h"
#include "socket_mux.h"
#include "socket_mux_worker.h"

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    _exit(1); } } while (0)

enum { SOCKETS = 16, ANSWERS = 40, IO = 128 << 10, HEADER = 24, FIRST_FD = 100, LISTENER = 50, EPOLL = 51 };
#define RING_US 512 /* 1,024 frames */

/* The clock, in ns: 0.25 us for a KiB written, 0.2 us for one read. */
static uint64_t now = 1000000000;
uint64_t __wrap_spdk_get_ticks(void);
uint64_t __wrap_spdk_get_ticks_hz(void);
uint64_t __wrap_spdk_get_ticks(void) { return now; }
uint64_t __wrap_spdk_get_ticks_hz(void) { return 1000000000; }
uint32_t __wrap_spdk_env_get_core_count(void);
uint32_t __wrap_spdk_env_get_first_core(void);
uint32_t __wrap_spdk_env_get_next_core(uint32_t prev);
uint32_t __wrap_spdk_env_get_current_core(void);
uint32_t __wrap_spdk_env_get_core_count(void) { return 1; }
uint32_t __wrap_spdk_env_get_first_core(void) { return 0; }
uint32_t __wrap_spdk_env_get_next_core(uint32_t prev) { (void)prev; return UINT32_MAX; }
uint32_t __wrap_spdk_env_get_current_core(void) { return 0; }

/* What the peer has sent on each socket: received into it, still on its way
 * (taken in by the next receive); and what the server wrote. */
static struct { size_t unread, coming, written; void *data; bool ready; } sockets[SOCKETS];
static int accepted, receives, in_callback;
static uint64_t last_receive, longest;
static size_t largest;
static int receive_error;

static void receive(void)
{
    if (now - last_receive > longest) longest = now - last_receive;
    last_receive = now;
    for (int i = 0; i < SOCKETS; i++) {
        sockets[i].unread += sockets[i].coming;
        if (sockets[i].coming) sockets[i].ready = true;
        sockets[i].coming = 0;
    }
}

/* ---- socket-mux ---- */
int mux_backend;
int mux_receive(void)
{
    if (receive_error) { errno = receive_error; return -1; }
    receives++;
    receive();
    return 0;
}
#if defined(USE_CALADAN)
int mux_errno(void) { return errno; }
#endif
void *stack_worker_local(const void *key, size_t size)
{
    static struct { const void *key; void *p; } slots[8];
    for (int i = 0; i < 8; i++) {
        if (slots[i].key == key) return slots[i].p;
        if (!slots[i].key) { slots[i].key = key; return slots[i].p = calloc(1, size); }
    }
    abort();
}
int stack_worker_active(void) { return 0; }
int mux_thread_init(BACKEND_THREAD_INITIALIZER *init) { (void)init; return 0; }
int mux_epoll_create1(int flags) { (void)flags; return EPOLL; }
int mux_close(int fd) { (void)fd; return 0; }
int mux_epoll_ctl(int ep, int op, int fd, struct epoll_event *event)
{
    CHECK(ep == EPOLL);
    if (fd >= FIRST_FD && op == EPOLL_CTL_ADD) sockets[fd - FIRST_FD].data = event->data.ptr;
    return 0;
}
int mux_epoll_wait(int ep, struct epoll_event *events, int max, int timeout)
{
    int n = 0;
    CHECK(ep == EPOLL && !timeout && !in_callback);
    receive();
    for (int i = 0; i < SOCKETS && n < max; i++)
        if (sockets[i].data && sockets[i].ready && sockets[i].unread)
            events[n++] = (struct epoll_event){.events = EPOLLIN, .data.ptr = sockets[i].data};
    now += 1000;
    return n;
}
int mux_socket(int domain, int type, int protocol) { (void)domain; (void)type; (void)protocol; return LISTENER; }
int mux_bind(int fd, const struct sockaddr *a, socklen_t len) { (void)fd; (void)a; (void)len; return 0; }
int mux_listen(int fd, int backlog) { (void)fd; (void)backlog; return 0; }
int mux_connect(int fd, const struct sockaddr *a, socklen_t len) { (void)fd; (void)a; (void)len; abort(); }
int mux_listen_postprocess(int fd) { (void)fd; return 0; }
int mux_listen_epoll_postprocess(int fd, int ep, BACKEND_THREAD_INITIALIZER *init) { (void)fd; (void)ep; (void)init; return 0; }
int mux_accept(int fd, struct sockaddr *a, socklen_t *len)
{
    CHECK(fd == LISTENER);
    (void)a; (void)len;
    if (accepted == SOCKETS) { errno = EAGAIN; return -1; }
    return FIRST_FD + accepted++;
}
int mux_fcntl(int fd, int cmd, ...) { (void)fd; return cmd == F_GETFL ? O_RDWR | O_NONBLOCK : 0; }
int mux_setsockopt(int fd, int level, int option, const void *v, socklen_t len) { (void)fd; (void)level; (void)option; (void)v; (void)len; return 0; }
int mux_getsockopt(int fd, int level, int option, void *v, socklen_t *len) { (void)fd; (void)level; (void)option; memset(v, 0, *len); return 0; }
static int name(struct sockaddr *a, socklen_t *len)
{
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(4420)};
    memcpy(a, &in, sizeof(in)); *len = sizeof(in);
    return 0;
}
int mux_getsockname(int fd, struct sockaddr *a, socklen_t *len) { (void)fd; return name(a, len); }
int mux_getpeername(int fd, struct sockaddr *a, socklen_t *len) { (void)fd; return name(a, len); }
ssize_t mux_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    size_t n = 0;
    (void)flags;
    for (size_t i = 0; i < msg->msg_iovlen; i++) n += msg->msg_iov[i].iov_len;
    now += n * 250 / 1024;
    sockets[fd - FIRST_FD].written += n;
    if (n > largest) largest = n;
    return (ssize_t)n;
}
ssize_t mux_writev(int fd, const struct iovec *iov, int count) { (void)fd; (void)iov; (void)count; abort(); }
ssize_t mux_readv(int fd, const struct iovec *iov, int count)
{
    size_t room = 0, *unread = &sockets[fd - FIRST_FD].unread;
    for (int i = 0; i < count; i++) room += iov[i].iov_len;
    if (!*unread) { sockets[fd - FIRST_FD].ready = false; errno = EAGAIN; return -1; }
    if (room > *unread) room = *unread;
    *unread -= room;
    now += room * 200 / 1024;
    return (ssize_t)room;
}
ssize_t mux_recv(int fd, void *buf, size_t len, int flags) { (void)fd; (void)buf; (void)len; (void)flags; abort(); }

/* ---- the target ---- */
struct answer { struct spdk_sock_request req; struct iovec iov[2]; };
_Static_assert(offsetof(struct answer, iov) == sizeof(struct spdk_sock_request), "the iovecs follow the request");
static struct answer answers[SOCKETS][ANSWERS];
static struct spdk_sock *sock[SOCKETS];
static struct spdk_sock_group *group;
static char header[HEADER], *data;
static int done, failed;
static size_t got[SOCKETS];
static void answered(void *arg, int error)
{
    (void)arg;
    done++;
    failed += error != 0;
}
static void readable(void *arg, struct spdk_sock_group *g, struct spdk_sock *s)
{
    size_t *count = arg;
    ssize_t n;
    (void)g;
    in_callback++; /* No wait may start in here, nor another callback. */
    CHECK(in_callback == 1);
    while ((n = spdk_sock_recv(s, data, IO)) > 0) *count += (size_t)n;
    CHECK(n < 0 && errno == EAGAIN);
    in_callback--;
}
static void answer_all(int count)
{
    /* null_io_poll(): every command of the queue at once. */
    for (int k = 0; k < count; k++)
        for (int i = 0; i < SOCKETS; i++) {
            struct answer *a = &answers[i][k];
            *a = (struct answer){.req = {.cb_fn = answered, .iovcnt = 2},
                                 .iov = {{header, HEADER}, {data, IO}}};
            spdk_sock_writev_async(sock[i], &a->req);
        }
}
static void start(void) { last_receive = now; longest = 0; largest = 0; receives = 0; done = 0; }
static void check(const char *what)
{
    printf("SIMULATED: %s: %d receives between the waits, longest time without one %.0f us, largest write %zu KiB\n",
           what, receives, longest / 1e3, largest >> 10);
    fflush(stdout);
    CHECK(longest <= RING_US * 1000); /* else frames are lost */
    CHECK(receives > 0);
}

int main(void)
{
    CHECK((data = calloc(1, IO)));
    CHECK(!spdk_sock_set_default_impl("utcp"));
    CHECK((group = spdk_sock_group_create(NULL)));
    struct spdk_sock *listener = spdk_sock_listen("198.18.0.1", 4420, "utcp");
    CHECK(listener);
    for (int i = 0; i < SOCKETS; i++) {
        CHECK((sock[i] = spdk_sock_accept(listener)));
        CHECK(!spdk_sock_group_add_sock(group, sock[i], readable, &got[i]));
    }

    /* Four open commands on each socket (2 MiB of answers a group poll, no single
     * large write), then 40 (more than one write may gather). Meanwhile
     * commands arrive: a wait reports them, once, after the writes. */
    for (int count = 4; count <= ANSWERS; count += ANSWERS - 4) {
        for (int i = 0; i < SOCKETS; i++) sockets[i].written = 0;
        start();
        size_t before = got[3];
        sockets[3].coming = 72;
        answer_all(count);
        for (int polls = 0; done < SOCKETS * count; polls++) {
            CHECK(spdk_sock_group_poll(group) >= 0);
            CHECK(polls < 100);
        }
        CHECK(!failed && got[3] == before + 72);
        for (int i = 0; i < SOCKETS; i++) CHECK(sockets[i].written == (size_t)count * (HEADER + IO));
        check(count == 4 ? "4 answers on each of 16 sockets" : "40 answers on each of 16 sockets");
        CHECK(largest <= (256 << 10) + IO);
    }

    /* 8 MiB wait on one socket and 128 KiB on the others. */
    memset(got, 0, sizeof(got));
    for (int i = 0; i < SOCKETS; i++) sockets[i].coming = i == 5 ? 8 << 20 : IO;
    start();
    for (int i = 0; i < 4; i++) CHECK(spdk_sock_group_poll(group) >= 0);
    for (int i = 0; i < SOCKETS; i++) CHECK(got[i] == (i == 5 ? 8 << 20 : IO) && !sockets[i].unread);
    check("8 MiB to read on one of 16 sockets");

    /* A stack that has ended: the error reaches a write's request and a read. */
    CHECK(spdk_sock_group_poll(group) >= 0);
    done = 0;
    now += 1000000;
    receive_error = ESHUTDOWN;
    char byte;
    errno = 0;
    CHECK(spdk_sock_recv(sock[0], &byte, 1) == -1 && errno == ESHUTDOWN);
    answers[0][0] = (struct answer){.req = {.cb_fn = answered, .iovcnt = 2}, .iov = {{header, HEADER}, {data, IO}}};
    spdk_sock_writev_async(sock[0], &answers[0][0].req);
    CHECK(spdk_sock_flush(sock[0]) == -1 && errno == ESHUTDOWN && !done);
    CHECK(spdk_sock_group_poll(group) >= 0 && done == 1 && failed == 1);
    printf("SIMULATED: utcp receives between long writes and reads: PASS\n");
    return 0;
}
