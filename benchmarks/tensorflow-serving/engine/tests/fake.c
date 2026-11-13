/* SIMULATION: a socket-mux and executor-provider double for the owner core.
 * It forwards to Linux sockets and aborts on any breach of the owner rules:
 * - only owner threads call socket-mux (ordinary threads never do, so owners
 *   cannot be woken through it);
 * - every descriptor is used only by the owner that created or accepted it;
 * - only socket-mux sockets and epolls are passed (no pipe, eventfd, timerfd
 *   or other Linux descriptor), and epolls hold sockets only;
 * - each owner has closed all its descriptors when it exits;
 * - mux_fini is called once, on no owner, after every owner exited;
 * - an owner given a CPU already runs on that CPU alone (the executor pins it).
 * It also makes I/O deterministic partial: sends are short or fail with EAGAIN,
 * receives are short. owner.c and the executor are the real implementations.
 * TFS_FAKE_BUSY_POLL=1 reports the busy-poll capability; the yield counts then
 * show that owners yield after each poll only without it. */
#define _GNU_SOURCE
#include <socket_mux.h>
#include <stack_exec_backend.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FD 65536
enum kind { NONE, SOCKET, EPOLL };
static _Atomic int fd_owner[MAX_FD];  /* owner index + 1; 0: not a socket-mux descriptor */
static _Atomic int fd_kind[MAX_FD];
static _Thread_local int self = -1;
static _Thread_local unsigned long sequence;
static _Atomic unsigned long calls, short_sends, eagain_sends, short_receives, owner_threads;
static _Atomic unsigned long yields, polls;
static _Atomic int active_owners, finis;
static int busy_poll = -1;

static void violation(const char *what, int fd)
{
    fprintf(stderr, "FAKE VIOLATION: %s (fd %d, owner %d)\n", what, fd, self);
    abort();
}
static void on_owner(const char *operation)
{
    if (self < 0) violation(operation, -1);
    atomic_fetch_add_explicit(&calls, 1, memory_order_relaxed);
}
static void owned(int fd, enum kind kind, const char *operation)
{
    on_owner(operation);
    if (fd < 0 || fd >= MAX_FD || atomic_load(&fd_owner[fd]) != self + 1 || atomic_load(&fd_kind[fd]) != (int)kind)
        violation(operation, fd);
    struct stat st;
    if (kind == SOCKET && (fstat(fd, &st) || !S_ISSOCK(st.st_mode))) violation("not a socket", fd);
}
static int track(int fd, enum kind kind)
{
    if (fd < 0) return fd;
    if (fd >= MAX_FD || atomic_load(&fd_owner[fd])) violation("descriptor table", fd);
    atomic_store(&fd_kind[fd], (int)kind);
    atomic_store(&fd_owner[fd], self + 1);
    return fd;
}

int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    (void)program; (void)argc; (void)argv;
    const char *mode = getenv("TFS_FAKE_BUSY_POLL");
    busy_poll = mode && !strcmp(mode, "1");
    return 0;
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
    if (self >= 0 || config->cpu < -1) violation("thread init", -1);
    if (config->cpu != -1) {
        cpu_set_t cpus;
        if (sched_getaffinity(0, sizeof(cpus), &cpus) || CPU_COUNT(&cpus) != 1 || !CPU_ISSET(config->cpu, &cpus))
            violation("thread init on a CPU not its own", -1);
    }
    self = (int)config->index;
    atomic_fetch_add(&owner_threads, 1);
    atomic_fetch_add(&active_owners, 1);
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    on_owner("thread fini");
    for (int fd = 0; fd < MAX_FD; ++fd)
        if (atomic_load(&fd_owner[fd]) == self + 1) violation("descriptor open at owner exit", fd);
    self = -1;
    atomic_fetch_sub(&active_owners, 1);
    return 0;
}
int mux_fini(void)
{
    if (self >= 0) violation("mux_fini on an owner", -1);
    if (atomic_load(&active_owners)) violation("mux_fini with owners running", -1);
    if (atomic_fetch_add(&finis, 1)) violation("mux_fini twice", -1);
    return 0;
}
int stack_exec_backend_listen(int listenfd, int epollfd, const struct stack_worker_config *config)
{
    owned(listenfd, SOCKET, "listen hook");
    owned(epollfd, EPOLL, "listen hook");
    if ((int)config->index != self) violation("listen hook on another owner", listenfd);
    return 0;
}
int stack_exec_backend_errno(void) { return errno; }

unsigned __real_stack_worker_capabilities(void);
unsigned __wrap_stack_worker_capabilities(void)
{
    unsigned caps = __real_stack_worker_capabilities();
    return busy_poll == 1 ? caps | STACK_WORKER_BUSY_POLL : caps & ~(unsigned)STACK_WORKER_BUSY_POLL;
}
void __real_stack_worker_yield(void);
void __wrap_stack_worker_yield(void)
{
    if (self >= 0) atomic_fetch_add_explicit(&yields, 1, memory_order_relaxed);
    __real_stack_worker_yield();
}

int mux_socket(int domain, int type, int protocol)
{
    on_owner("socket");
    return track(socket(domain, type, protocol), SOCKET);
}
int mux_close(int fd)
{
    enum kind kind = fd >= 0 && fd < MAX_FD ? (enum kind)atomic_load(&fd_kind[fd]) : NONE;
    owned(fd, kind == EPOLL ? EPOLL : SOCKET, "close");
    atomic_store(&fd_owner[fd], 0);  /* before the number can be reused */
    return close(fd);
}
int mux_shutdown(int fd, int how) { owned(fd, SOCKET, "shutdown"); return shutdown(fd, how); }
int mux_bind(int fd, const struct sockaddr *addr, socklen_t length)
{
    owned(fd, SOCKET, "bind");
    return bind(fd, addr, length);
}
int mux_connect(int fd, const struct sockaddr *addr, socklen_t length)
{
    owned(fd, SOCKET, "connect");
    return connect(fd, addr, length);
}
int mux_listen(int fd, int backlog) { owned(fd, SOCKET, "listen"); return listen(fd, backlog); }
int mux_accept(int fd, struct sockaddr *addr, socklen_t *length)
{
    owned(fd, SOCKET, "accept");
    return track(accept(fd, addr, length), SOCKET);
}
int mux_fcntl(int fd, int cmd, ...)
{
    owned(fd, SOCKET, "fcntl");
    if (cmd != F_SETFL) violation("fcntl command", fd);
    va_list ap;
    va_start(ap, cmd);
    int arg = va_arg(ap, int);
    va_end(ap);
    return fcntl(fd, cmd, arg);
}
int mux_getsockopt(int fd, int level, int option, void *value, socklen_t *length)
{
    owned(fd, SOCKET, "getsockopt");
    return getsockopt(fd, level, option, value, length);
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t length)
{
    owned(fd, SOCKET, "setsockopt");
    return setsockopt(fd, level, option, value, length);
}
int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *length)
{
    owned(fd, SOCKET, "getsockname");
    return getsockname(fd, addr, length);
}
int mux_epoll_create(int size)
{
    on_owner("epoll_create");
    return track(epoll_create(size), EPOLL);
}
int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    owned(epfd, EPOLL, "epoll_ctl");
    owned(fd, SOCKET, "epoll_ctl target");
    if (op != EPOLL_CTL_DEL && (!event || !event->data.u64)) violation("epoll token zero", fd);
    return epoll_ctl(epfd, op, fd, event);
}
int mux_epoll_wait(int epfd, struct epoll_event *events, int max, int timeout)
{
    owned(epfd, EPOLL, "epoll_wait");
    atomic_fetch_add_explicit(&polls, 1, memory_order_relaxed);
    return epoll_wait(epfd, events, max, timeout);
}
ssize_t mux_recv(int fd, void *buffer, size_t length, int flags)
{
    owned(fd, SOCKET, "recv");
    size_t cap = 1 + ++sequence % 3;
    if (cap < length) {
        atomic_fetch_add_explicit(&short_receives, 1, memory_order_relaxed);
        length = cap;
    }
    return recv(fd, buffer, length, flags);
}
ssize_t mux_send(int fd, const void *buffer, size_t length, int flags)
{
    owned(fd, SOCKET, "send");
    if (++sequence % 3 == 0) {
        atomic_fetch_add_explicit(&eagain_sends, 1, memory_order_relaxed);
        errno = EAGAIN;
        return -1;
    }
    size_t cap = 1 + (sequence * 7919) % 4096;
    if (cap < length) {
        atomic_fetch_add_explicit(&short_sends, 1, memory_order_relaxed);
        length = cap;
    }
    return send(fd, buffer, length, flags);
}

__attribute__((destructor)) static void report(void)
{
    if (!atomic_load(&calls)) return;
    for (int fd = 0; fd < MAX_FD; ++fd)
        if (atomic_load(&fd_owner[fd])) violation("descriptor open at exit", fd);
    unsigned long y = atomic_load(&yields), p = atomic_load(&polls);
    /* Busy-poll owners never yield while healthy; others yield every poll. */
    if (busy_poll == 1 ? y != 0 : y < p) violation("owner scheduling", -1);
    if (!atomic_load(&short_sends)) violation("no short send", -1);
    if (!atomic_load(&eagain_sends)) violation("no EAGAIN send", -1);
    if (!atomic_load(&short_receives)) violation("no short receive", -1);
    if (atomic_load(&finis) != 1) violation("no mux_fini", -1);
    printf("PASS fake owner rules: mux_calls=%lu owner_threads=%lu short_sends=%lu eagain_sends=%lu "
           "short_receives=%lu busy_poll=%d polls=%lu yields=%lu mux_fini=1 violations=0\n",
           atomic_load(&calls), atomic_load(&owner_threads), atomic_load(&short_sends),
           atomic_load(&eagain_sends), atomic_load(&short_receives), busy_poll, p, y);
}
