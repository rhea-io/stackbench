/* The ntcp backend end to end through mux_* calls: owner 0 (198.18.0.1, the
 * client) and owner 1 (198.18.0.2, the server) are two pthreads of this
 * process, joined by the shim's AF_UNIX datagram link ("loopback-pair").
 * Each thread drives its own owner's Network only, inside its mux_* calls;
 * while one waits for the other it keeps calling mux_sync. No DPDK
 * initialization and no hardware. A watchdog fails a hang. */
#include <socket_mux.h>
#include <stack_exec.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define CLIENT "198.18.0.1"
#define SERVER "198.18.0.2"
#define PORT 5000
#define CLOSED_PORT 5001
#define WATCHDOG_SECONDS 60

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)
/* A mux_* call that fails with exactly `error`. */
#define FAILS(call, error)                                                     \
    do {                                                                       \
        errno = 0;                                                             \
        long got_ = (long)(call);                                              \
        if (got_ != -1 || errno != (error)) {                                  \
            fprintf(stderr, "%s:%d: %s = %ld, errno %d (%s), not -1 and %s\n", \
                    __FILE__, __LINE__, #call, got_, errno, strerror(errno),   \
                    #error);                                                   \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

enum { TAG_LISTENER = 1, TAG_LEVEL = 2, TAG_EDGE = 3, TAG_REFUSED = 4 };

/* The process's one DPDK, the shim's, linked whole but never initialized. */
const char *rte_version(void);

static atomic_int stage;
static pthread_barrier_t done;

static void watchdog(int signal)
{
    (void)signal;
    static const char message[] = "ntcp_loopback: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(EXIT_FAILURE);
}

static struct sockaddr_in address(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}

static void advance(int to) { atomic_store(&stage, to); }
/* Drive this owner until the peer reached `want`. */
static void await(int want)
{
    while (atomic_load(&stage) < want) {
        CHECK(mux_sync() == 0);
        usleep(50);
    }
}

/* The events of `tag` in one epoll_wait; 0 if it was not reported. */
static uint32_t wait_for(int ep, uint64_t tag, int timeout)
{
    struct epoll_event events[8];
    int n = mux_epoll_wait(ep, events, 8, timeout);
    CHECK(n >= 0);
    uint32_t mask = 0;
    for (int i = 0; i < n; ++i)
        if (events[i].data.u64 == tag) mask |= events[i].events;
    return mask;
}
static uint32_t wait_until(int ep, uint64_t tag, uint32_t bits)
{
    for (;;) {
        uint32_t mask = wait_for(ep, tag, 100);
        if (mask & bits) return mask;
    }
}

/* Read exactly n bytes from a nonblocking socket, driving between EAGAINs. */
static void read_exact(int fd, char *buffer, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t rc = mux_read(fd, buffer + got, n - got);
        if (rc < 0) {
            CHECK(errno == EAGAIN);
            CHECK(mux_sync() == 0);
            usleep(50);
            continue;
        }
        CHECK(rc > 0);
        got += (size_t)rc;
    }
}
static void read_eof(int fd)
{
    char byte;
    for (;;) {
        ssize_t rc = mux_read(fd, &byte, 1);
        if (rc == 0) return;
        CHECK(rc < 0 && errno == EAGAIN);
        CHECK(mux_sync() == 0);
        usleep(50);
    }
}

static void *server(void *unused)
{
    (void)unused;
    struct ntcp_thread_initializer init = {.index = 1};
    CHECK(mux_thread_init(&init) == 0);
    CHECK(mux_getcpu_index() == 1);
    int one = 1;
    char buffer[16];

    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(listener >= 0);
    CHECK(mux_setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    /* Buffer sizes as Linux's: clamped to the configuration's rmem_max and
     * wmem_max (212992), doubled, and given to the children accepted. */
    int size = 1 << 20, got = 0;
    socklen_t got_length = sizeof got;
    CHECK(mux_setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof size) == 0);
    CHECK(mux_getsockopt(listener, SOL_SOCKET, SO_RCVBUF, &got, &got_length) == 0 && got == 425984);
    size = 50000;
    CHECK(mux_setsockopt(listener, SOL_SOCKET, SO_SNDBUF, &size, sizeof size) == 0);
    CHECK(mux_getsockopt(listener, SOL_SOCKET, SO_SNDBUF, &got, &got_length) == 0 && got == 100000);
    struct sockaddr_in local = address(SERVER, PORT);
    CHECK(mux_bind(listener, (struct sockaddr *)&local, sizeof local) == 0);
    CHECK(mux_listen(listener, 16) == 0);
    FAILS(mux_accept(listener, NULL, NULL), EAGAIN);
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = TAG_LISTENER};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &event) == 0);
    advance(1);

    /* accept */
    wait_until(ep, TAG_LISTENER, EPOLLIN);
    struct sockaddr_in peer;
    socklen_t length = sizeof peer;
    int c = mux_accept(listener, (struct sockaddr *)&peer, &length);
    CHECK(c >= 0);
    CHECK(length == sizeof peer && peer.sin_addr.s_addr == address(CLIENT, 0).sin_addr.s_addr);
    CHECK(mux_setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    int value = 0;
    socklen_t value_length = sizeof value;
    CHECK(mux_getsockopt(c, IPPROTO_TCP, TCP_NODELAY, &value, &value_length) == 0 && value == 1);
    CHECK(mux_getsockopt(c, SOL_SOCKET, SO_RCVBUF, &value, &value_length) == 0 && value == 425984);
    CHECK(mux_getsockopt(c, SOL_SOCKET, SO_SNDBUF, &value, &value_length) == 0 && value == 100000);
    /* An accepted socket blocks; MSG_DONTWAIT does not for this call alone. */
    CHECK(mux_fcntl(c, F_GETFL) >= 0 && !(mux_fcntl(c, F_GETFL) & O_NONBLOCK));
    FAILS(mux_recv(c, buffer, sizeof buffer, MSG_DONTWAIT), EAGAIN);
    CHECK(!(mux_fcntl(c, F_GETFL) & O_NONBLOCK));
    CHECK(mux_fcntl(c, F_SETFL, O_NONBLOCK) == 0 && (mux_fcntl(c, F_GETFL) & O_NONBLOCK));
    /* EAGAIN on an empty nonblocking socket */
    FAILS(mux_read(c, buffer, sizeof buffer), EAGAIN);
    FAILS(mux_recv(c, buffer, sizeof buffer, 0), EAGAIN);
    event = (struct epoll_event){.events = EPOLLIN, .data.u64 = TAG_LEVEL};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, c, &event) == 0);
    CHECK(!(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN));
    advance(2);

    /* Level-triggered: EPOLLIN again while unread data remains. */
    wait_until(ep, TAG_LEVEL, EPOLLIN);
    CHECK(mux_read(c, buffer, 5) == 5 && !memcmp(buffer, "hello", 5));
    CHECK(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN);
    CHECK(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN);
    read_exact(c, buffer, 6);
    CHECK(!memcmp(buffer, " world", 6));
    FAILS(mux_read(c, buffer, sizeof buffer), EAGAIN);
    CHECK(!(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN));

    /* EPOLLET: a new arrival is reported once. */
    int edge = mux_epoll_create(1);
    CHECK(edge >= 0 && edge != ep);
    event = (struct epoll_event){.events = EPOLLIN | EPOLLET, .data.u64 = TAG_EDGE};
    CHECK(mux_epoll_ctl(edge, EPOLL_CTL_ADD, c, &event) == 0);
    advance(4);
    wait_until(edge, TAG_EDGE, EPOLLIN);
    CHECK(!(wait_for(edge, TAG_EDGE, 50) & EPOLLIN));
    CHECK(!(wait_for(edge, TAG_EDGE, 0) & EPOLLIN));
    CHECK(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN); /* the data is still unread */
    read_exact(c, buffer, 3);
    CHECK(!memcmp(buffer, "abc", 3));
    FAILS(mux_read(c, buffer, sizeof buffer), EAGAIN);
    advance(6);
    wait_until(edge, TAG_EDGE, EPOLLIN);
    CHECK(!(wait_for(edge, TAG_EDGE, 50) & EPOLLIN));
    struct iovec iov = {buffer, sizeof buffer};
    struct msghdr message = {.msg_iov = &iov, .msg_iovlen = 1};
    CHECK(mux_recvmsg(c, &message, 0) == 1 && buffer[0] == 'd');
    FAILS(mux_read(c, buffer, sizeof buffer), EAGAIN);
    advance(8);

    /* The peer's shutdown(SHUT_WR) is EOF here; this side still sends. */
    await(9);
    read_eof(c);
    CHECK(mux_read(c, buffer, sizeof buffer) == 0);
    CHECK(wait_for(ep, TAG_LEVEL, 0) & EPOLLIN);
    CHECK(mux_send(c, "bye", 3, MSG_NOSIGNAL) == 3);
    advance(10);

    /* close */
    await(11);
    CHECK(mux_close(c) == 0);
    FAILS(mux_read(c, buffer, sizeof buffer), EBADF);
    FAILS(mux_close(c), EBADF);
    advance(12);

    /* Answers the connect to CLOSED_PORT while the client waits. */
    await(13);
    CHECK(mux_close(edge) == 0);
    CHECK(mux_close(listener) == 0);
    CHECK(mux_close(ep) == 0);
    pthread_barrier_wait(&done);
    CHECK(mux_ntcp_worker_fini() == 0);
    return NULL;
}

static void *client(void *unused)
{
    (void)unused;
    struct ntcp_thread_initializer init = {.index = 0};
    CHECK(mux_thread_init(&init) == 0);
    CHECK(mux_thread_init(&init) == 0); /* the same owner again */
    struct ntcp_thread_initializer other = {.index = 1};
    FAILS(mux_thread_init(&other), EBUSY);
    CHECK(mux_getcpu_index() == 0);
    int one = 1;
    char buffer[16];

    /* connect (blocking: drives this owner until established) */
    await(1);
    int s = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0);
    struct sockaddr_in foreign = address("198.18.0.9", 0);
    FAILS(mux_bind(s, (struct sockaddr *)&foreign, sizeof foreign), EADDRNOTAVAIL);
    CHECK(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    struct sockaddr_in remote = address(SERVER, PORT);
    CHECK(mux_connect(s, (struct sockaddr *)&remote, sizeof remote) == 0);
    struct sockaddr_in name;
    socklen_t length = sizeof name;
    CHECK(mux_getsockname(s, (struct sockaddr *)&name, &length) == 0);
    CHECK(name.sin_addr.s_addr == address(CLIENT, 0).sin_addr.s_addr && name.sin_port);
    length = sizeof name;
    CHECK(mux_getpeername(s, (struct sockaddr *)&name, &length) == 0);
    CHECK(name.sin_addr.s_addr == remote.sin_addr.s_addr && name.sin_port == remote.sin_port);
    CHECK(mux_fcntl(s, F_SETFL, O_NONBLOCK) == 0);
    FAILS(mux_read(s, buffer, sizeof buffer), EAGAIN);

    /* write */
    await(2);
    CHECK(mux_write(s, "hello world", 11) == 11);
    await(4);
    CHECK(mux_send(s, "abc", 3, MSG_NOSIGNAL) == 3);
    await(6);
    struct iovec iov = {"d", 1};
    CHECK(mux_writev(s, &iov, 1) == 1);

    /* shutdown(SHUT_WR): no more writes here, the peer's still arrive. */
    await(8);
    CHECK(mux_shutdown(s, SHUT_WR) == 0);
    FAILS(mux_send(s, "x", 1, MSG_NOSIGNAL), EPIPE);
    advance(9);
    await(10);
    read_exact(s, buffer, 3);
    CHECK(!memcmp(buffer, "bye", 3));
    advance(11);

    /* The peer's close is EOF here; then close. */
    await(12);
    read_eof(s);
    CHECK(mux_close(s) == 0);
    FAILS(mux_close(s), EBADF);

    /* SO_ERROR of a connect to a port nobody listens on */
    int ep = mux_epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    int r = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(r >= 0);
    struct epoll_event event = {.events = EPOLLOUT, .data.u64 = TAG_REFUSED};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, r, &event) == 0);
    struct sockaddr_in closed = address(SERVER, CLOSED_PORT);
    FAILS(mux_connect(r, (struct sockaddr *)&closed, sizeof closed), EINPROGRESS);
    uint32_t mask = wait_until(ep, TAG_REFUSED, EPOLLOUT | EPOLLERR | EPOLLHUP);
    CHECK(mask & EPOLLERR);
    int error = 0;
    socklen_t error_length = sizeof error;
    CHECK(mux_getsockopt(r, SOL_SOCKET, SO_ERROR, &error, &error_length) == 0);
    CHECK(error == ECONNREFUSED);
    CHECK(mux_getsockopt(r, SOL_SOCKET, SO_ERROR, &error, &error_length) == 0 && error == 0);
    CHECK(mux_close(r) == 0);
    CHECK(mux_close(ep) == 0);
    advance(13);

    pthread_barrier_wait(&done);
    CHECK(mux_ntcp_worker_fini() == 0);
    FAILS(mux_socket(AF_INET, SOCK_STREAM, 0), ENOTSUP);
    return NULL;
}

static void never(struct stack_worker *worker, void *arg) { (void)worker; (void)arg; abort(); }

int main(void)
{
    signal(SIGALRM, watchdog);
    alarm(WATCHDOG_SECONDS);

    const char *tmp = getenv("TMPDIR");
    char path[4096];
    snprintf(path, sizeof path, "%s/ntcp-loopback-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    int file = mkstemp(path);
    CHECK(file >= 0);
    static const char config[] =
        "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"owners\": 1,\n"
        " \"peer\": \"" SERVER "\",\n"
        " \"prefix_len\": 24, \"mtu\": 1500, \"max_connections\": 16,\n"
        " \"rmem_max\": 212992, \"wmem_max\": 212992}\n";
    CHECK(write(file, config, sizeof config - 1) == (ssize_t)(sizeof config - 1));
    CHECK(close(file) == 0);

    CHECK(!strncmp(rte_version(), "DPDK 26.03", 10));

    char program[] = "ntcp_loopback";
    struct mux_initializer init = {.program = program};
    CHECK(unsetenv("NTCP_MUX_CONFIG") == 0);
    FAILS(mux_init(&init), EINVAL);
    CHECK(setenv("NTCP_MUX_CONFIG", path, 1) == 0);
    char *extra[] = {"--unexpected"};
    struct mux_initializer with_arguments = {.program = program, .argc = 1, .argv = extra};
    FAILS(mux_init(&with_arguments), EINVAL);
    CHECK(mux_init(&init) == 0);
    FAILS(mux_init(&init), EBUSY);
    CHECK(mux_backend == MUX_BACKEND_NTCP);

    /* Exactly the configured owner threads: other owner counts are refused. */
    CHECK(mux_ntcp_owners(2) == 0);
    FAILS(mux_ntcp_owners(1), ENOTSUP);
    FAILS(mux_ntcp_owners(3), ENOTSUP);
    struct ntcp_thread_initializer beyond = {.index = 2};
    FAILS(mux_thread_init(&beyond), ENOTSUP);
    struct stack_worker_config configs[3] = {{.cpu = -1}, {.index = 1, .cpu = -1}, {.index = 2, .cpu = -1}};
    struct stack_worker_group *group = NULL;
    CHECK(stack_workers_start(&group, 1, configs, never) == -ENOTSUP && !group);
    CHECK(stack_workers_start(&group, 3, configs, never) == -ENOTSUP && !group);
    CHECK(stack_worker_capabilities() & STACK_WORKER_BUSY_POLL);
    CHECK(!(stack_worker_capabilities() & STACK_WORKER_THREAD_AFFINITY));
    /* Not an owner thread. */
    FAILS(mux_socket(AF_INET, SOCK_STREAM, 0), ENOTSUP);
    FAILS(mux_sync(), ENOTSUP);
    FAILS(mux_ntcp_worker_fini(), ENOTSUP);

    CHECK(pthread_barrier_init(&done, NULL, 2) == 0);
    pthread_t threads[2];
    CHECK(pthread_create(&threads[0], NULL, client, NULL) == 0);
    CHECK(pthread_create(&threads[1], NULL, server, NULL) == 0);
    for (int i = 0; i < 2; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&done) == 0);

    CHECK(mux_fini() == 0);
    FAILS(mux_fini(), ENOTSUP);
    CHECK(unlink(path) == 0);
    printf("ntcp loopback: every mux_* case passed\n");
    return EXIT_SUCCESS;
}
