/* libevent-mux's ntcp backend end to end: one stack-executor group of two
 * workers, owner 0 (198.18.0.1, the server) and loopback-pair's peer, owner
 * thread 1 (198.18.0.2, the client), joined by the shim's AF_UNIX datagram
 * link. The server serves from a raw-stack event base through lem_* calls,
 * its owner driven by the event loop's dispatch alone; the client drives its
 * own inside blocking ntcp_mux calls. No DPDK initialization and no NIC. A
 * watchdog fails a hang. */
#define _GNU_SOURCE
#include <event2/event.h>
#include <libevent_mux.h>
#include <ntcp_mux.h>
#include <stack_exec.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define SERVER "198.18.0.1"
#define CLIENT "198.18.0.2"
#define PORT 5000
#define CLOSED_PORT 5001
#define WATCHDOG_SECONDS 60
#define REQUEST "ping\r\n"
#define REPLY "pong: ping\r\n"

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)
/* A lem_* call that fails with exactly `error`. */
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

static atomic_int stage;
static char config_path[4096];

static void watchdog(int signal)
{
    (void)signal;
    static const char message[] = "libevent-mux ntcp loopback: timed out (a hang)\n";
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
/* Drive this owner directly until the other reached `want`. */
static void await(int want)
{
    while (atomic_load(&stage) < want) {
        CHECK(ntcp_mux_sync() == 0);
        usleep(50);
    }
}

/* ---- server: owner 0, served by its event base -------------------------- */

struct server {
    struct event_base *base;
    struct event *read, *write, *timer;
    int connection;
    char request[64];
    size_t got;
    int timer_fired, written, done;
};

static void on_timer(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    struct server *s = arg;
    CHECK(what == EV_TIMEOUT);
    s->timer_fired = 1;
}

/* The reply goes out from an EV_WRITE callback, as two vectors. */
static void on_write(evutil_socket_t fd, short what, void *arg)
{
    struct server *s = arg;
    CHECK(fd == s->connection && (what & EV_WRITE));
    char head[] = "pong: ";
    struct iovec iov[2] = {{head, strlen(head)}, {s->request, s->got}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    CHECK(lem_sendmsg(fd, &msg, MSG_NOSIGNAL) == (ssize_t)strlen(REPLY));
    s->written = 1;
}

static void on_read(evutil_socket_t fd, short what, void *arg)
{
    struct server *s = arg;
    CHECK(fd == s->connection && (what & EV_READ));
    ssize_t n = lem_read(fd, s->request + s->got, sizeof s->request - s->got);
    if (n < 0) {
        CHECK(lem_errno() == EAGAIN);
        return;
    }
    if (n == 0) {
        /* The client's FIN after it read the reply. */
        CHECK(s->written);
        event_free(s->read);
        CHECK(lem_close(fd) == 0);
        s->done = 1;
        return;
    }
    s->got += (size_t)n;
    CHECK(s->got <= strlen(REQUEST));
    if (s->got < strlen(REQUEST)) return;
    CHECK(!memcmp(s->request, REQUEST, strlen(REQUEST)));
    s->write = event_new(s->base, fd, EV_WRITE, on_write, s);
    CHECK(s->write && event_add(s->write, NULL) == 0);
}

static void on_accept(evutil_socket_t listener, short what, void *arg)
{
    struct server *s = arg;
    CHECK(what & EV_READ);
    struct sockaddr_in peer;
    socklen_t length = sizeof peer;
    int c = lem_accept(listener, (struct sockaddr *)&peer, &length);
    if (c < 0) {
        CHECK(lem_errno() == EAGAIN);
        return;
    }
    CHECK(s->connection < 0);
    CHECK(length == sizeof peer && peer.sin_addr.s_addr == address(CLIENT, 0).sin_addr.s_addr);
    struct sockaddr_in local;
    length = sizeof local;
    CHECK(lem_getsockname(c, (struct sockaddr *)&local, &length) == 0);
    CHECK(local.sin_port == htons(PORT) && local.sin_addr.s_addr == address(SERVER, 0).sin_addr.s_addr);
    length = sizeof peer;
    CHECK(lem_getpeername(c, (struct sockaddr *)&peer, &length) == 0);
    CHECK(peer.sin_addr.s_addr == address(CLIENT, 0).sin_addr.s_addr);
    /* Accepted sockets block until told otherwise, as memcached does. */
    CHECK(lem_fcntl(c, F_SETFL, lem_fcntl(c, F_GETFL) | O_NONBLOCK) == 0);
    CHECK(lem_fcntl(c, F_GETFL) & O_NONBLOCK);
    s->connection = c;
    s->read = event_new(s->base, c, EV_READ | EV_PERSIST, on_read, s);
    CHECK(s->read && event_add(s->read, NULL) == 0);
}

static void serve(struct stack_worker *worker)
{
    struct server s = {.connection = -1};
    s.base = event_base_new();
    CHECK(s.base);
    CHECK(!strcmp(event_base_get_method(s.base), "raw-stack"));

    /* ntcp is IPv4 TCP only, and its descriptors never leave their owner. */
    FAILS(lem_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    int l = lem_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0);
    CHECK(lem_fcntl(l, F_GETFL) == O_RDWR);
    CHECK(lem_fcntl(l, F_SETFL, O_RDWR | O_NONBLOCK) == 0);
    CHECK(lem_fcntl(l, F_GETFL) == (O_RDWR | O_NONBLOCK));
    CHECK(lem_fcntl(l, F_GETFD) == FD_CLOEXEC);
    FAILS(lem_fcntl(l, F_SETFL, O_NONBLOCK | O_APPEND), EOPNOTSUPP);
    int one = 1, size = 1 << 20;
    CHECK(lem_setsockopt(l, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
    /* SO_SNDBUF as Linux's: clamped to the configuration's wmem_max
     * (212992) and doubled. */
    int got = 0;
    socklen_t got_length = sizeof got;
    CHECK(lem_setsockopt(l, SOL_SOCKET, SO_SNDBUF, &size, sizeof size) == 0);
    CHECK(lem_getsockopt(l, SOL_SOCKET, SO_SNDBUF, &got, &got_length) == 0 && got == 425984);
    FAILS(lem_setsockopt(l, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof size), ENOPROTOOPT);
    struct lem_socket_transfer *transfer = (void *)&one;
    FAILS(lem_socket_release(l, &transfer), EOPNOTSUPP);
    CHECK(transfer == NULL);
    FAILS(lem_socket_acquire(NULL), EOPNOTSUPP);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(lem_bind(l, (struct sockaddr *)&any, sizeof any) == 0);
    CHECK(lem_listen(l, 16) == 0);
    FAILS(lem_accept(l, NULL, NULL), EAGAIN);
    CHECK(lem_listen_postprocess(l) == 0);
    CHECK(event_base_mux_listener(s.base, l, worker) == 0);
    struct event *listener = event_new(s.base, l, EV_READ | EV_PERSIST, on_accept, &s);
    CHECK(listener && event_add(listener, NULL) == 0);
    s.timer = evtimer_new(s.base, on_timer, &s);
    struct timeval soon = {.tv_sec = 0, .tv_usec = 1000};
    CHECK(s.timer && evtimer_add(s.timer, &soon) == 0);
    advance(1);

    /* memcached's busy-poll worker loop: progress only inside dispatch. */
    while (!s.done) CHECK(event_base_loop(s.base, EVLOOP_ONCE | EVLOOP_NONBLOCK) >= 0);
    CHECK(s.timer_fired);
    event_free(s.write);
    event_free(s.timer);
    event_free(listener);
    CHECK(lem_close(l) == 0);
    FAILS(lem_close(l), EBADF);
    event_base_free(s.base);
    advance(3);
    await(4);
}

/* ---- client: loopback-pair's peer, driven inside blocking calls --------- */

static void request(void)
{
    await(1);
    /* A blocking connect to a port nobody listens on: refused by owner 0's
     * Network, which only its event loop drives. */
    int r = ntcp_mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(r >= 0);
    struct sockaddr_in closed = address(SERVER, CLOSED_PORT);
    CHECK(ntcp_mux_connect(r, (struct sockaddr *)&closed, sizeof closed) == -ECONNREFUSED);
    CHECK(ntcp_mux_close(r) == 0);

    int c = ntcp_mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0);
    struct sockaddr_in server = address(SERVER, PORT);
    CHECK(ntcp_mux_connect(c, (struct sockaddr *)&server, sizeof server) == 0);
    /* Split, so that the server reads the request in more than one pass. */
    CHECK(ntcp_mux_write(c, REQUEST, 2) == 2);
    CHECK(ntcp_mux_sync() == 0);
    usleep(10000);
    CHECK(ntcp_mux_write(c, REQUEST + 2, strlen(REQUEST) - 2) == (ssize_t)strlen(REQUEST) - 2);
    char reply[64];
    size_t got = 0;
    while (got < strlen(REPLY)) {
        ssize_t n = ntcp_mux_read(c, reply + got, sizeof reply - got);
        CHECK(n > 0);
        got += (size_t)n;
    }
    CHECK(got == strlen(REPLY) && !memcmp(reply, REPLY, got));
    CHECK(ntcp_mux_close(c) == 0);
    await(3);
    advance(4);
}

static void worker_main(struct stack_worker *worker, void *arg)
{
    int index = *(int *)arg;
    CHECK(stack_worker_active());
    stack_worker_ready(worker);
    if (index == 0) serve(worker);
    else request();
}

static int entry(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    unsigned capabilities = stack_worker_capabilities();
    CHECK(capabilities & STACK_WORKER_BUSY_POLL);
    CHECK(!(capabilities & (STACK_WORKER_NATIVE_SOCKETS | STACK_WORKER_THREAD_AFFINITY | STACK_WORKER_FORK)));
    /* The controller is no owner: its calls fail, its event bases are Linux's. */
    CHECK(ntcp_mux_owner_count() == 2);
    FAILS(lem_socket(AF_INET, SOCK_STREAM, 0), ENOTSUP);
    struct event_base *native = event_base_new();
    CHECK(native && strcmp(event_base_get_method(native), "raw-stack"));
    event_base_free(native);

    static int indices[3] = {0, 1, 2};
    struct stack_worker_config configs[3] = {
        {.index = 0, .cpu = -1, .arg = &indices[0]},
        {.index = 1, .cpu = -1, .arg = &indices[1]},
        {.index = 2, .cpu = -1, .arg = &indices[2]},
    };
    struct stack_worker_group *group = NULL;
    /* A group runs every configured owner thread and no other. */
    CHECK(stack_workers_start(&group, 1, configs, worker_main) == -ENOTSUP && !group);
    CHECK(stack_workers_start(&group, 3, configs, worker_main) == -ENOTSUP && !group);
    CHECK(stack_workers_start(&group, 2, configs, worker_main) == 0 && group);
    CHECK(stack_workers_join(group) == 0);
    CHECK(ntcp_mux_fini() == 0);
    return 0;
}

int main(void)
{
    signal(SIGALRM, watchdog);
    alarm(WATCHDOG_SECONDS);
    const char *dir = getenv("TMPDIR");
    CHECK(snprintf(config_path, sizeof config_path, "%s/lem-ntcp-XXXXXX", dir && *dir ? dir : "/tmp") <
          (int)sizeof config_path);
    int file = mkstemp(config_path);
    CHECK(file >= 0);
    static const char config[] =
        "{\"io\": \"loopback-pair\", \"address\": \"" SERVER "\", \"owners\": 1,\n"
        " \"peer\": \"" CLIENT "\", \"prefix_len\": 24, \"mtu\": 1500, \"max_connections\": 16,\n"
        " \"rmem_max\": 212992, \"wmem_max\": 212992}\n";
    CHECK(write(file, config, sizeof config - 1) == (ssize_t)sizeof config - 1);
    CHECK(close(file) == 0);
    CHECK(setenv("NTCP_MUX_CONFIG", config_path, 1) == 0);
    char program[] = "ntcp_loopback";
    char *argv[] = {program, NULL};
    CHECK(stack_controller_run(1, argv, entry) == 0);
    CHECK(unlink(config_path) == 0);
    printf("libevent-mux ntcp loopback: every case passed\n");
    return EXIT_SUCCESS;
}
