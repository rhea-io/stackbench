/* memcached on libevent-mux's ntcp backend, served to a client in its own
 * process. ntcp's "loopback-pair" link (tests/ntcp-loopback.json) joins the
 * server's owners (198.18.0.1) to the peer (198.18.0.2), which is one more
 * owner thread of the same process: so the client runs there, as one more
 * worker that --wrap=stack_workers_start appends to memcached's group, and
 * speaks memcached's text protocol through blocking ntcp_mux calls, which
 * drive the peer's Network only. memcached's own main() and workers serve
 * unchanged. On success the client prints its verdict and sends SIGTERM,
 * which stops memcached as usual. No DPDK initialization and no NIC.
 * --wrap=lem_accept,lem_read check, on the serving owner, that every
 * accepted connection has TCP_NODELAY by its first read (the shim's
 * getsockopt reports the socket's own setting). */
#define _GNU_SOURCE
#include <ntcp_mux.h>
#include <stack_exec.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SERVER "198.18.0.1"
#define PORT 11211
#define CONNECTIONS 8
#define BIG (200 * 1024)
#define WATCHDOG_SECONDS 60

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            _exit(EXIT_FAILURE);                                               \
        }                                                                      \
    } while (0)

int __real_lem_accept(int fd, struct sockaddr *addr, socklen_t *len);
int __wrap_lem_accept(int fd, struct sockaddr *addr, socklen_t *len);
ssize_t __real_lem_read(int fd, void *buf, size_t len);
ssize_t __wrap_lem_read(int fd, void *buf, size_t len);
int __real_stack_workers_start(struct stack_worker_group **out, unsigned count,
                               const struct stack_worker_config *configs, stack_worker_fn fn);
int __wrap_stack_workers_start(struct stack_worker_group **out, unsigned count,
                               const struct stack_worker_config *configs, stack_worker_fn fn);

static stack_worker_fn memcached_worker;
static int client_tag;

static void *watchdog(void *unused)
{
    (void)unused;
    sleep(WATCHDOG_SECONDS);
    static const char message[] = "memcached ntcp loopback: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(EXIT_FAILURE);
}

/* Accepted by this owner, not read from yet. */
static _Thread_local int unread[CONNECTIONS], unread_count;
static atomic_int nodelay_checked;

int __wrap_lem_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
    int sfd = __real_lem_accept(fd, addr, len);
    if (sfd >= 0) {
        CHECK(unread_count < CONNECTIONS);
        unread[unread_count++] = sfd;
    }
    return sfd;
}
ssize_t __wrap_lem_read(int fd, void *buf, size_t len)
{
    for (int i = 0; i < unread_count; ++i) {
        if (unread[i] != fd) continue;
        unread[i] = unread[--unread_count];
        int nodelay = -1;
        socklen_t n = sizeof nodelay;
        CHECK(ntcp_mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &n) == 0);
        if (nodelay != 1) {
            fprintf(stderr, "memcached ntcp loopback: accepted connection %d has TCP_NODELAY %d\n",
                    fd, nodelay);
            _exit(EXIT_FAILURE);
        }
        atomic_fetch_add(&nodelay_checked, 1);
        break;
    }
    return __real_lem_read(fd, buf, len);
}

struct connection { int fd; char buffer[4096]; size_t start, end; };

static void send_all(struct connection *c, const void *data, size_t n)
{
    for (size_t sent = 0; sent < n;) {
        ssize_t rc = ntcp_mux_write(c->fd, (const char *)data + sent, n - sent);
        CHECK(rc > 0);
        sent += (size_t)rc;
    }
}
static void fill(struct connection *c)
{
    if (c->start == c->end) c->start = c->end = 0;
    CHECK(c->end < sizeof c->buffer);
    ssize_t rc = ntcp_mux_read(c->fd, c->buffer + c->end, sizeof c->buffer - c->end);
    CHECK(rc > 0);
    c->end += (size_t)rc;
}
static void expect(struct connection *c, const char *want, size_t n)
{
    for (size_t got = 0; got < n;) {
        if (c->start == c->end) fill(c);
        size_t take = c->end - c->start < n - got ? c->end - c->start : n - got;
        if (memcmp(c->buffer + c->start, want + got, take)) {
            fprintf(stderr, "memcached ntcp loopback: unexpected reply after %zu of %zu octets\n", got, n);
            _exit(EXIT_FAILURE);
        }
        c->start += take;
        got += take;
    }
}
static void expect_text(struct connection *c, const char *want) { expect(c, want, strlen(want)); }
/* One reply line, CRLF included, in out (NUL-terminated). */
static void read_line(struct connection *c, char *out, size_t size)
{
    size_t n = 0;
    for (char byte = 0; byte != '\n';) {
        if (c->start == c->end) fill(c);
        byte = c->buffer[c->start++];
        CHECK(n + 1 < size);
        out[n++] = byte;
    }
    out[n] = 0;
}

/* memcached's listeners exist once every worker took its queue_listen. */
static void open_connection(struct connection *c)
{
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(inet_pton(AF_INET, SERVER, &server.sin_addr) == 1);
    for (;;) {
        c->fd = ntcp_mux_socket(AF_INET, SOCK_STREAM, 0);
        CHECK(c->fd >= 0);
        int rc = ntcp_mux_connect(c->fd, (struct sockaddr *)&server, sizeof server);
        if (!rc) break;
        CHECK(rc == -ECONNREFUSED);
        CHECK(ntcp_mux_close(c->fd) == 0);
        struct timespec pause = {.tv_nsec = 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    c->start = c->end = 0;
}

static void set(struct connection *c, const char *key, const char *value, size_t n)
{
    char head[128];
    int length = snprintf(head, sizeof head, "set %s 7 0 %zu\r\n", key, n);
    send_all(c, head, (size_t)length);
    send_all(c, value, n);
    send_all(c, "\r\n", 2);
    expect_text(c, "STORED\r\n");
}
static void get(struct connection *c, const char *key, const char *value, size_t n)
{
    char line[128];
    snprintf(line, sizeof line, "get %s\r\n", key);
    send_all(c, line, strlen(line));
    snprintf(line, sizeof line, "VALUE %s 7 %zu\r\n", key, n);
    expect_text(c, line);
    expect(c, value, n);
    expect_text(c, "\r\nEND\r\n");
}

static void client(void)
{
    static struct connection connections[CONNECTIONS];
    for (int i = 0; i < CONNECTIONS; ++i) open_connection(&connections[i]);
    struct connection *c = &connections[0];
    char line[256];
    send_all(c, "version\r\n", 9);
    read_line(c, line, sizeof line);
    CHECK(!strncmp(line, "VERSION ", 8));
    /* memcached reports the setting it applies to every connection. */
    send_all(c, "stats settings\r\n", 16);
    int reported = 0;
    for (read_line(c, line, sizeof line); strcmp(line, "END\r\n"); read_line(c, line, sizeof line))
        reported += !strcmp(line, "STAT tcp_nodelay yes\r\n");
    CHECK(reported == 1);
    /* Every connection stores a key and reads back another's. */
    char keys[CONNECTIONS][16], values[CONNECTIONS][32];
    for (int i = 0; i < CONNECTIONS; ++i) {
        snprintf(keys[i], sizeof keys[i], "key-%d", i);
        snprintf(values[i], sizeof values[i], "value of connection %d", i);
        set(&connections[i], keys[i], values[i], strlen(values[i]));
    }
    for (int i = 0; i < CONNECTIONS; ++i) {
        int other = (i + 1) % CONNECTIONS;
        get(&connections[i], keys[other], values[other], strlen(values[other]));
    }
    /* A value of many segments, more than one send buffer's worth. */
    static char big[BIG];
    for (size_t i = 0; i < sizeof big; ++i) big[i] = (char)('a' + i % 26);
    set(c, "big", big, sizeof big);
    get(&connections[CONNECTIONS - 1], "big", big, sizeof big);
    send_all(c, "delete big\r\n", 12);
    expect_text(c, "DELETED\r\n");
    send_all(c, "get big\r\n", 9);
    expect_text(c, "END\r\n");
    /* Every connection was read from by now: each was checked. */
    CHECK(atomic_load(&nodelay_checked) == CONNECTIONS);
    for (int i = 0; i < CONNECTIONS; ++i) CHECK(ntcp_mux_close(connections[i].fd) == 0);
    /* Let the FINs and their acknowledgements go out. */
    for (int i = 0; i < 100; ++i) {
        CHECK(ntcp_mux_sync() == 0);
        struct timespec pause = {.tv_nsec = 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    printf("memcached ntcp loopback: %d connections served set/get with TCP_NODELAY\n", CONNECTIONS);
    fflush(stdout);
    CHECK(kill(getpid(), SIGTERM) == 0);
}

static void worker(struct stack_worker *w, void *arg)
{
    if (arg != &client_tag) {
        memcached_worker(w, arg);
        return;
    }
    stack_worker_ready(w);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, watchdog, NULL) == 0);
    CHECK(pthread_detach(thread) == 0);
    client();
}

/* memcached starts one group: its workers, owners 0 to count-1. The client
 * is owner thread count, loopback-pair's peer. */
int __wrap_stack_workers_start(struct stack_worker_group **out, unsigned count,
                               const struct stack_worker_config *configs, stack_worker_fn fn)
{
    CHECK(!memcached_worker && count && configs && fn);
    struct stack_worker_config *all = calloc(count + 1, sizeof *all);
    CHECK(all);
    memcpy(all, configs, count * sizeof *all);
    all[count] = (struct stack_worker_config){.index = count, .cpu = -1, .arg = &client_tag};
    memcached_worker = fn;
    int rc = __real_stack_workers_start(out, count + 1, all, worker);
    free(all);
    return rc;
}
