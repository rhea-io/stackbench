/* Owner-core unit tests through the public C interface only: no socket-mux
 * header, no backend define. Peers are plain Linux sockets of the test.
 * Usage: suite <owners> <stats-file> */
#define _GNU_SOURCE
#include "tfs_owner.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: check failed: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); \
    abort(); } } while (0)
#define CHECK_EQ(a, b) do { long long a_ = (long long)(a), b_ = (long long)(b); if (a_ != b_) { \
    fprintf(stderr, "%s:%d: %s is %lld, expected %s = %lld\n", __FILE__, __LINE__, #a, a_, #b, b_); \
    abort(); } } while (0)

#define BIG_WRITE (64u << 20)

static unsigned owners;
static const char *stats_path;
static cpu_set_t caller_cpus;
static struct tfs_net *net;
static unsigned long long accepted_total, connected_total;
static int passed;

static void pass(const char *name, const char *format, ...)
{
    va_list ap;
    printf("PASS %s", name);
    if (*format) {
        putchar(' ');
        va_start(ap, format);
        vprintf(format, ap);
        va_end(ap);
    }
    putchar('\n');
    fflush(stdout);
    ++passed;
}
static double seconds(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static struct sockaddr_in loopback(uint16_t port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static uint16_t port_of(const void *address) { return ntohs(((const struct sockaddr_in *)address)->sin_port); }
static uint16_t local_port(int fd)
{
    struct sockaddr_in a;
    socklen_t length = sizeof(a);
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &length));
    return ntohs(a.sin_port);
}

static struct tfs_completion next_completion(int timeout_ms)
{
    struct tfs_completion c;
    int n = tfs_net_wait(net, &c, 1, timeout_ms);
    if (n != 1) {
        fprintf(stderr, "no completion within %d ms (%d)\n", timeout_ms, n);
        abort();
    }
    return c;
}
/* Exactly-once: nothing else may complete within ms. */
static void expect_quiet(int ms)
{
    struct tfs_completion c;
    int n = tfs_net_wait(net, &c, 1, ms);
    if (n) {
        fprintf(stderr, "unexpected completion %d: type %d result %lld cookie %p\n",
                n, n > 0 ? c.type : 0, n > 0 ? (long long)c.result : 0LL, n > 0 ? c.cookie : NULL);
        abort();
    }
}

static int peer_socket(int rcvbuf)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    if (rcvbuf) CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)));
    return fd;
}
static int peer_connect(uint16_t port, int rcvbuf)
{
    int fd = peer_socket(rcvbuf);
    struct sockaddr_in a = loopback(port);
    CHECK(!connect(fd, (struct sockaddr *)&a, sizeof(a)));
    return fd;
}
static int linux_listener(int backlog, uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a = loopback(0);
    CHECK(!bind(fd, (struct sockaddr *)&a, sizeof(a)));
    CHECK(!listen(fd, backlog));
    *port = local_port(fd);
    return fd;
}
static struct tfs_listener *start_listener(void *cookie, uint16_t *port)
{
    struct tfs_listener *l;
    CHECK(!tfs_listener_create(net, cookie, &l));
    struct sockaddr_in a = loopback(0);
    int p = tfs_listener_bind(l, (struct sockaddr *)&a, sizeof(a));
    CHECK(p > 0);
    CHECK(!tfs_listener_start(l));
    *port = (uint16_t)p;
    return l;
}
static void check_accept(const struct tfs_completion *c, struct tfs_listener *l, void *cookie)
{
    CHECK_EQ(c->type, TFS_ACCEPT);
    CHECK(c->listener == l && c->cookie == cookie && c->conn);
    CHECK_EQ(c->result, 0);
    CHECK_EQ(c->local_length, sizeof(struct sockaddr_in));
    CHECK_EQ(c->peer_length, sizeof(struct sockaddr_in));
    CHECK(tfs_conn_owner(c->conn) < owners);
    ++accepted_total;
}
static struct tfs_conn *accept_from(struct tfs_listener *l, void *cookie, uint16_t port, int rcvbuf, int *peer)
{
    *peer = peer_connect(port, rcvbuf);
    struct tfs_completion c = next_completion(5000);
    check_accept(&c, l, cookie);
    CHECK_EQ(port_of(&c.peer), local_port(*peer));
    CHECK_EQ(port_of(&c.local), port);
    return c.conn;
}
static void engine_write(struct tfs_conn *conn, const struct iovec *iov, int count, int64_t total)
{
    static char cookie;
    CHECK(!tfs_conn_write(conn, iov, count, &cookie));
    struct tfs_completion c = next_completion(30000);
    CHECK_EQ(c.type, TFS_WRITE);
    CHECK(c.cookie == &cookie && c.conn == conn);
    CHECK_EQ(c.result, total);
}
static void engine_read_exact(struct tfs_conn *conn, char *buffer, size_t length)
{
    static char cookie;
    for (size_t got = 0; got < length;) {
        CHECK(!tfs_conn_read(conn, buffer + got, length - got, &cookie));
        struct tfs_completion c = next_completion(5000);
        CHECK_EQ(c.type, TFS_READ);
        CHECK(c.cookie == &cookie && c.conn == conn);
        CHECK(c.result > 0 && (size_t)c.result <= length - got);
        got += (size_t)c.result;
    }
}
/* Reads until end of stream or reset; returns the bytes before it. */
static size_t drain_to_eof(int fd, int timeout_ms)
{
    static char sink[65536];
    size_t total = 0;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        CHECK(poll(&p, 1, timeout_ms) == 1);
        ssize_t n = recv(fd, sink, sizeof(sink), 0);
        if (n > 0) { total += (size_t)n; continue; }
        CHECK(n == 0 || errno == ECONNRESET);
        return total;
    }
}
static void collect(struct tfs_completion *out, int count, int timeout_ms)
{
    for (int i = 0; i < count; ++i) out[i] = next_completion(timeout_ms);
}

static void test_config(void)
{
    static const char *names[] = { "TFS_ENGINE_OWNERS", "TFS_ENGINE_WAIT_MS",
                                   "TFS_ENGINE_MAX_CONNECTIONS", "TFS_ENGINE_STATS", "TFS_ENGINE_CPU_BASE" };
    enum { NAMES = sizeof(names) / sizeof(names[0]) };
    struct tfs_net_config c;
    char error[256];
    for (unsigned i = 0; i < NAMES; ++i) unsetenv(names[i]);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.owners, 1);
    CHECK_EQ(c.wait_ms, 0);
    CHECK_EQ(c.cpu_base, -1);
    CHECK(!c.stats_path && c.max_connections >= 1 && c.backlog > 0);
    setenv("TFS_ENGINE_OWNERS", "2", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.owners, 2);
    static const char *bad[] = { "0", "-1", "", "x", "99999999999999999999", "18446744073709551617",
                                 "1025", " 1", "1 ", "+1", "0x2", "2a", "1.5" };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        setenv("TFS_ENGINE_OWNERS", bad[i], 1);
        error[0] = '\0';
        CHECK_EQ(tfs_net_config_from_env(&c, error, sizeof(error)), -EINVAL);
        CHECK(strstr(error, "TFS_ENGINE_OWNERS"));
    }
    setenv("TFS_ENGINE_OWNERS", "4", 1);
    setenv("TFS_ENGINE_MAX_CONNECTIONS", "3", 1);
    CHECK_EQ(tfs_net_config_from_env(&c, error, sizeof(error)), -EINVAL);
    setenv("TFS_ENGINE_MAX_CONNECTIONS", "4", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.max_connections, 4);
    setenv("TFS_ENGINE_WAIT_MS", "1001", 1);
    CHECK_EQ(tfs_net_config_from_env(&c, error, sizeof(error)), -EINVAL);
    CHECK(strstr(error, "TFS_ENGINE_WAIT_MS"));
    setenv("TFS_ENGINE_WAIT_MS", "1000", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.wait_ms, 1000);
    setenv("TFS_ENGINE_STATS", "", 1);
    CHECK_EQ(tfs_net_config_from_env(&c, error, sizeof(error)), -EINVAL);
    setenv("TFS_ENGINE_STATS", "/run/stats.json", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK(c.stats_path && !strcmp(c.stats_path, "/run/stats.json"));
    setenv("TFS_ENGINE_CPU_BASE", "0", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.cpu_base, 0);
    setenv("TFS_ENGINE_CPU_BASE", "2147483647", 1);
    CHECK(!tfs_net_config_from_env(&c, error, sizeof(error)));
    CHECK_EQ(c.cpu_base, 2147483647);
    static const char *bad_base[] = { "", "-1", "1x", " 2", "2 ", "+2", "0x2", "2147483648",
                                      "18446744073709551616" };
    for (unsigned i = 0; i < sizeof(bad_base) / sizeof(bad_base[0]); ++i) {
        setenv("TFS_ENGINE_CPU_BASE", bad_base[i], 1);
        error[0] = '\0';
        CHECK_EQ(tfs_net_config_from_env(&c, error, sizeof(error)), -EINVAL);
        CHECK(strstr(error, "TFS_ENGINE_CPU_BASE"));
    }
    for (unsigned i = 0; i < NAMES; ++i) unsetenv(names[i]);

    struct tfs_net *n = (struct tfs_net *)&c;
    struct tfs_net_config cfg;
    tfs_net_config_default(&cfg);
    cfg.owners = 0;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL && !n);
    cfg.owners = TFS_MAX_OWNERS + 1;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL && !n);
    tfs_net_config_default(&cfg);
    cfg.wait_ms = 1001;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL);
    tfs_net_config_default(&cfg);
    cfg.owners = 4;
    cfg.max_connections = 3;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL);
    tfs_net_config_default(&cfg);
    cfg.backlog = 0;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL);
    pass("config", "owners_rejected=%zu cpu_base_rejected=%zu", sizeof(bad) / sizeof(bad[0]),
         sizeof(bad_base) / sizeof(bad_base[0]));
}

/* The CPUs of this process's thread named tfs_owner_<k>, for each k < count;
 * any other tfs_owner_ thread, or a k named twice or never, fails. */
static void owner_cpus(cpu_set_t *out, unsigned count)
{
    unsigned seen[TFS_MAX_OWNERS] = { 0 };
    DIR *tasks = opendir("/proc/self/task");
    CHECK(tasks);
    struct dirent *e;
    while ((e = readdir(tasks))) {
        if (e->d_name[0] == '.') continue;
        pid_t tid = (pid_t)atoi(e->d_name);
        CHECK(tid > 0);
        char path[64], comm[32] = { 0 };
        snprintf(path, sizeof(path), "/proc/self/task/%d/comm", (int)tid);
        FILE *f = fopen(path, "r");
        if (!f) continue; /* a thread that has just ended */
        int named = fgets(comm, sizeof(comm), f) != NULL;
        fclose(f);
        unsigned k;
        char end;
        if (!named || sscanf(comm, "tfs_owner_%u%c", &k, &end) != 2 || end != '\n') continue;
        CHECK(k < count);
        ++seen[k];
        CHECK(!sched_getaffinity(tid, sizeof(out[k]), &out[k]));
    }
    closedir(tasks);
    for (unsigned k = 0; k < count; ++k) CHECK_EQ(seen[k], 1);
}

/* cpu_base: owner i on CPU cpu_base + i (the Linux executor pins threads),
 * only ever on CPUs of this process; one beyond CPU_SETSIZE or INT_MAX is
 * refused and leaves no owner behind. */
static void test_cpu_base(void)
{
    struct tfs_net *n = NULL;
    struct tfs_net_config cfg;
    cpu_set_t cpus[2], want;
    int base = -1, pair = -1;
    for (int cpu = 0; cpu < CPU_SETSIZE && pair < 0; ++cpu) {
        if (!CPU_ISSET(cpu, &caller_cpus)) continue;
        if (base < 0) base = cpu;
        if (cpu + 1 < CPU_SETSIZE && CPU_ISSET(cpu + 1, &caller_cpus)) pair = cpu;
    }
    CHECK(base >= 0);
    tfs_net_config_default(&cfg);
    cfg.cpu_base = base;
    CHECK(!tfs_net_create(&n, &cfg));
    owner_cpus(cpus, 1);
    CPU_ZERO(&want);
    CPU_SET(base, &want);
    CHECK(CPU_EQUAL(&cpus[0], &want));
    CHECK_EQ(tfs_net_destroy(n), 0);
    if (pair >= 0) {
        cfg.owners = 2;
        cfg.cpu_base = pair;
        CHECK(!tfs_net_create(&n, &cfg));
        owner_cpus(cpus, 2);
        for (int i = 0; i < 2; ++i) {
            CPU_ZERO(&want);
            CPU_SET(pair + i, &want);
            CHECK(CPU_EQUAL(&cpus[i], &want));
        }
        CHECK_EQ(tfs_net_destroy(n), 0);
    }
    cfg.owners = 2;
    cfg.cpu_base = CPU_SETSIZE - 1;
    n = NULL;
    int beyond = tfs_net_create(&n, &cfg);
    CHECK(beyond < 0 && !n);
    owner_cpus(cpus, 0);
    cfg.cpu_base = INT_MAX;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL && !n);
    owner_cpus(cpus, 0);
    cfg.cpu_base = -2;
    CHECK(tfs_net_create(&n, &cfg) == -EINVAL && !n);
    if (pair >= 0)
        pass("cpu-base", "one_owner_on=%d two_owners_on=%d,%d beyond_cpus=%d", base, pair, pair + 1, beyond);
    else
        pass("cpu-base", "one_owner_on=%d two_owners=skipped(no two adjacent CPUs of ours) beyond_cpus=%d",
             base, beyond);
}

static void test_listener(void)
{
    static char cookie;
    enum { PEERS = 64 };
    struct tfs_listener *l;
    CHECK(!tfs_listener_create(net, &cookie, &l));
    struct sockaddr_in a = loopback(0);
    int p1 = tfs_listener_bind(l, (struct sockaddr *)&a, sizeof(a));
    int p2 = tfs_listener_bind(l, (struct sockaddr *)&a, sizeof(a));
    CHECK(p1 > 0 && p2 > 0 && p1 != p2);
    CHECK(!tfs_listener_start(l));
    CHECK_EQ(tfs_listener_bind(l, (struct sockaddr *)&a, sizeof(a)), -EINVAL);
    CHECK_EQ(tfs_listener_start(l), -EINVAL);

    int peers[PEERS];
    struct tfs_conn *conn_of[PEERS] = { 0 };
    for (int i = 0; i < PEERS; ++i) peers[i] = peer_connect((uint16_t)(i % 2 ? p2 : p1), 0);
    struct tfs_completion c[PEERS];
    collect(c, PEERS, 5000);
    unsigned mask = 0;
    for (int i = 0; i < PEERS; ++i) {
        check_accept(&c[i], l, &cookie);
        mask |= 1u << tfs_conn_owner(c[i].conn);
        int j = 0;
        while (j < PEERS && local_port(peers[j]) != port_of(&c[i].peer)) ++j;
        CHECK(j < PEERS && !conn_of[j]);
        conn_of[j] = c[i].conn;
        CHECK_EQ(port_of(&c[i].local), j % 2 ? p2 : p1);
    }
    /* Every owner has its own SO_REUSEPORT socket on both ports. */
    if (owners <= 16) CHECK_EQ(mask, (1u << owners) - 1);
    for (int i = 0; i < PEERS; ++i) {
        tfs_conn_close(conn_of[i]);
        CHECK_EQ(drain_to_eof(peers[i], 5000), 0);
        close(peers[i]);
    }
    expect_quiet(100);
    CHECK(!tfs_listener_shutdown(l));
    struct tfs_completion done = next_completion(5000);
    CHECK_EQ(done.type, TFS_LISTENER_SHUTDOWN);
    CHECK(done.listener == l && done.cookie == &cookie);
    expect_quiet(100);
    for (int port = p1; port; port = port == p1 ? p2 : 0) {
        int fd = peer_socket(0);
        struct sockaddr_in to = loopback((uint16_t)port);
        CHECK(connect(fd, (struct sockaddr *)&to, sizeof(to)) < 0 && errno == ECONNREFUSED);
        close(fd);
    }

    /* A failed bind rolls back; shutdown without binds still completes. */
    uint16_t taken;
    int occupied = linux_listener(4, &taken);
    CHECK(!tfs_listener_create(net, &cookie, &l));
    a = loopback(taken);
    CHECK_EQ(tfs_listener_bind(l, (struct sockaddr *)&a, sizeof(a)), -EADDRINUSE);
    struct sockaddr_un unix_address = { .sun_family = AF_UNIX };
    CHECK_EQ(tfs_listener_bind(l, (struct sockaddr *)&unix_address, sizeof(unix_address)), -EAFNOSUPPORT);
    CHECK_EQ(tfs_listener_start(l), -EINVAL);
    CHECK(!tfs_listener_shutdown(l));
    CHECK_EQ(tfs_listener_shutdown(l), -EALREADY);
    done = next_completion(5000);
    CHECK(done.type == TFS_LISTENER_SHUTDOWN && done.listener == l);
    expect_quiet(50);
    close(occupied);
    pass("listener", "binds=2 accepted=%d owner_mask=%#x bind_after_start=-EINVAL addrinuse_rollback=ok", PEERS, mask);
}

static void test_read_write_eof(struct tfs_listener *l, void *cookie, uint16_t port)
{
    int peer;
    struct tfs_conn *conn = accept_from(l, cookie, port, 0, &peer);
    struct iovec iov[3] = { { "pi", 2 }, { "", 0 }, { "ng", 2 } };
    engine_write(conn, iov, 3, 4);
    char buffer[16];
    CHECK_EQ(recv(peer, buffer, 4, MSG_WAITALL), 4);
    CHECK(!memcmp(buffer, "ping", 4));
    engine_write(conn, NULL, 0, 0);
    CHECK_EQ(send(peer, "pong!", 5, 0), 5);
    engine_read_exact(conn, buffer, 5);
    CHECK(!memcmp(buffer, "pong!", 5));
    CHECK(!shutdown(peer, SHUT_WR));
    for (int i = 0; i < 2; ++i) {
        static char cookie_eof;
        CHECK(!tfs_conn_read(conn, buffer, sizeof(buffer), &cookie_eof));
        struct tfs_completion c = next_completion(5000);
        CHECK(c.type == TFS_READ && c.cookie == &cookie_eof);
        CHECK_EQ(c.result, 0);
    }
    CHECK_EQ(tfs_conn_read(conn, buffer, 0, NULL), -EINVAL);
    tfs_conn_close(conn);
    CHECK_EQ(drain_to_eof(peer, 5000), 0);
    close(peer);
    expect_quiet(50);
    pass("read-write-eof", "slices=3 eof_reads=2");
}

/* A connection with a read and a 64 MB write pending against a peer that
 * neither sends nor reads. */
static struct tfs_conn *stall(struct tfs_listener *l, void *cookie, uint16_t port, int *peer,
                              char *buffer, size_t length, char *big, void *read_cookie, void *write_cookie)
{
    struct tfs_conn *conn = accept_from(l, cookie, port, 4096, peer);
    CHECK(!tfs_conn_read(conn, buffer, length, read_cookie));
    CHECK_EQ(tfs_conn_read(conn, buffer, length, NULL), -EBUSY);
    struct iovec iov = { big, BIG_WRITE };
    CHECK(!tfs_conn_write(conn, &iov, 1, write_cookie));
    CHECK_EQ(tfs_conn_write(conn, &iov, 1, NULL), -EBUSY);
    expect_quiet(200);
    return conn;
}
static void expect_cancelled(struct tfs_conn *conn, void *read_cookie, void *write_cookie, int64_t result)
{
    struct tfs_completion c[2];
    collect(c, 2, 5000);
    int reads = 0, writes = 0;
    for (int i = 0; i < 2; ++i) {
        CHECK(c[i].conn == conn);
        CHECK_EQ(c[i].result, result);
        if (c[i].type == TFS_READ) { CHECK(c[i].cookie == read_cookie); ++reads; }
        else { CHECK_EQ(c[i].type, TFS_WRITE); CHECK(c[i].cookie == write_cookie); ++writes; }
    }
    CHECK(reads == 1 && writes == 1);
    expect_quiet(200);
}
static void test_close_pending(struct tfs_listener *l, void *cookie, uint16_t port, char *big)
{
    static char read_cookie, write_cookie, buffer[64];
    int peer;
    struct tfs_conn *conn = stall(l, cookie, port, &peer, buffer, sizeof(buffer), big, &read_cookie, &write_cookie);
    tfs_conn_close(conn);
    expect_cancelled(conn, &read_cookie, &write_cookie, -ECANCELED);
    size_t received = drain_to_eof(peer, 10000);
    close(peer);
    pass("close-pending", "read=-ECANCELED write=-ECANCELED once_each peer_received=%zu", received);
}
static void test_shutdown_pending(struct tfs_listener *l, void *cookie, uint16_t port, char *big)
{
    static char read_cookie, write_cookie, buffer[64];
    int peer;
    struct tfs_conn *conn = stall(l, cookie, port, &peer, buffer, sizeof(buffer), big, &read_cookie, &write_cookie);
    CHECK(!tfs_conn_shutdown(conn));
    expect_cancelled(conn, &read_cookie, &write_cookie, -ECANCELED);
    struct iovec iov = { big, 1 };
    CHECK_EQ(tfs_conn_read(conn, buffer, sizeof(buffer), NULL), -ESHUTDOWN);
    CHECK_EQ(tfs_conn_write(conn, &iov, 1, NULL), -ESHUTDOWN);
    CHECK(!tfs_conn_shutdown(conn));
    expect_quiet(100);
    /* The peer gets the bytes already queued, then end of stream. */
    size_t received = drain_to_eof(peer, 10000);
    CHECK(received < BIG_WRITE);
    tfs_conn_close(conn);
    expect_quiet(100);
    close(peer);
    pass("shutdown-pending", "read=-ECANCELED write=-ECANCELED once_each later=-ESHUTDOWN peer_received=%zu", received);
}

static unsigned char pattern(size_t offset)
{
    return (unsigned char)(offset * 131 + (offset >> 9) * 7 + (offset >> 17));
}
struct slow_reader { int fd; size_t received; int ok; };
static void *slow_reader_main(void *arg)
{
    struct slow_reader *r = arg;
    static unsigned char chunk[1000];
    usleep(100000);
    for (unsigned reads = 0;; ++reads) {
        ssize_t n = recv(r->fd, chunk, sizeof(chunk), 0);
        if (n <= 0) { r->ok = n == 0; return NULL; }
        for (ssize_t i = 0; i < n; ++i)
            if (chunk[i] != pattern(r->received + (size_t)i)) { r->ok = 0; return NULL; }
        r->received += (size_t)n;
        if (reads % 64 == 63) usleep(200);
    }
}
static void test_partial_writes(struct tfs_listener *l, void *cookie, uint16_t port, char *big)
{
    const size_t total = 16u << 20;
    for (size_t i = 0; i < total; ++i) big[i] = (char)pattern(i);
    enum { MAX_SLICES = 16384 };
    struct iovec *iov = calloc(MAX_SLICES, sizeof(*iov));
    CHECK(iov);
    int count = 0;
    for (size_t offset = 0; offset < total; ++count) {
        CHECK(count < MAX_SLICES);
        size_t size = 1 + ((size_t)count * 7919) % 8191;
        if (size > total - offset) size = total - offset;
        iov[count] = (struct iovec){ big + offset, size };
        offset += size;
    }
    int peer;
    struct tfs_conn *conn = accept_from(l, cookie, port, 4096, &peer);
    struct slow_reader reader = { .fd = peer };
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, slow_reader_main, &reader));
    double start = seconds();
    int half = count / 2;
    size_t first = 0;
    for (int i = 0; i < half; ++i) first += iov[i].iov_len;
    engine_write(conn, iov, half, (int64_t)first);
    engine_write(conn, iov + half, count - half, (int64_t)(total - first));
    double elapsed = seconds() - start;
    tfs_conn_close(conn);
    CHECK(!pthread_join(thread, NULL));
    CHECK(reader.ok);
    CHECK_EQ(reader.received, total);
    close(peer);
    expect_quiet(50);
    free(iov);
    pass("partial-writes", "bytes=%zu slices=%d writes=2 peer_rcvbuf=4096 elapsed_s=%.3f", total, count, elapsed);
}

static void test_connect(void)
{
    static char cookie;
    uint64_t id;
    uint16_t port;
    int server = linux_listener(64, &port);
    struct sockaddr_in to = loopback(port);

    /* Success, on every owner in turn. */
    unsigned mask = 0, rounds = 2 * owners;
    for (unsigned i = 0; i < rounds; ++i) {
        CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), 5000, &cookie, &id));
        struct tfs_completion c = next_completion(5000);
        CHECK(c.type == TFS_CONNECT && c.cookie == &cookie && c.connect_id == id);
        CHECK_EQ(c.result, 0);
        CHECK(c.conn && c.local_length && c.peer_length);
        CHECK_EQ(port_of(&c.peer), port);
        ++connected_total;
        mask |= 1u << tfs_conn_owner(c.conn);
        int accepted = accept(server, NULL, NULL);
        CHECK(accepted >= 0);
        struct sockaddr_in remote;
        socklen_t length = sizeof(remote);
        CHECK(!getpeername(accepted, (struct sockaddr *)&remote, &length));
        CHECK_EQ(ntohs(remote.sin_port), port_of(&c.local));
        struct iovec iov = { "hello", 5 };
        engine_write(c.conn, &iov, 1, 5);
        char buffer[8];
        CHECK_EQ(recv(accepted, buffer, 5, MSG_WAITALL), 5);
        CHECK_EQ(send(accepted, "world", 5, 0), 5);
        engine_read_exact(c.conn, buffer, 5);
        CHECK(!memcmp(buffer, "world", 5));
        CHECK_EQ(tfs_net_cancel_connect(net, id), 0);
        tfs_conn_close(c.conn);
        close(accepted);
    }
    if (owners <= 16) CHECK_EQ(mask, (1u << owners) - 1);
    close(server);
    expect_quiet(50);

    /* Refused: bound but not listening. */
    int bound = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in any = loopback(0);
    CHECK(bound >= 0 && !bind(bound, (struct sockaddr *)&any, sizeof(any)));
    to = loopback(local_port(bound));
    for (unsigned i = 0; i < owners; ++i) {
        CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), 5000, &cookie, &id));
        struct tfs_completion c = next_completion(5000);
        CHECK(c.type == TFS_CONNECT && c.connect_id == id && !c.conn);
        CHECK_EQ(c.result, -ECONNREFUSED);
    }
    close(bound);

    /* A full accept queue drops further SYNs: timeout and cancel. */
    server = linux_listener(0, &port);
    to = loopback(port);
    int filler = peer_connect(port, 0);
    double start = seconds();
    CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), 300, &cookie, &id));
    struct tfs_completion c = next_completion(5000);
    double waited = seconds() - start;
    CHECK(c.type == TFS_CONNECT && c.connect_id == id && !c.conn);
    CHECK_EQ(c.result, -ETIMEDOUT);
    CHECK(waited >= 0.25 && waited < 3.0);
    uint64_t ids[8];
    for (unsigned i = 0; i < 8; ++i)
        CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), -1, &cookie, &ids[i]));
    CHECK_EQ(tfs_net_cancel_connect(net, ids[0]), 1);
    expect_quiet(300);
    for (unsigned i = 0; i < 8; ++i) CHECK_EQ(tfs_net_cancel_connect(net, ids[i]), i ? 1 : 0);
    CHECK_EQ(tfs_net_cancel_connect(net, ids[7] + 1000), 0);
    expect_quiet(300);
    close(filler);
    close(server);
    pass("connect", "ok=%u owner_mask=%#x refused=%u timeout_s=%.3f cancelled=8", rounds, mask, owners, waited);
}

struct flood { uint16_t port; _Atomic int stop; int fds[512]; int count; };
static void *flood_main(void *arg)
{
    struct flood *f = arg;
    while (!atomic_load(&f->stop) && f->count < 512) {
        int fd = peer_socket(0);
        struct sockaddr_in to = loopback(f->port);
        if (connect(fd, (struct sockaddr *)&to, sizeof(to))) {
            CHECK(errno == ECONNREFUSED || errno == ECONNRESET);
            close(fd);
            break;
        }
        f->fds[f->count++] = fd;
    }
    return NULL;
}
static void test_listener_shutdown_order(void)
{
    static char cookie;
    struct flood flood = { 0 };
    struct tfs_listener *l = start_listener(&cookie, &flood.port);
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, flood_main, &flood));
    static struct tfs_conn *conns[512];
    int accepted = 0, before = 0;
    while (accepted < 20) {
        struct tfs_completion c = next_completion(5000);
        check_accept(&c, l, &cookie);
        conns[accepted++] = c.conn;
    }
    CHECK(!tfs_listener_shutdown(l));
    before = accepted;
    for (;;) {
        struct tfs_completion c = next_completion(5000);
        if (c.type == TFS_LISTENER_SHUTDOWN) { CHECK(c.listener == l && c.cookie == &cookie); break; }
        check_accept(&c, l, &cookie);
        conns[accepted++] = c.conn;
    }
    /* Nothing of this listener may follow its shutdown completion. */
    expect_quiet(300);
    atomic_store(&flood.stop, 1);
    CHECK(!pthread_join(thread, NULL));
    expect_quiet(100);
    for (int i = 0; i < accepted; ++i) tfs_conn_close(conns[i]);
    for (int i = 0; i < flood.count; ++i) close(flood.fds[i]);
    expect_quiet(50);
    pass("listener-shutdown-order", "accepts_before_shutdown_call=%d accepts_after_call=%d connected_peers=%d shutdown_last=yes",
         before, accepted - before, flood.count);
}

struct stats_sum { unsigned long long accepted, connected, received, sent; unsigned owners; };
/* Exact shape: {"backend": "<name>", "owners": [{4 counters}, ...]}\n */
static int parse_stats(const char *text, struct stats_sum *sum)
{
    char prefix[128];
    snprintf(prefix, sizeof(prefix), "{\"backend\": \"%s\", \"owners\": [", tfs_backend_name());
    if (strncmp(text, prefix, strlen(prefix))) return 0;
    const char *p = text + strlen(prefix);
    memset(sum, 0, sizeof(*sum));
    for (;;) {
        unsigned long long a, c, r, s;
        int used = -1;
        sscanf(p, "{\"accepted\": %llu, \"connected\": %llu, \"received_bytes\": %llu, \"sent_bytes\": %llu}%n",
               &a, &c, &r, &s, &used);
        if (used < 0) return 0;
        sum->accepted += a; sum->connected += c; sum->received += r; sum->sent += s;
        ++sum->owners;
        p += used;
        if (!strncmp(p, ", ", 2)) { p += 2; continue; }
        return !strcmp(p, "]}\n");
    }
}
static int read_file(const char *path, char *buffer, size_t size, ino_t *inode)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    CHECK(!fstat(fd, &st));
    if (inode) *inode = st.st_ino;
    size_t length = 0;
    for (ssize_t n; (n = read(fd, buffer + length, size - 1 - length)) > 0;) length += (size_t)n;
    buffer[length] = '\0';
    close(fd);
    return (int)length;
}
static int directory_entries(const char *path)
{
    char directory[512];
    snprintf(directory, sizeof(directory), "%s", path);
    *strrchr(directory, '/') = '\0';
    DIR *d = opendir(directory);
    CHECK(d);
    int count = 0;
    for (struct dirent *e; (e = readdir(d));) count += e->d_name[0] != '.';
    closedir(d);
    return count;
}
static void check_stats_now(const struct stats_sum *file)
{
    struct tfs_owner_stats s[64];
    CHECK_EQ(tfs_net_stats(net, s, 64), owners);
    struct stats_sum live = { 0 };
    for (unsigned i = 0; i < owners && i < 64; ++i) {
        live.accepted += s[i].accepted; live.connected += s[i].connected;
        live.received += s[i].received_bytes; live.sent += s[i].sent_bytes;
    }
    CHECK_EQ(live.accepted, accepted_total);
    CHECK_EQ(live.connected, connected_total);
    if (file) {
        CHECK_EQ(file->owners, owners);
        CHECK_EQ(file->accepted, live.accepted);
        CHECK_EQ(file->connected, live.connected);
        CHECK_EQ(file->received, live.received);
        CHECK_EQ(file->sent, live.sent);
    }
}
static void test_stats(void)
{
    static char text[65536];
    struct stats_sum sum;
    ino_t inode, last = 0;
    int reads = 0, rewrites = 0, clean = 0;
    double start = seconds();
    usleep(600000);  /* traffic of earlier tests has settled into the file */
    while (seconds() - start < 3.1) {
        int length = read_file(stats_path, text, sizeof(text), &inode);
        CHECK(length > 0);
        if (!parse_stats(text, &sum)) {
            fprintf(stderr, "malformed stats file: %s\n", text);
            abort();
        }
        ++reads;
        if (inode != last) { rewrites += last != 0; last = inode; }
        clean += directory_entries(stats_path) == 1;
        usleep(2000);
    }
    /* Rewritten by rename at least once per second: inodes change. */
    CHECK(rewrites >= 2);
    CHECK(clean > 0);
    check_stats_now(&sum);
    pass("stats-file", "reads=%d rewrites=%d accepted=%llu connected=%llu received=%llu sent=%llu",
         reads, rewrites, sum.accepted, sum.connected, sum.received, sum.sent);
}

struct waiter { struct tfs_net *net; int result, completions; };
static void *waiter_main(void *arg)
{
    struct waiter *w = arg;
    struct tfs_completion c[8];
    int n;
    while ((n = tfs_net_wait(w->net, c, 8, -1)) > 0) w->completions += n;
    w->result = n;
    return NULL;
}
static void test_destroy_live(char *big)
{
    static char cookie, buffers[3][64];
    uint16_t port, server_port, full_port;
    struct tfs_listener *l = start_listener(&cookie, &port);
    int peers[3];
    for (int i = 0; i < 3; ++i) {
        struct tfs_conn *conn = accept_from(l, &cookie, port, 0, &peers[i]);
        CHECK(!tfs_conn_read(conn, buffers[i], sizeof(buffers[i]), NULL));
    }
    int server = linux_listener(4, &server_port);
    struct sockaddr_in to = loopback(server_port);
    uint64_t id;
    CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), -1, &cookie, &id));
    struct tfs_completion c = next_completion(5000);
    CHECK(c.type == TFS_CONNECT && !c.result);
    ++connected_total;
    int writer_peer = accept(server, NULL, NULL);
    CHECK(writer_peer >= 0);
    struct iovec iov = { big, BIG_WRITE };
    CHECK(!tfs_conn_write(c.conn, &iov, 1, NULL));
    int full = linux_listener(0, &full_port);
    int filler = peer_connect(full_port, 0);
    to = loopback(full_port);
    CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), -1, &cookie, &id));
    expect_quiet(100);
    /* One completion left undelivered, then a blocked waiter. */
    CHECK_EQ(send(peers[0], "x", 1, 0), 1);
    usleep(100000);
    struct waiter w = { .net = net };
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, waiter_main, &w));
    usleep(100000);
    check_stats_now(NULL);

    CHECK_EQ(tfs_net_destroy(net), 0);
    CHECK(!pthread_join(thread, NULL));
    CHECK_EQ(w.result, -ECANCELED);
    for (int i = 0; i < 3; ++i) {
        CHECK_EQ(drain_to_eof(peers[i], 5000), 0);
        close(peers[i]);
    }
    size_t received = drain_to_eof(writer_peer, 10000);
    CHECK(received < BIG_WRITE);
    close(writer_peer);
    int fd = peer_socket(0);
    to = loopback(port);
    CHECK(connect(fd, (struct sockaddr *)&to, sizeof(to)) < 0 && errno == ECONNREFUSED);
    close(fd);
    close(filler);
    close(full);
    close(server);

    static char text[65536];
    struct stats_sum sum;
    CHECK(read_file(stats_path, text, sizeof(text), NULL) > 0);
    CHECK(parse_stats(text, &sum));
    CHECK_EQ(sum.owners, owners);
    CHECK_EQ(sum.accepted, accepted_total);
    CHECK_EQ(sum.connected, connected_total);
    CHECK_EQ(directory_entries(stats_path), 1);
    net = NULL;
    pass("destroy-live", "conns=4 pending_reads=3 pending_write=1 pending_connect=1 listener=started waiter=-ECANCELED dequeued_by_waiter=%d final_stats=ok",
         w.completions);
}

static void test_release_waiters(void)
{
    struct tfs_net_config cfg;
    tfs_net_config_default(&cfg);
    cfg.owners = owners;
    cfg.max_connections = 64;
    CHECK(!tfs_net_create(&net, &cfg));
    struct waiter w = { .net = net };
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, waiter_main, &w));
    usleep(100000);
    tfs_net_release_waiters(net);
    CHECK(!pthread_join(thread, NULL));
    CHECK_EQ(w.result, -ECANCELED);
    CHECK_EQ(w.completions, 0);
    struct tfs_completion c;
    double start = seconds();
    CHECK_EQ(tfs_net_wait(net, &c, 1, -1), -ECANCELED);
    CHECK(seconds() - start < 0.5);
    /* Queued completions are still delivered after the release. */
    int bound = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in any = loopback(0);
    CHECK(bound >= 0 && !bind(bound, (struct sockaddr *)&any, sizeof(any)));
    struct sockaddr_in to = loopback(local_port(bound));
    uint64_t id;
    CHECK(!tfs_net_connect(net, (struct sockaddr *)&to, sizeof(to), 1000, NULL, &id));
    int n;
    start = seconds();
    while ((n = tfs_net_wait(net, &c, 1, -1)) == -ECANCELED && seconds() - start < 5) usleep(1000);
    CHECK_EQ(n, 1);
    CHECK(c.type == TFS_CONNECT && c.connect_id == id && c.result == -ECONNREFUSED);
    close(bound);
    CHECK_EQ(tfs_net_destroy(net), 0);
    net = NULL;
    pass("release-waiters", "blocked=-ECANCELED later=-ECANCELED queued_still_delivered=yes");
}

static int entry(int argc, char **argv)
{
    CHECK(argc == 3);
    cpu_set_t cpus;
    CHECK(!sched_getaffinity(0, sizeof(cpus), &cpus));
    CHECK(CPU_EQUAL(&cpus, &caller_cpus));
    owners = (unsigned)atoi(argv[1]);
    stats_path = argv[2];
    CHECK(owners >= 1);
    test_config();
    test_cpu_base();

    struct tfs_net_config cfg;
    tfs_net_config_default(&cfg);
    cfg.owners = owners;
    cfg.max_connections = 1024;
    cfg.stats_path = stats_path;
    CHECK(!tfs_net_create(&net, &cfg));
    CHECK_EQ(tfs_net_owners(net), owners);
    /* without a CPU base, every owner keeps the caller's CPUs */
    cpu_set_t *owner_set = calloc(owners, sizeof(*owner_set));
    CHECK(owner_set);
    owner_cpus(owner_set, owners);
    for (unsigned i = 0; i < owners; ++i) CHECK(CPU_EQUAL(&owner_set[i], &caller_cpus));
    free(owner_set);
    pass("owner-names", "tfs_owner_0..%u on the caller's %d CPUs", owners - 1, CPU_COUNT(&caller_cpus));
    char *big = malloc(BIG_WRITE);
    CHECK(big);
    memset(big, 'b', BIG_WRITE);

    test_listener();
    static char cookie;
    uint16_t port;
    struct tfs_listener *l = start_listener(&cookie, &port);
    test_read_write_eof(l, &cookie, port);
    test_close_pending(l, &cookie, port, big);
    test_shutdown_pending(l, &cookie, port, big);
    test_partial_writes(l, &cookie, port, big);
    CHECK(!tfs_listener_shutdown(l));
    struct tfs_completion c = next_completion(5000);
    CHECK(c.type == TFS_LISTENER_SHUTDOWN && c.listener == l);
    test_connect();
    test_listener_shutdown_order();
    test_stats();
    memset(big, 'b', BIG_WRITE);
    test_destroy_live(big);
    test_release_waiters();
    free(big);
    printf("PASS all backend=%s owners=%u tests=%d accepted=%llu connected=%llu\n",
           tfs_backend_name(), owners, passed, accepted_total, connected_total);
    return 0;
}

int main(int argc, char **argv)
{
    alarm(300);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    CHECK(!sched_getaffinity(0, sizeof(caller_cpus), &caller_cpus));
    CHECK_EQ(tfs_backend_run(argc, argv, NULL), -EINVAL);
    return tfs_backend_run(argc, argv, entry);
}
