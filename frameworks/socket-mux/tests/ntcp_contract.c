/* Further cases of the ntcp backend's contract through mux_* calls, one
 * process per case (argv[1]). As in ntcp_loopback.c, owner 0 (CLIENT) and
 * owner 1 (SERVER) are two pthreads of this process joined by the shim's
 * in-process datagram link ("loopback-pair"); no DPDK initialization, no
 * hardware. A watchdog fails a hang. */
#include <socket_mux.h>
#include <stack_exec.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLIENT "198.18.0.1"
#define SERVER "198.18.0.2"
#define PORT 5000
#define CLOSED_PORT 5001
#define WATCHDOG_SECONDS 60
#define RULE "ntcp runs exactly its configured owners"
#define TAG 0x7a6b5c4d3e2f1001ull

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
/* A mux_* call that is refused with some errno: never a faked success. */
#define REFUSED(call)                                                          \
    do {                                                                       \
        errno = 0;                                                             \
        long got_ = (long)(call);                                              \
        if (got_ != -1 || errno == 0) {                                        \
            fprintf(stderr, "%s:%d: %s = %ld, errno %d: not refused\n",        \
                    __FILE__, __LINE__, #call, got_, errno);                   \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

static void watchdog(int signal)
{
    (void)signal;
    static const char message[] = "ntcp_contract: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(EXIT_FAILURE);
}

static long long now_ms(void)
{
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static struct sockaddr_in address(const char *ip, int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}

/* ---- the two owners ---------------------------------------------------- */

static atomic_int stage;
static pthread_barrier_t done;
static char config_path[4096];

static void advance(int to) { atomic_store(&stage, to); }
/* Drive this owner until the peer reached `want`. */
static void await_driving(int want)
{
    while (atomic_load(&stage) < want) {
        CHECK(mux_sync() == 0);
        usleep(50);
    }
}
/* Wait for the peer without a single mux_* call. */
static void await_quiet(int want)
{
    while (atomic_load(&stage) < want) usleep(50);
}

static void become(int index)
{
    BACKEND_THREAD_INITIALIZER init = {.index = index};
    CHECK(mux_thread_init(&init) == 0);
    CHECK(mux_getcpu_index() == index);
}
static void retire(void)
{
    pthread_barrier_wait(&done);
    CHECK(mux_ntcp_worker_fini() == 0);
}

static void write_text(char *path, size_t size, const char *text, size_t n)
{
    const char *tmp = getenv("TMPDIR");
    snprintf(path, size, "%s/ntcp-contract-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    int file = mkstemp(path);
    CHECK(file >= 0);
    for (size_t written = 0; written < n;) {
        ssize_t rc = write(file, text + written, n - written);
        CHECK(rc > 0);
        written += (size_t)rc;
    }
    CHECK(close(file) == 0);
}
/* The two-owner loopback configuration, plus `extra` members. */
static void write_config(const char *extra)
{
    char text[1024];
    int n = snprintf(text, sizeof text,
                     "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"owners\": 1,\n"
                     " \"peer\": \"" SERVER "\",\n"
                     " \"prefix_len\": 24, \"mtu\": 1500, \"max_connections\": 16,\n"
                     " \"rmem_max\": 212992, \"wmem_max\": 212992%s}\n", extra);
    CHECK(n > 0 && (size_t)n < sizeof text);
    write_text(config_path, sizeof config_path, text, (size_t)n);
    CHECK(setenv("NTCP_MUX_CONFIG", config_path, 1) == 0);
}
static void init_pair(const char *extra)
{
    write_config(extra);
    char program[] = "ntcp_contract";
    struct mux_initializer init = {.program = program};
    CHECK(mux_init(&init) == 0);
}
static void run_owners(void *(*owner0)(void *), void *(*owner1)(void *))
{
    CHECK(pthread_barrier_init(&done, NULL, 2) == 0);
    pthread_t threads[2];
    CHECK(pthread_create(&threads[0], NULL, owner0, NULL) == 0);
    CHECK(pthread_create(&threads[1], NULL, owner1, NULL) == 0);
    for (int i = 0; i < 2; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&done) == 0);
}
static void fini_pair(void)
{
    CHECK(mux_fini() == 0);
    CHECK(unlink(config_path) == 0);
}

static void set_nodelay(int fd)
{
    int one = 1;
    CHECK(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
}
/* A nonblocking listener on the server's address. */
static int listen_on(int port)
{
    int one = 1;
    int l = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(l >= 0);
    CHECK(mux_setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    struct sockaddr_in local = address(SERVER, port);
    CHECK(mux_bind(l, (struct sockaddr *)&local, sizeof local) == 0);
    CHECK(mux_listen(l, 16) == 0);
    return l;
}
/* The next connection of a nonblocking listener: nonblocking, TCP_NODELAY. */
static int accept_one(int l)
{
    for (;;) {
        int c = mux_accept(l, NULL, NULL);
        if (c >= 0) {
            set_nodelay(c);
            CHECK(mux_fcntl(c, F_SETFL, O_NONBLOCK) == 0);
            return c;
        }
        CHECK(errno == EAGAIN);
        CHECK(mux_sync() == 0);
        usleep(50);
    }
}
/* A blocking connect to the server; the socket is then nonblocking. */
static int connect_to(int port)
{
    int s = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0);
    set_nodelay(s);
    struct sockaddr_in remote = address(SERVER, port);
    CHECK(mux_connect(s, (struct sockaddr *)&remote, sizeof remote) == 0);
    CHECK(mux_fcntl(s, F_SETFL, O_NONBLOCK) == 0);
    return s;
}
static void read_exact(int fd, char *buffer, size_t n)
{
    for (size_t got = 0; got < n;) {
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
/* The events of `tag` in one epoll_wait; 0 if it was not reported. */
static uint32_t wait_for(int ep, uint64_t tag, int timeout)
{
    struct epoll_event events[8];
    int n = mux_epoll_wait(ep, events, 8, timeout);
    CHECK(n >= 0 && n <= 8);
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

/* ---- api: every mux_* links, one DPDK and no librte_* shared object ---- */

typedef void (*any_function)(void);
#define F(f) (any_function)(f)
/* socket_mux.h's lifecycle, socket and notification API and ntcp.h's: one
 * missing definition is a link error of this program. */
static any_function volatile mux_api[] = {
    F(mux_init), F(mux_fini), F(mux_thread_init), F(mux_listen_postprocess),
    F(mux_listen_epoll_postprocess), F(mux_epoll_timeout), F(mux_sync),
    F(mux_socket), F(mux_close), F(mux_socket_release), F(mux_socket_acquire),
    F(mux_socket_discard), F(mux_shutdown), F(mux_bind), F(mux_connect),
    F(mux_listen), F(mux_accept), F(mux_fcntl), F(mux_getsockopt),
    F(mux_setsockopt), F(mux_getsockname), F(mux_remote_getsockname),
    F(mux_getpeername), F(mux_getcpu_index), F(mux_getcpu),
    F(mux_setport_affinity), F(mux_epoll_create), F(mux_epoll_create1),
    F(mux_epoll_ctl), F(mux_epoll_wait), F(mux_poll), F(mux_select),
    F(mux_socket_process_error), F(mux_read), F(mux_recv), F(mux_readv),
    F(mux_recvfrom), F(mux_recvmsg), F(mux_write), F(mux_writev), F(mux_send),
    F(mux_sendto), F(mux_sendmsg), F(mux_ntcp_owners), F(mux_ntcp_worker_fini),
};
static int no_dpdk_object(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    const char *name = info->dlpi_name ? info->dlpi_name : "";
    if (strstr(name, "librte_") || strstr(name, "libdpdk")) {
        fprintf(stderr, "a DPDK shared object is loaded: %s\n", name);
        exit(EXIT_FAILURE);
    }
    return 0;
}
static void case_api(void)
{
    for (size_t i = 0; i < sizeof mux_api / sizeof mux_api[0]; ++i) CHECK(mux_api[i]);
    /* The shim's static DPDK is the only one: nothing loads another. */
    dl_iterate_phdr(no_dpdk_object, NULL);
}

/* ---- config: malformed configurations fail with an errno, no abort ----- */

/* mux_init in a child of its own: its errno, or 100 for success. A signal
 * (a Rust panic aborts) fails the case. */
static int init_in_child(const char *what, const char *path)
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        alarm(WATCHDOG_SECONDS);
        if (setenv("NTCP_MUX_CONFIG", path, 1)) _exit(101);
        char program[] = "ntcp_contract";
        struct mux_initializer init = {.program = program};
        errno = 0;
        int rc = mux_init(&init);
        _exit(rc == 0 ? 100 : errno > 0 && errno < 100 ? errno : 102);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (!WIFEXITED(status)) {
        fprintf(stderr, "mux_init with %s: killed by signal %d\n", what,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
        exit(EXIT_FAILURE);
    }
    return WEXITSTATUS(status);
}
static void expect_init(const char *what, const char *path, int expected)
{
    int got = init_in_child(what, path);
    if (got != expected) {
        fprintf(stderr, "mux_init with %s: %d (100: success), not %d\n", what, got, expected);
        exit(EXIT_FAILURE);
    }
}
static void expect_text(const char *what, const char *text, size_t n, int expected)
{
    char path[4096];
    write_text(path, sizeof path, text, n);
    expect_init(what, path, expected);
    CHECK(unlink(path) == 0);
}
#define ADDRESSES "\"address\": \"" CLIENT "\", \"owners\": 1, \"peer\": \"" SERVER "\""
#define REST "\"prefix_len\": 24, \"mtu\": 1500, \"max_connections\": 16"
static void case_config(void)
{
    static const struct { const char *what, *text; } malformed[] = {
        {"an empty file", ""},
        {"truncated JSON", "{\"io\": \"loopback-pair\", " ADDRESSES ","},
        {"an array", "[]"},
        {"no io", "{" ADDRESSES ", " REST "}"},
        {"an unknown io", "{\"io\": \"carrier-pigeon\", " ADDRESSES ", " REST "}"},
        {"an io that is no string", "{\"io\": 1, " ADDRESSES ", " REST "}"},
        {"no address", "{\"io\": \"loopback-pair\", \"owners\": 1, \"peer\": \"" SERVER "\", " REST "}"},
        {"the former address list",
         "{\"io\": \"loopback-pair\", \"addresses\": [\"" CLIENT "\", \"" SERVER "\"], " REST "}"},
        {"no owners", "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"peer\": \"" SERVER "\", "
         REST "}"},
        {"zero owners", "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"owners\": 0, \"peer\": \""
         SERVER "\", " REST "}"},
        {"loopback-pair without a peer",
         "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"owners\": 1, " REST "}"},
        {"loopback-pair with a pci",
         "{\"io\": \"loopback-pair\", \"pci\": \"0000:00:03.0\", " ADDRESSES ", " REST "}"},
        {"a malformed address",
         "{\"io\": \"loopback-pair\", \"address\": \"" CLIENT "\", \"owners\": 1, \"peer\": \"198.18.0.256\", "
         REST "}"},
        {"prefix_len 33",
         "{\"io\": \"loopback-pair\", " ADDRESSES
         ", \"prefix_len\": 33, \"mtu\": 1500, \"max_connections\": 16}"},
    };
    /* The harness itself: a well-formed configuration initializes. */
    write_config("");
    expect_init("the loopback configuration", config_path, 100);
    CHECK(unlink(config_path) == 0);

    for (size_t i = 0; i < sizeof malformed / sizeof malformed[0]; ++i)
        expect_text(malformed[i].what, malformed[i].text, strlen(malformed[i].text), EINVAL);

    /* Very large inputs: a megabyte of nesting, a megabyte-long io. */
    size_t big = 1u << 20;
    char *text = malloc(big + 64);
    CHECK(text);
    memset(text, '[', big);
    expect_text("a megabyte of nested arrays", text, big, EINVAL);
    int n = snprintf(text, 64, "{\"io\": \"");
    memset(text + n, 'a', big);
    memcpy(text + n + big, "\"}", 2);
    expect_text("a megabyte-long io", text, (size_t)n + big + 2, EINVAL);
    free(text);

    /* Errnos of reading the file (some errno: reading it is the failure). */
    static const char binary[] = "\xff\xfe\xfd";
    char path[4096];
    write_text(path, sizeof path, binary, sizeof binary - 1);
    int got = init_in_child("bytes that are not UTF-8", path);
    CHECK(got != 100 && got != 102 && got != 101);
    CHECK(unlink(path) == 0);
    char missing[4096];
    write_text(missing, sizeof missing, "", 0);
    CHECK(unlink(missing) == 0);
    expect_init("a missing file", missing, ENOENT);
    got = init_in_child("a directory", "/");
    CHECK(got != 100 && got != 102 && got != 101);
}

/* ---- errors: refusals with an errno, the rule on stderr, no panic ------- */

static char captured[8192];
static long captured_rc;
static int captured_errno;
static int capture_pipe[2], capture_saved;
static void capture_begin(void)
{
    fflush(stderr);
    CHECK(pipe(capture_pipe) == 0);
    capture_saved = dup(STDERR_FILENO);
    CHECK(capture_saved >= 0);
    CHECK(dup2(capture_pipe[1], STDERR_FILENO) == STDERR_FILENO);
    CHECK(close(capture_pipe[1]) == 0);
}
static void capture_end(void)
{
    fflush(stderr);
    CHECK(dup2(capture_saved, STDERR_FILENO) == STDERR_FILENO);
    CHECK(close(capture_saved) == 0);
    size_t got = 0;
    ssize_t rc;
    while (got < sizeof captured - 1 &&
           (rc = read(capture_pipe[0], captured + got, sizeof captured - 1 - got)) > 0)
        got += (size_t)rc;
    captured[got] = 0;
    CHECK(close(capture_pipe[0]) == 0);
    fputs(captured, stderr);
}
/* Run `call` with stderr captured into `captured`. */
#define CAPTURE(call)                                                          \
    do {                                                                       \
        capture_begin();                                                       \
        errno = 0;                                                             \
        captured_rc = (long)(call);                                            \
        captured_errno = errno;                                                \
        capture_end();                                                         \
    } while (0)
#define REFUSED_BY_RULE(call)                                                  \
    do {                                                                       \
        CAPTURE(call);                                                         \
        CHECK(captured_rc == -1 && captured_errno == ENOTSUP);                 \
        CHECK(strstr(captured, RULE));                                         \
    } while (0)

/* A thread that is not an initialized owner: every network call ENOTSUP. */
static void nonowner_calls(void)
{
    char b[4] = {0};
    int one = 1;
    struct sockaddr_in a = address(SERVER, PORT);
    socklen_t n = sizeof a, m = sizeof one;
    struct epoll_event ev = {.events = EPOLLIN};
    struct iovec v = {b, sizeof b};
    struct msghdr message = {.msg_iov = &v, .msg_iovlen = 1};
    FAILS(mux_socket(AF_INET, SOCK_STREAM, 0), ENOTSUP);
    FAILS(mux_bind(0, (struct sockaddr *)&a, sizeof a), ENOTSUP);
    FAILS(mux_listen(0, 1), ENOTSUP);
    FAILS(mux_accept(0, NULL, NULL), ENOTSUP);
    FAILS(mux_connect(0, (struct sockaddr *)&a, sizeof a), ENOTSUP);
    FAILS(mux_read(0, b, sizeof b), ENOTSUP);
    FAILS(mux_readv(0, &v, 1), ENOTSUP);
    FAILS(mux_recv(0, b, sizeof b, 0), ENOTSUP);
    FAILS(mux_recvmsg(0, &message, 0), ENOTSUP);
    FAILS(mux_write(0, b, sizeof b), ENOTSUP);
    FAILS(mux_writev(0, &v, 1), ENOTSUP);
    FAILS(mux_send(0, b, sizeof b, 0), ENOTSUP);
    FAILS(mux_sendmsg(0, &message, 0), ENOTSUP);
    FAILS(mux_shutdown(0, SHUT_WR), ENOTSUP);
    FAILS(mux_close(0), ENOTSUP);
    FAILS(mux_setsockopt(0, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one), ENOTSUP);
    FAILS(mux_getsockopt(0, SOL_SOCKET, SO_ERROR, &one, &m), ENOTSUP);
    FAILS(mux_getsockname(0, (struct sockaddr *)&a, &n), ENOTSUP);
    FAILS(mux_getpeername(0, (struct sockaddr *)&a, &n), ENOTSUP);
    FAILS(mux_fcntl(0, F_GETFL), ENOTSUP);
    FAILS(mux_fcntl(0, F_SETFL, O_NONBLOCK), ENOTSUP);
    FAILS(mux_epoll_create(1), ENOTSUP);
    FAILS(mux_epoll_create1(0), ENOTSUP);
    FAILS(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, &ev), ENOTSUP);
    FAILS(mux_epoll_wait(0, &ev, 1, 0), ENOTSUP);
    FAILS(mux_sync(), ENOTSUP);
    FAILS(mux_listen_postprocess(0), ENOTSUP);
    FAILS(mux_getcpu_index(), ENOTSUP);
    FAILS(mux_getcpu(), ENOTSUP);
    FAILS(mux_ntcp_worker_fini(), ENOTSUP);
}

/* Malformed and unsupported calls on an owner: an errno each, no abort. */
static void owner_refusals(void)
{
    char b[16] = {0};
    int one = 1, value = 0;
    socklen_t length;
    struct sockaddr_in a = address(CLIENT, 0);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = TAG}, events[4];
    struct iovec v[2] = {{b, 8}, {b + 8, 8}};
    static struct iovec many[IOV_MAX + 1];
    for (int i = 0; i <= IOV_MAX; ++i) many[i] = (struct iovec){b, 1};

    int s = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0);
    int t = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    CHECK(t >= 0 && t != s);
    int ep = mux_epoll_create1(0), nested = mux_epoll_create1(0);
    CHECK(ep >= 0 && nested >= 0);

    /* sockets */
    FAILS(mux_socket(AF_INET6, SOCK_STREAM, 0), EAFNOSUPPORT);
    FAILS(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    FAILS(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    REFUSED(mux_socket(AF_INET, SOCK_DGRAM, 0));
    REFUSED(mux_socket(AF_INET, SOCK_RAW, IPPROTO_TCP));
    /* descriptors */
    FAILS(mux_read(-1, b, 1), EBADF);
    FAILS(mux_read(4096, b, 1), EBADF);
    FAILS(mux_read(INT_MAX, b, 1), EBADF);
    FAILS(mux_write(4096, b, 1), EBADF);
    FAILS(mux_close(-1), EBADF);
    FAILS(mux_close(4096), EBADF);
    FAILS(mux_fcntl(4096, F_GETFL), EBADF);
    FAILS(mux_listen(ep, 1), ENOTSOCK);
    FAILS(mux_accept(ep, NULL, NULL), ENOTSOCK);
    /* addresses */
    FAILS(mux_bind(s, NULL, sizeof a), EFAULT);
    REFUSED(mux_bind(s, (struct sockaddr *)&a, 2));
    REFUSED(mux_bind(s, (struct sockaddr *)&a6, sizeof a6));
    FAILS(mux_connect(s, NULL, sizeof a), EFAULT);
    REFUSED(mux_connect(s, (struct sockaddr *)&a6, sizeof a6));
    length = sizeof a;
    FAILS(mux_getsockname(s, NULL, &length), EFAULT);
    FAILS(mux_getsockname(s, (struct sockaddr *)&a, NULL), EFAULT);
    length = sizeof a;
    FAILS(mux_getpeername(s, (struct sockaddr *)&a, &length), ENOTCONN);
    REFUSED(mux_accept(s, NULL, NULL));
    REFUSED(mux_shutdown(s, 7));
    /* socket options: SO_ERROR, the reuse options, TCP_NODELAY, SO_LINGER,
     * SO_RCVBUF and SO_SNDBUF only */
    length = sizeof value;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, &value, &length) == 0 && value == 0);
    FAILS(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, NULL, &length), EFAULT);
    FAILS(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, &value, NULL), EFAULT);
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) == 0);
    CHECK(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    length = sizeof value;
    CHECK(mux_getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, &length) == 0 && value == 1);
    int zero = 0;
    CHECK(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &zero, sizeof zero) == 0);
    length = sizeof value;
    CHECK(mux_getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &value, &length) == 0 && value == 0);
    REFUSED(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, NULL, sizeof one));
    REFUSED(mux_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, 0));
    /* SO_LINGER as Linux keeps it: l_onoff 0 keeps the time; a short optlen
     * is EINVAL and changes nothing */
    struct linger linger = {0, -1};
    length = sizeof linger;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_LINGER, &linger, &length) == 0 &&
          length == sizeof linger && linger.l_onoff == 0 && linger.l_linger == 0);
    linger = (struct linger){1, 0};
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger - 1), EINVAL);
    linger = (struct linger){0, 7};
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0);
    length = sizeof linger;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_LINGER, &linger, &length) == 0 &&
          linger.l_onoff == 0 && linger.l_linger == 0);
    /* SO_RCVBUF and SO_SNDBUF as Linux's: unlocked, ntcp's initial sizes
     * as Linux's memory (twice the 64 KiB window, the 64 KiB send limit);
     * set, clamped to the configuration's rmem_max and wmem_max (212992),
     * doubled, at least SOCK_MIN_RCVBUF and SOCK_MIN_SNDBUF; a short
     * optlen is EINVAL before a NULL value is EFAULT */
    length = sizeof value;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_RCVBUF, &value, &length) == 0 && value == 131072);
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_SNDBUF, &value, &length) == 0 && value == 65536);
    int request = 1 << 22;
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_RCVBUF, &request, sizeof request) == 0);
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_RCVBUF, &value, &length) == 0 && value == 425984);
    request = 1;
    CHECK(mux_setsockopt(s, SOL_SOCKET, SO_SNDBUF, &request, sizeof request) == 0);
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_SNDBUF, &value, &length) == 0 && value == 4608);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_RCVBUF, &request, sizeof request - 1), EINVAL);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_RCVBUF, NULL, sizeof request - 1), EINVAL);
    FAILS(mux_setsockopt(s, SOL_SOCKET, SO_RCVBUF, NULL, sizeof request), EFAULT);
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_RCVBUF, &value, &length) == 0 && value == 425984);
    static const struct { int level, name; const char *what; } unknown[] = {
        {SOL_SOCKET, SO_RCVBUFFORCE, "SO_RCVBUFFORCE"},
        {SOL_SOCKET, SO_SNDBUFFORCE, "SO_SNDBUFFORCE"},
        {SOL_SOCKET, SO_KEEPALIVE, "SO_KEEPALIVE"}, {SOL_SOCKET, SO_RCVLOWAT, "SO_RCVLOWAT"},
        {SOL_SOCKET, SO_PRIORITY, "SO_PRIORITY"},
        {IPPROTO_TCP, TCP_KEEPIDLE, "TCP_KEEPIDLE"}, {IPPROTO_TCP, TCP_CORK, "TCP_CORK"},
        {IPPROTO_TCP, TCP_MAXSEG, "TCP_MAXSEG"},  {IPPROTO_IP, IP_TOS, "IP_TOS"},
    };
    for (size_t i = 0; i < sizeof unknown / sizeof unknown[0]; ++i) {
        long long option[2] = {1, 0};
        socklen_t size = sizeof(int);
        errno = 0;
        int set = mux_setsockopt(s, unknown[i].level, unknown[i].name, option, size);
        int set_errno = errno;
        length = sizeof option;
        errno = 0;
        int get = mux_getsockopt(s, unknown[i].level, unknown[i].name, option, &length);
        if (set != -1 || set_errno != ENOPROTOOPT || get != -1 || errno != ENOPROTOOPT) {
            fprintf(stderr, "%s: set %d (errno %d), get %d (errno %d), not ENOPROTOOPT\n",
                    unknown[i].what, set, set_errno, get, errno);
            exit(EXIT_FAILURE);
        }
    }
    /* fcntl beyond O_NONBLOCK */
    REFUSED(mux_fcntl(s, F_SETFL, O_NONBLOCK | O_ASYNC));
    REFUSED(mux_fcntl(s, F_DUPFD, 0));
    REFUSED(mux_fcntl(s, F_SETOWN, (int)getpid()));
    /* epoll */
    FAILS(mux_epoll_create(0), EINVAL);
    FAILS(mux_epoll_create1(1), EINVAL);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, NULL), EFAULT);
    REFUSED(mux_epoll_ctl(ep, 99, s, &ev));
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_DEL, s, &ev), ENOENT);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_MOD, s, &ev), ENOENT);
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev), EEXIST);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, nested, &ev), EINVAL);
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, 4096, &ev), EBADF);
    FAILS(mux_epoll_ctl(4096, EPOLL_CTL_ADD, t, &ev), EBADF);
    REFUSED(mux_epoll_ctl(s, EPOLL_CTL_ADD, t, &ev));
    struct epoll_event exclusive = {.events = EPOLLIN | EPOLLEXCLUSIVE};
    FAILS(mux_epoll_ctl(ep, EPOLL_CTL_ADD, t, &exclusive), EINVAL);
    FAILS(mux_epoll_wait(ep, NULL, 4, 0), EFAULT);
    FAILS(mux_epoll_wait(ep, events, 0, 0), EINVAL);
    FAILS(mux_epoll_wait(ep, events, -1, 0), EINVAL);
    FAILS(mux_epoll_wait(4096, events, 4, 0), EBADF);
    REFUSED(mux_epoll_wait(s, events, 4, 0));
    /* data calls on an unconnected socket, malformed vectors */
    REFUSED(mux_readv(t, NULL, 1));
    REFUSED(mux_readv(t, v, -1));
    REFUSED(mux_writev(t, many, IOV_MAX + 1));
    REFUSED(mux_read(t, NULL, 4));
    REFUSED(mux_write(t, NULL, 4));
    REFUSED(mux_read(t, b, 1));
    REFUSED(mux_write(t, b, 1));
    /* operations socket-mux offers that ntcp has not */
    struct mux_socket_transfer *token = (struct mux_socket_transfer *)&token;
    REFUSED(mux_socket_release(s, &token));
    CHECK(token == NULL);
    REFUSED(mux_setport_affinity(0, PORT));
    length = sizeof a;
    REFUSED(mux_remote_getsockname(1, s, (struct sockaddr *)&a, &length));
    struct pollfd pfd = {.fd = s, .events = POLLIN};
    REFUSED(mux_poll(&pfd, 1, 0));
    /* A blocking read of a socket that never connected cannot complete. */
    REFUSED(mux_read(s, b, 1));

    CHECK(mux_close(nested) == 0);
    CHECK(mux_close(ep) == 0);
    CHECK(mux_close(t) == 0);
    CHECK(mux_close(s) == 0);
}

static atomic_int owners_up, main_checked;

static void *errors_server(void *unused)
{
    (void)unused;
    become(1);
    atomic_fetch_add(&owners_up, 1);
    char b[4];
    int l = listen_on(PORT);
    advance(1);
    int c = accept_one(l);
    CHECK(mux_write(c, "xy", 2) == 2);
    CHECK(mux_sync() == 0);
    advance(2);
    /* The refused MSG_OOB byte never reached the wire: '.' comes first. */
    await_driving(3);
    read_exact(c, b, 1);
    CHECK(b[0] == '.');
    while (!atomic_load(&main_checked)) { CHECK(mux_sync() == 0); usleep(50); }
    CHECK(mux_close(c) == 0);
    CHECK(mux_close(l) == 0);
    retire();
    return NULL;
}
static void *errors_client(void *unused)
{
    (void)unused;
    become(0);
    atomic_fetch_add(&owners_up, 1);
    owner_refusals();
    char b[4] = {0};
    await_driving(1);
    int c = connect_to(PORT);
    await_driving(2);
    int ep = mux_epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = TAG};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, c, &ev) == 0);
    wait_until(ep, TAG, EPOLLIN);
    /* Flags ntcp cannot honour are refused, and consume nothing. */
    errno = 0;
    ssize_t peeked = mux_recv(c, b, 2, MSG_PEEK);
    CHECK(peeked == -1 ? errno != 0 : peeked > 0 && !memcmp(b, "xy", (size_t)peeked));
    REFUSED(mux_recv(c, b, 2, MSG_OOB));
    REFUSED(mux_recv(c, b, 2, MSG_ERRQUEUE));
    struct iovec v = {b, 2};
    struct msghdr peek = {.msg_iov = &v, .msg_iovlen = 1};
    errno = 0;
    peeked = mux_recvmsg(c, &peek, MSG_PEEK);
    CHECK(peeked == -1 ? errno != 0 : peeked > 0 && !memcmp(b, "xy", (size_t)peeked));
    read_exact(c, b, 2);
    CHECK(!memcmp(b, "xy", 2));
    REFUSED(mux_send(c, "!", 1, MSG_OOB));
    CHECK(mux_write(c, ".", 1) == 1);
    CHECK(mux_sync() == 0);
    advance(3);
    while (!atomic_load(&main_checked)) { CHECK(mux_sync() == 0); usleep(50); }
    CHECK(mux_close(ep) == 0);
    CHECK(mux_close(c) == 0);
    retire();
    return NULL;
}
static void never(struct stack_worker *worker, void *arg) { (void)worker; (void)arg; abort(); }
static void case_errors(void)
{
    /* Before mux_init no thread is an owner. */
    nonowner_calls();
    BACKEND_THREAD_INITIALIZER first = {.index = 0}, second = {.index = 1}, beyond = {.index = 2};
    FAILS(mux_thread_init(&first), ENOTSUP);
    FAILS(mux_ntcp_owners(2), ENOTSUP);

    /* An unset (or empty) NTCP_MUX_CONFIG is an error that names it. */
    char program[] = "ntcp_contract";
    struct mux_initializer init = {.program = program};
    CHECK(unsetenv("NTCP_MUX_CONFIG") == 0);
    CAPTURE(mux_init(&init));
    CHECK(captured_rc == -1 && captured_errno == EINVAL && strstr(captured, "NTCP_MUX_CONFIG"));
    CHECK(setenv("NTCP_MUX_CONFIG", "", 1) == 0);
    CAPTURE(mux_init(&init));
    CHECK(captured_rc == -1 && captured_errno == EINVAL && strstr(captured, "NTCP_MUX_CONFIG"));

    init_pair("");
    nonowner_calls();
    /* Another owner count than the two owner threads: ENOTSUP, the rule on stderr. */
    REFUSED_BY_RULE(mux_ntcp_owners(0));
    REFUSED_BY_RULE(mux_ntcp_owners(1));
    REFUSED_BY_RULE(mux_ntcp_owners(3));
    REFUSED_BY_RULE(mux_ntcp_owners(UINT_MAX));
    REFUSED_BY_RULE(mux_thread_init(&beyond));
    struct stack_worker_config configs[3] = {{.cpu = -1}, {.index = 1, .cpu = -1}, {.index = 2, .cpu = -1}};
    struct stack_worker_group *group = NULL;
    CAPTURE(stack_workers_start(&group, 1, configs, never));
    CHECK(captured_rc == -ENOTSUP && !group && strstr(captured, RULE));
    CAPTURE(stack_workers_start(&group, 3, configs, never));
    CHECK(captured_rc == -ENOTSUP && !group && strstr(captured, RULE));

    CHECK(pthread_barrier_init(&done, NULL, 2) == 0);
    pthread_t threads[2];
    CHECK(pthread_create(&threads[0], NULL, errors_client, NULL) == 0);
    CHECK(pthread_create(&threads[1], NULL, errors_server, NULL) == 0);
    while (atomic_load(&owners_up) < 2) usleep(50);
    /* An owner's index is claimed: no other thread takes it. */
    FAILS(mux_thread_init(&first), EBUSY);
    FAILS(mux_thread_init(&second), EBUSY);
    nonowner_calls();
    atomic_store(&main_checked, 1);
    for (int i = 0; i < 2; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&done) == 0);
    fini_pair();
    nonowner_calls();
}

/* ---- pinning: no stack thread; owners pin themselves from "cpus" -------- */

static int pinned_cpu[2];
static pthread_barrier_t exchanged, counted;

static int task_count(void)
{
    DIR *d = opendir("/proc/self/task");
    CHECK(d);
    int n = 0;
    for (struct dirent *e; (e = readdir(d));) n += e->d_name[0] != '.';
    CHECK(closedir(d) == 0);
    return n;
}
/* The thread count once exited threads are gone (at most a second). */
static int settled_task_count(int want)
{
    int n = task_count();
    for (int i = 0; n != want && i < 1000; ++i) {
        usleep(1000);
        n = task_count();
    }
    return n;
}
static void check_pinned(int index)
{
    cpu_set_t mask;
    CHECK(sched_getaffinity(0, sizeof mask, &mask) == 0);
    CHECK(CPU_COUNT(&mask) == 1 && CPU_ISSET(pinned_cpu[index], &mask));
    CHECK(mux_getcpu() == pinned_cpu[index]);
}
static void *pinned_owner(void *arg)
{
    int index = (int)(intptr_t)arg;
    become(index);
    check_pinned(index);
    char b[4];
    if (index == 1) {
        int l = listen_on(PORT);
        advance(1);
        int c = accept_one(l);
        read_exact(c, b, 4);
        CHECK(!memcmp(b, "ping", 4));
        CHECK(mux_write(c, "pong", 4) == 4);
        await_driving(2);
        CHECK(mux_close(c) == 0);
        CHECK(mux_close(l) == 0);
    } else {
        await_driving(1);
        int s = connect_to(PORT);
        CHECK(mux_write(s, "ping", 4) == 4);
        read_exact(s, b, 4);
        CHECK(!memcmp(b, "pong", 4));
        advance(2);
        CHECK(mux_close(s) == 0);
    }
    check_pinned(index);
    pthread_barrier_wait(&exchanged);
    pthread_barrier_wait(&counted);
    CHECK(mux_ntcp_worker_fini() == 0);
    return NULL;
}
static void case_pinning(void)
{
    CHECK(task_count() == 1);
    cpu_set_t before, after;
    CHECK(sched_getaffinity(0, sizeof before, &before) == 0);
    int found = 0;
    for (int cpu = CPU_SETSIZE - 1; cpu >= 0 && found < 2; --cpu)
        if (CPU_ISSET(cpu, &before)) pinned_cpu[found++] = cpu;
    CHECK(found >= 1);
    if (found == 1) pinned_cpu[1] = pinned_cpu[0];
    char extra[64];
    snprintf(extra, sizeof extra, ", \"cpus\": [%d, %d]", pinned_cpu[0], pinned_cpu[1]);
    init_pair(extra);
    /* mux_init starts no thread and leaves the caller's CPUs alone. */
    CHECK(task_count() == 1);
    CHECK(sched_getaffinity(0, sizeof after, &after) == 0 && CPU_EQUAL(&before, &after));

    CHECK(pthread_barrier_init(&exchanged, NULL, 3) == 0);
    CHECK(pthread_barrier_init(&counted, NULL, 3) == 0);
    pthread_t threads[2];
    for (int i = 0; i < 2; ++i)
        CHECK(pthread_create(&threads[i], NULL, pinned_owner, (void *)(intptr_t)i) == 0);
    pthread_barrier_wait(&exchanged);
    /* Two owners carried a connection: still no thread but theirs. */
    CHECK(task_count() == 3);
    CHECK(sched_getaffinity(0, sizeof after, &after) == 0 && CPU_EQUAL(&before, &after));
    pthread_barrier_wait(&counted);
    for (int i = 0; i < 2; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(settled_task_count(1) == 1);
    fini_pair();
    CHECK(task_count() == 1);
}

/* ---- owner-driven: only an owner's own calls drive its Network --------- */

static void *driven_server(void *unused)
{
    (void)unused;
    become(1);
    char b[1];
    int l = listen_on(PORT);
    advance(1);
    /* No mux_* call until the client saw its connect make no progress. */
    await_quiet(2);
    int c = accept_one(l);
    read_exact(c, b, 1);
    CHECK(b[0] == 'x');
    advance(3);
    await_driving(4);
    CHECK(mux_close(c) == 0);
    CHECK(mux_close(l) == 0);
    retire();
    return NULL;
}
static void *driven_client(void *unused)
{
    (void)unused;
    become(0);
    await_driving(1);
    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    int s = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(s >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = TAG};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
    struct sockaddr_in remote = address(SERVER, PORT);
    FAILS(mux_connect(s, (struct sockaddr *)&remote, sizeof remote), EINPROGRESS);
    /* The server's owner makes no call: nothing drives its Network, so
     * nothing answers the SYN however long this owner drives its own. */
    long long start = now_ms();
    while (now_ms() - start < 300)
        CHECK(!(wait_for(ep, TAG, 20) & (EPOLLOUT | EPOLLERR)));
    int error = -1;
    socklen_t length = sizeof error;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0);
    advance(2);
    CHECK(!(wait_until(ep, TAG, EPOLLOUT | EPOLLERR) & EPOLLERR));
    length = sizeof error;
    CHECK(mux_getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0);
    CHECK(mux_write(s, "x", 1) == 1);
    await_driving(3);
    advance(4);
    CHECK(mux_close(s) == 0);
    CHECK(mux_close(ep) == 0);
    retire();
    return NULL;
}

/* ---- hybrid-flush: a second write waits for a flush ---------------------
 * The first write after a flush is driven at once; a later one only marks
 * the owner dirty, until epoll_wait, sync, shutdown or close flushes it. The
 * writer makes no call while the reader checks; TCP_NODELAY keeps Nagle out. */

static void *flush_server(void *unused)
{
    (void)unused;
    become(1);
    char b[4];
    int l = listen_on(PORT);
    advance(1);
    int c = accept_one(l);
    advance(2);
    /* sync: 'A' is on the wire, 'B' not until the client's next flush. */
    read_exact(c, b, 1);
    CHECK(b[0] == 'A');
    for (int i = 0; i < 40; ++i) {
        CHECK(mux_sync() == 0);
        usleep(2500);
        FAILS(mux_read(c, b, sizeof b), EAGAIN);
    }
    advance(3);
    read_exact(c, b, 1);
    CHECK(b[0] == 'B');
    advance(4);
    /* epoll_wait flushes */
    read_exact(c, b, 2);
    CHECK(!memcmp(b, "CD", 2));
    advance(5);
    /* shutdown flushes */
    read_exact(c, b, 2);
    CHECK(!memcmp(b, "EF", 2));
    advance(6);
    read_eof(c);
    /* close flushes */
    CHECK(mux_sync() == 0);
    CHECK(mux_write(c, "G", 1) == 1);
    CHECK(mux_write(c, "H", 1) == 1);
    CHECK(mux_close(c) == 0);
    advance(7);
    await_quiet(8);
    await_driving(9);
    CHECK(mux_close(l) == 0);
    retire();
    return NULL;
}
static void *flush_client(void *unused)
{
    (void)unused;
    become(0);
    char b[4];
    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    struct epoll_event events[1];
    await_driving(1);
    int s = connect_to(PORT);
    await_driving(2);
    CHECK(mux_sync() == 0);
    CHECK(mux_write(s, "A", 1) == 1);
    CHECK(mux_write(s, "B", 1) == 1);
    await_quiet(3);
    CHECK(mux_sync() == 0);
    await_driving(4);
    CHECK(mux_sync() == 0);
    CHECK(mux_write(s, "C", 1) == 1);
    CHECK(mux_write(s, "D", 1) == 1);
    CHECK(mux_epoll_wait(ep, events, 1, 0) == 0);
    await_quiet(5);
    CHECK(mux_sync() == 0);
    CHECK(mux_write(s, "E", 1) == 1);
    CHECK(mux_write(s, "F", 1) == 1);
    CHECK(mux_shutdown(s, SHUT_WR) == 0);
    await_quiet(6);
    await_driving(7);
    read_exact(s, b, 2);
    CHECK(!memcmp(b, "GH", 2));
    advance(8);
    read_eof(s);
    advance(9);
    CHECK(mux_close(s) == 0);
    CHECK(mux_close(ep) == 0);
    retire();
    return NULL;
}

/* ---- bulk: megabytes both ways at once through every data call --------- */

#define BULK_BYTES ((size_t)4 << 20)
#define CHUNK 65536

static unsigned char pattern(size_t i, int from)
{
    uint32_t x = (uint32_t)i * 2654435761u + (uint32_t)from * 0x9e3779b9u;
    return (unsigned char)(x >> 24 ^ x >> 11 ^ (uint32_t)i);
}
/* Send BULK_BYTES of this side's pattern and receive the peer's, then EOF,
 * level-triggered: EPOLLOUT drives writes through EAGAIN. Writes it
 * accepted may not have left its owner when it closes, and nothing runs
 * between mux_* calls: the caller drives on until the peer is done too. */
static void exchange(int fd, int self)
{
    unsigned char *out = malloc(CHUNK), *in = malloc(CHUNK);
    CHECK(out && in);
    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT, .data.u64 = TAG};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    size_t sent = 0, got = 0;
    unsigned writes = 0, reads = 0;
    bool eof = false;
    while (sent < BULK_BYTES || !eof) {
        uint32_t mask = wait_for(ep, TAG, 100);
        CHECK(!(mask & EPOLLERR));
        if ((mask & EPOLLOUT) && sent < BULK_BYTES) {
            size_t n = BULK_BYTES - sent < CHUNK ? BULK_BYTES - sent : CHUNK;
            for (size_t i = 0; i < n; ++i) out[i] = pattern(sent + i, self);
            ssize_t rc;
            switch (writes++ % 4) {
            case 0:
                rc = mux_write(fd, out, n);
                break;
            case 1: {
                size_t third = n / 3;
                struct iovec v[3] = {{out, third}, {out + third, third}, {out + 2 * third, n - 2 * third}};
                rc = mux_writev(fd, v, 3);
                break;
            }
            case 2: {
                struct iovec v[2] = {{out, 1}, {out + 1, n - 1}};
                struct msghdr message = {.msg_iov = v, .msg_iovlen = 2};
                rc = mux_sendmsg(fd, &message, MSG_NOSIGNAL);
                break;
            }
            default:
                rc = mux_send(fd, out, n, MSG_DONTWAIT | MSG_NOSIGNAL);
                break;
            }
            if (rc < 0) {
                CHECK(errno == EAGAIN);
            } else {
                CHECK(rc > 0 && (size_t)rc <= n);
                sent += (size_t)rc;
            }
            if (sent == BULK_BYTES) {
                CHECK(mux_shutdown(fd, SHUT_WR) == 0);
                ev.events = EPOLLIN;
                if (!eof) CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == 0);
            }
        }
        if ((mask & EPOLLIN) && !eof) {
            ssize_t rc;
            switch (reads++ % 4) {
            case 0:
                rc = mux_read(fd, in, CHUNK);
                break;
            case 1: {
                struct iovec v[2] = {{in, 1}, {in + 1, CHUNK - 1}};
                rc = mux_readv(fd, v, 2);
                break;
            }
            case 2: {
                struct iovec v[3] = {{in, 100}, {in + 100, 1000}, {in + 1100, CHUNK - 1100}};
                struct msghdr message = {.msg_iov = v, .msg_iovlen = 3};
                rc = mux_recvmsg(fd, &message, 0);
                break;
            }
            default:
                rc = mux_recv(fd, in, CHUNK, MSG_DONTWAIT);
                break;
            }
            if (rc < 0) {
                CHECK(errno == EAGAIN);
            } else if (rc == 0) {
                if (got != BULK_BYTES) {
                    fprintf(stderr, "EOF after %zu of %zu bytes\n", got, BULK_BYTES);
                    exit(EXIT_FAILURE);
                }
                eof = true;
                ev.events = EPOLLOUT;
                if (sent < BULK_BYTES) CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) == 0);
            } else {
                for (ssize_t i = 0; i < rc; ++i)
                    if (in[i] != pattern(got + (size_t)i, !self)) {
                        fprintf(stderr, "byte %zu differs\n", got + (size_t)i);
                        exit(EXIT_FAILURE);
                    }
                got += (size_t)rc;
                CHECK(got <= BULK_BYTES);
            }
        }
    }
    CHECK(mux_close(ep) == 0);
    CHECK(mux_close(fd) == 0);
    free(out);
    free(in);
}
static void *bulk_server(void *unused)
{
    (void)unused;
    become(1);
    int l = listen_on(PORT);
    advance(1);
    exchange(accept_one(l), 1);
    atomic_fetch_add(&stage, 1);
    await_driving(3);
    CHECK(mux_close(l) == 0);
    retire();
    return NULL;
}
static void *bulk_client(void *unused)
{
    (void)unused;
    become(0);
    await_driving(1);
    exchange(connect_to(PORT), 0);
    atomic_fetch_add(&stage, 1);
    await_driving(3);
    retire();
    return NULL;
}

/* ---- epoll: level-triggered emulation beyond EPOLLIN on one socket ------ */

#define TAG_LISTEN 0xfeedfacecafebeefull
#define TAG_CONN(i) (0x8000000000000000ull | 0x5eed00000000ull | (uint64_t)(i))

static void *epoll_server(void *unused)
{
    (void)unused;
    become(1);
    char b[8];
    struct epoll_event events[8];
    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    int l = listen_on(PORT);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = TAG_LISTEN};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, l, &ev) == 0);
    advance(1);
    /* The client's three connections are established, one byte each. */
    await_driving(2);
    for (int i = 0; i < 100; ++i) {
        CHECK(mux_sync() == 0);
        usleep(1000);
    }
    /* A listener reports EPOLLIN while connections remain to accept. */
    int c[3];
    for (int i = 0; i < 3; ++i) {
        CHECK(wait_for(ep, TAG_LISTEN, 0) & EPOLLIN);
        c[i] = mux_accept(l, NULL, NULL);
        CHECK(c[i] >= 0);
        CHECK(mux_fcntl(c[i], F_SETFL, O_NONBLOCK) == 0);
    }
    FAILS(mux_accept(l, NULL, NULL), EAGAIN);
    CHECK(!(wait_for(ep, TAG_LISTEN, 0) & EPOLLIN));

    /* Data that arrived before the registration is reported, with all 64
     * bits of each registration's data. */
    for (int i = 0; i < 3; ++i) {
        ev = (struct epoll_event){.events = EPOLLIN, .data.u64 = TAG_CONN(i)};
        CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, c[i], &ev) == 0);
    }
    int n = mux_epoll_wait(ep, events, 8, 0);
    CHECK(n >= 3 && n <= 8);
    unsigned seen = 0;
    for (int k = 0; k < n; ++k)
        for (int i = 0; i < 3; ++i)
            if (events[k].data.u64 == TAG_CONN(i) && (events[k].events & EPOLLIN)) seen |= 1u << i;
    CHECK(seen == 7);
    /* maxevents bounds what is written. */
    struct epoll_event few[2], untouched;
    memset(few, 0xa5, sizeof few);
    memset(&untouched, 0xa5, sizeof untouched);
    CHECK(mux_epoll_wait(ep, few, 1, 0) == 1);
    CHECK(!memcmp(&few[1], &untouched, sizeof untouched));
    /* DEL: no report though the byte is unread; ADD again: reported again. */
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_DEL, c[0], &ev) == 0);
    CHECK(!wait_for(ep, TAG_CONN(0), 0));
    ev = (struct epoll_event){.events = EPOLLIN, .data.u64 = TAG_CONN(0)};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, c[0], &ev) == 0);
    CHECK(wait_for(ep, TAG_CONN(0), 0) & EPOLLIN);
    /* MOD to EPOLLOUT: writability, level-triggered, and no EPOLLIN. */
    ev = (struct epoll_event){.events = EPOLLOUT, .data.u64 = TAG_CONN(1)};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, c[1], &ev) == 0);
    for (int k = 0; k < 2; ++k) {
        uint32_t mask = wait_for(ep, TAG_CONN(1), 0);
        CHECK((mask & EPOLLOUT) && !(mask & EPOLLIN));
    }
    ev = (struct epoll_event){.events = EPOLLIN, .data.u64 = TAG_CONN(1)};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_MOD, c[1], &ev) == 0);
    for (int i = 0; i < 3; ++i) {
        CHECK(mux_read(c[i], b, sizeof b) == 1);
        FAILS(mux_read(c[i], b, sizeof b), EAGAIN);
    }
    /* Drained: nothing is reported. */
    CHECK(mux_epoll_wait(ep, events, 8, 0) == 0);

    /* An instance with nothing ready waits out its timeout. */
    int empty = mux_epoll_create1(0);
    CHECK(empty >= 0);
    long long start = now_ms();
    CHECK(mux_epoll_wait(empty, events, 8, 200) == 0);
    CHECK(now_ms() - start >= 190);
    start = now_ms();
    CHECK(mux_epoll_wait(ep, events, 8, 150) == 0);
    CHECK(now_ms() - start >= 140);
    /* -1 waits until an arrival. */
    advance(3);
    n = mux_epoll_wait(ep, events, 8, -1);
    CHECK(n >= 1 && n <= 8);
    seen = 0;
    for (int k = 0; k < n; ++k)
        for (int i = 0; i < 3; ++i)
            if (events[k].data.u64 == TAG_CONN(i) && (events[k].events & EPOLLIN)) seen |= 1u << i;
    CHECK(seen);
    /* The client's blocking connect to CLOSED_PORT is answered while this
     * owner drives. */
    await_driving(4);
    for (int i = 0; i < 3; ++i) {
        read_exact(c[i], b, 1);
        CHECK(b[0] == 'z');
        CHECK(mux_close(c[i]) == 0);
    }
    advance(5);
    CHECK(mux_close(empty) == 0);
    CHECK(mux_close(l) == 0);
    CHECK(mux_close(ep) == 0);
    retire();
    return NULL;
}
static void *epoll_client(void *unused)
{
    (void)unused;
    become(0);
    await_driving(1);
    int s[3];
    for (int i = 0; i < 3; ++i) {
        s[i] = connect_to(PORT);
        CHECK(mux_write(s[i], &"123"[i], 1) == 1);
    }
    CHECK(mux_sync() == 0);
    advance(2);
    await_driving(3);
    long long start = now_ms();
    while (now_ms() - start < 100) {
        CHECK(mux_sync() == 0);
        usleep(1000);
    }
    for (int i = 0; i < 3; ++i) CHECK(mux_write(s[i], "z", 1) == 1);
    CHECK(mux_sync() == 0);
    /* A blocking connect to a port nobody listens on: ECONNREFUSED. */
    int r = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(r >= 0);
    struct sockaddr_in closed = address(SERVER, CLOSED_PORT);
    FAILS(mux_connect(r, (struct sockaddr *)&closed, sizeof closed), ECONNREFUSED);
    CHECK(mux_close(r) == 0);
    advance(4);
    await_driving(5);
    for (int i = 0; i < 3; ++i) CHECK(mux_close(s[i]) == 0);
    retire();
    return NULL;
}

/* ---- executor: the stack-executor's hooks drive two owners ------------- */

static pthread_key_t exited_key;
static atomic_int exited_rc[2] = {99, 99}, exited_errno[2];
/* A destructor of the worker's thread: it runs after the executor's
 * thread_fini, when the thread must no longer be an owner. */
static void worker_exited(void *arg)
{
    int index = *(int *)arg;
    errno = 0;
    int rc = mux_getcpu_index();
    atomic_store(&exited_errno[index], errno);
    atomic_store(&exited_rc[index], rc);
}
static void executor_worker(struct stack_worker *worker, void *arg)
{
    int index = *(int *)arg;
    CHECK(pthread_setspecific(exited_key, arg) == 0);
    CHECK(stack_worker_active());
    /* The executor's thread_init made this worker owner `index`. */
    CHECK(mux_getcpu_index() == index);
    stack_worker_ready(worker);
    char b[4];
    if (index == 1) {
        int l = listen_on(PORT);
        advance(1);
        int c = accept_one(l);
        read_exact(c, b, 4);
        CHECK(!memcmp(b, "ping", 4));
        CHECK(mux_write(c, "pong", 4) == 4);
        await_driving(2);
        CHECK(mux_close(c) == 0);
        CHECK(mux_close(l) == 0);
    } else {
        await_driving(1);
        int s = connect_to(PORT);
        CHECK(mux_write(s, "ping", 4) == 4);
        read_exact(s, b, 4);
        CHECK(!memcmp(b, "pong", 4));
        advance(2);
        CHECK(mux_close(s) == 0);
    }
    pthread_barrier_wait(&done);
}
static int executor_entry(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    CHECK(stack_worker_capabilities() & STACK_WORKER_BUSY_POLL);
    static int indices[2] = {0, 1};
    struct stack_worker_config configs[2] = {
        {.index = 0, .cpu = -1, .arg = &indices[0]},
        {.index = 1, .cpu = -1, .arg = &indices[1]},
    };
    CHECK(pthread_barrier_init(&done, NULL, 2) == 0);
    CHECK(pthread_key_create(&exited_key, worker_exited) == 0);
    struct stack_worker_group *group = NULL;
    CHECK(stack_workers_start(&group, 2, configs, executor_worker) == 0 && group);
    CHECK(stack_workers_join(group) == 0);
    CHECK(pthread_barrier_destroy(&done) == 0);
    /* The executor's fini dropped each worker's owner on its thread. */
    for (int i = 0; i < 2; ++i)
        CHECK(atomic_load(&exited_rc[i]) == -1 && atomic_load(&exited_errno[i]) == ENOTSUP);
    CHECK(pthread_key_delete(exited_key) == 0);
    CHECK(mux_fini() == 0);
    return 0;
}
static void case_executor(void)
{
    write_config("");
    char program[] = "ntcp_contract";
    char *argv[] = {program, NULL};
    CHECK(stack_controller_run(1, argv, executor_entry) == 0);
    CHECK(unlink(config_path) == 0);
}

static void case_owner_driven(void) { init_pair(""); run_owners(driven_client, driven_server); fini_pair(); }
static void case_hybrid_flush(void) { init_pair(""); run_owners(flush_client, flush_server); fini_pair(); }
static void case_bulk(void) { init_pair(""); run_owners(bulk_client, bulk_server); fini_pair(); }
static void case_epoll(void) { init_pair(""); run_owners(epoll_client, epoll_server); fini_pair(); }

int main(int argc, char **argv)
{
    signal(SIGALRM, watchdog);
    alarm(WATCHDOG_SECONDS);
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"api", case_api},           {"config", case_config},
        {"errors", case_errors},     {"pinning", case_pinning},
        {"owner-driven", case_owner_driven}, {"hybrid-flush", case_hybrid_flush},
        {"bulk", case_bulk},         {"epoll", case_epoll},
        {"executor", case_executor},
    };
    for (size_t i = 0; argc == 2 && i < sizeof cases / sizeof cases[0]; ++i) {
        if (strcmp(argv[1], cases[i].name)) continue;
        cases[i].run();
        printf("ntcp contract: %s passed\n", cases[i].name);
        return EXIT_SUCCESS;
    }
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return EXIT_FAILURE;
}
