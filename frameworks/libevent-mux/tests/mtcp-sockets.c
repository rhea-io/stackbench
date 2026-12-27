/* Offline regression: the mTCP adapter's sockets (transport.c, execution.c)
 * against doubles of the mTCP API.
 * cc -UNDEBUG -DUSE_MTCP -I frameworks/libevent-mux/include \
 *   -I frameworks/libevent-mux/src -I frameworks/stack-executor/include -I "$MTCP_PREFIX/include" \
 *   frameworks/libevent-mux/tests/mtcp-sockets.c frameworks/libevent-mux/src/transport.c \
 *   frameworks/libevent-mux/src/execution.c -pthread -o mtcp-sockets
 * ./mtcp-sockets
 * The doubles keep what mTCP does (stacks/mtcp api.c, core.c): mtcp_accept()
 * enters the client's address as the new socket's own, mtcp_close() frees a
 * listener or the epoll object at once, and the engine's thread looks at every
 * one of them once more after mtcp_destroy_context_wait() returned. No engine
 * or network is used.
 */
#define _GNU_SOURCE
#include "native.h"
#include <arpa/inet.h>
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { UNUSED = MTCP_SOCK_UNUSED, STREAM = MTCP_SOCK_STREAM, LISTENER = MTCP_SOCK_LISTENER, EPOLL = MTCP_SOCK_EPOLL };
enum { MAXC = 16, EPFD = 15 };
/* What transport.c takes from native_event.c. */
_Thread_local struct lem_interest *lem_interests;
_Thread_local int lem_interest_count;

static char marker;
#define CTX ((mctx_t)(void *)&marker)
static struct { int type, bound, waiting, registered; struct sockaddr_in local; } sockets[MAXC];
static struct { int type, freed; } engine_object[MAXC];
static int context_ended, closes, aborts;
static const struct sockaddr_in client = { .sin_family = AF_INET, .sin_port = 0x50c3 /* 50000 */,
                                           .sin_addr.s_addr = 0x02010a0a /* 10.10.1.2 */ };

static void failed(const char *what, int fd) { printf("FAILED: %s (descriptor %d)\n", what, fd); exit(1); }
static int fail(int error) { errno = error; return -1; }
static int known(mctx_t mctx, int fd)
{
    if (context_ended) failed("mTCP was called with the context that mtcp_destroy_context_wait() freed", fd);
    assert(mctx == CTX);
    return fd >= 0 && fd < MAXC && sockets[fd].type != UNUSED ? 1 : (errno = EBADF, 0);
}
int mtcp_getconf(struct mtcp_conf *conf)
{ memset(conf, 0, sizeof(*conf)); conf->num_cores = 1; conf->max_concurrency = MAXC; return 0; }
int mtcp_init_main(int argc, char **argv) { (void)argc; (void)argv; return 0; }
mctx_t mtcp_create_context(int cpu) { assert(cpu == 0); return CTX; }
int mtcp_core_affinitize(int cpu) { (void)cpu; return 0; }
int mtcp_destroy_context_wait(mctx_t mctx, unsigned ms)
{ assert(mctx == CTX && ms == 5000); context_ended = 1; return 0; }
static int allocate(int type)
{
    for (int fd = 0; fd < MAXC; ++fd)
        if (sockets[fd].type == UNUSED) { memset(&sockets[fd], 0, sizeof(sockets[fd])); sockets[fd].type = type; return fd; }
    return fail(ENFILE);
}
int mtcp_socket(mctx_t mctx, int domain, int type, int protocol)
{ (void)protocol; assert(mctx == CTX && domain == AF_INET && type == SOCK_STREAM); return allocate(STREAM); }
int mtcp_bind(mctx_t mctx, int fd, const struct sockaddr *addr, socklen_t len)
{
    if (!known(mctx, fd)) return -1;
    if (sockets[fd].bound || addr->sa_family != AF_INET || len < sizeof(struct sockaddr_in)) return fail(EINVAL);
    memcpy(&sockets[fd].local, addr, sizeof(sockets[fd].local));
    sockets[fd].bound = 1;
    return 0;
}
int mtcp_listen(mctx_t mctx, int fd, int backlog)
{
    if (!known(mctx, fd)) return -1;
    assert(backlog > 0 && backlog <= MAXC);
    engine_object[fd].type = sockets[fd].type = LISTENER;
    return 0;
}
int mtcp_accept(mctx_t mctx, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (!known(mctx, fd)) return -1;
    if (sockets[fd].type != LISTENER) return fail(EINVAL);
    if (!sockets[fd].waiting) return fail(EAGAIN);
    int child = allocate(STREAM);
    --sockets[fd].waiting;
    sockets[child].local = client;
    if (addr && len) { memcpy(addr, &client, sizeof(client)); *len = sizeof(client); }
    return child;
}
int mtcp_connect(mctx_t mctx, int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)len;
    if (!known(mctx, fd)) return -1;
    if (sockets[fd].type != STREAM) return fail(ENOTSOCK);
    assert(!addr); /* only asked for the kind of the socket */
    return fail(EFAULT);
}
int mtcp_getsockname(mctx_t mctx, int fd, struct sockaddr *addr, socklen_t *len)
{
    if (!known(mctx, fd)) return -1;
    if (sockets[fd].type == EPOLL) return fail(ENOTSOCK);
    memcpy(addr, &sockets[fd].local, sizeof(sockets[fd].local));
    *len = sizeof(sockets[fd].local);
    return 0;
}
int mtcp_epoll_ctl(mctx_t mctx, int epfd, int op, int fd, struct mtcp_epoll_event *event)
{
    (void)event;
    if (!known(mctx, epfd)) return -1;
    assert(sockets[epfd].type == EPOLL && op == MTCP_EPOLL_CTL_DEL);
    if (!sockets[fd].registered) return fail(ENOENT);
    sockets[fd].registered = 0;
    return 0;
}
int mtcp_getsock_abort(mctx_t mctx, int fd) { return known(mctx, fd) ? 0 : -1; }
int mtcp_abort(mctx_t mctx, int fd) { (void)mctx; (void)fd; ++aborts; return fail(ENOTCONN); }
int mtcp_close(mctx_t mctx, int fd)
{
    if (!known(mctx, fd)) return -1;
    if (sockets[fd].type != STREAM) engine_object[fd].freed = 1;
    else ++closes;
    sockets[fd].type = UNUSED;
    sockets[fd].registered = 0;
    return 0;
}
/* The rest of what transport.c links; no check calls it. */
int mtcp_setsock_nonblock(mctx_t m, int fd) { (void)m; (void)fd; abort(); }
int mtcp_getsock_nonblock(mctx_t m, int fd) { (void)m; (void)fd; abort(); }
int mtcp_getpeername(mctx_t m, int fd, struct sockaddr *a, socklen_t *l) { (void)m; (void)fd; (void)a; (void)l; abort(); }
int mtcp_getsockopt(mctx_t m, int fd, int level, int name, void *v, socklen_t *l)
{ (void)m; (void)fd; (void)level; (void)name; (void)v; (void)l; abort(); }
int mtcp_setsockopt(mctx_t m, int fd, int level, int name, const void *v, socklen_t l)
{ (void)m; (void)fd; (void)level; (void)name; (void)v; (void)l; abort(); }
ssize_t mtcp_read(mctx_t m, int fd, char *b, size_t n) { (void)m; (void)fd; (void)b; (void)n; abort(); }
ssize_t mtcp_write(mctx_t m, int fd, const char *b, size_t n) { (void)m; (void)fd; (void)b; (void)n; abort(); }
int mtcp_writev(mctx_t m, int fd, const struct iovec *v, int n) { (void)m; (void)fd; (void)v; (void)n; abort(); }

static struct sockaddr_in address(const char *ip, int port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    assert(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}
static void expect_name(int fd, struct sockaddr_in want)
{
    char got_ip[INET_ADDRSTRLEN], want_ip[INET_ADDRSTRLEN];
    struct sockaddr_in got = { 0 };
    socklen_t len = sizeof(got);
    assert(!lem_getsockname(fd, (struct sockaddr *)&got, &len) && len == sizeof(got));
    if (got.sin_family == AF_INET && got.sin_port == want.sin_port && got.sin_addr.s_addr == want.sin_addr.s_addr) return;
    inet_ntop(AF_INET, &got.sin_addr, got_ip, sizeof(got_ip));
    inet_ntop(AF_INET, &want.sin_addr, want_ip, sizeof(want_ip));
    printf("FAILED: a connection accepted on %s:%d has the local address %s:%d (family %d)\n", want_ip,
           ntohs(want.sin_port), got_ip, ntohs(got.sin_port), got.sin_family);
    exit(1);
}
int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct stack_worker_config config = { .index = 0 };
    assert(!stack_exec_backend_thread_init(&config));

    /* What lem_backend_init() leaves. */
    engine_object[EPFD].type = sockets[EPFD].type = EPOLL;
    lem_network_epoll = EPFD;
    lem_interests = calloc(MAXC, sizeof(*lem_interests));
    lem_interest_count = MAXC;

    /* An accepted connection's own address is that of the listener it came
     * through, not the client's, and stays so once the listener is closed. */
    const struct sockaddr_in at[] = { address("10.10.1.1", 11211), address("10.10.1.9", 11212), address("0.0.0.0", 53) };
    enum { N = sizeof(at) / sizeof(at[0]) };
    int listener[N], fd[N];
    for (int i = 0; i < N; ++i) {
        listener[i] = lem_socket(AF_INET, SOCK_STREAM, 0);
        assert(!lem_bind(listener[i], (const struct sockaddr *)&at[i], sizeof(at[i])) && !lem_listen(listener[i], 4096));
        sockets[listener[i]].registered = sockets[listener[i]].waiting = 1;
    }
    for (int i = 0; i < N; ++i) {
        struct sockaddr_in peer = { 0 };
        socklen_t len = sizeof(peer);
        fd[i] = lem_accept(listener[i], (struct sockaddr *)&peer, &len);
        assert(fd[i] >= 0 && len == sizeof(peer) && !memcmp(&peer, &client, sizeof(peer)));
        errno = 0;
        assert(lem_accept(listener[i], NULL, NULL) == -1 && errno == EAGAIN);
    }
    for (int i = 0; i < N; ++i) { expect_name(listener[i], at[i]); expect_name(fd[i], at[i]); }
    for (int i = 0; i < N; ++i) {
        assert(!lem_close(listener[i]));
        if (sockets[listener[i]].registered) failed("a closed listener still reports connections", listener[i]);
    }
    for (int i = 0; i < N; ++i) { expect_name(fd[i], at[i]); assert(!lem_close(fd[i])); }
    assert(closes == N && !aborts);
    assert(!lem_close(EPFD) && lem_network_epoll == -1 && !lem_interests);
    assert(!stack_exec_backend_thread_fini() && !lem_mctx);
    /* RunMainLoop's end: InterruptApplication. */
    for (int i = 0; i < MAXC; ++i)
        if (engine_object[i].freed)
            failed(engine_object[i].type == EPOLL ? "mTCP's thread uses the epoll object that lem_close() freed" :
                   "mTCP's thread uses the listener that lem_close() freed", i);
    puts("mTCP Libevent sockets passed");
    return 0;
}
