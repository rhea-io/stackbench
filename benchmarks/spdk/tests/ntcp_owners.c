/* utcp ends every ntcp owner on its own thread once the owner's last sock
 * group and socket closed, so that ntcp_mux_fini succeeds. Two reactors, as
 * SPDK's target runs them, over ntcp's in-process "loopback-pair" link: no
 * EAL (the build sandbox has no /sys for its lcores), so --wrap gives each
 * reactor thread its SPDK core and utcp its owner index. Each listens on the
 * shared address in a sock group of its own and accepts the connections the
 * peer (owner thread 2, the link's other end, driven by blocking ntcp_mux
 * calls) opens until each reactor has two. Each reactor then writes a payload
 * on its first connection with spdk_sock_writev_async, polls its group until
 * the request completes and the peer read the payload back, and checks its
 * owner's TX counts (utcp_owner_tx): reactor 0's payload fits the send buffer
 * (one full flush), reactor 1's is larger than it (a short first flush).
 * Reactor 0 then closes as SPDK's nvmf poll group teardown does: its
 * connections, its listener, its sock group, which ends the owner. Reactor 1
 * closes its sock group with connections still open: its owner ends with the
 * last of them. As EAL's lcores, the reactor threads outlive mux_fini (a
 * thread's exit would drop the owner without recording it). Then mux_fini
 * returns 0 and the status file has every owner and the peer finished. */
#define _GNU_SOURCE
#include "spdk/stdinc.h"
#include <ntcp_mux.h>
#include <pthread.h>
#include <stdatomic.h>
#include "spdk/env.h"
#include "spdk/sock.h"
#include "socket_mux.h"
#include "userspace_tcp/utcp_stats.h"

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    _exit(1); } } while (0)

#define REACTORS 2
#define SERVER "198.18.0.1"
#define PORT 4420
#define EACH 2           /* connections each reactor accepts at least */
#define CONNECTIONS 64   /* the most the peer opens to get there */
#define WATCHDOG_SECONDS 60
/* Pinned instead of read from the host's /proc/sys/net/core: utcp asks for a
 * 2 MiB SO_SNDBUF, so each connection's send limit is 2 * WMEM_MAX bytes. */
#define WMEM_MAX 212992
#define SEND_LIMIT (2 * WMEM_MAX)
static const size_t payload_size[REACTORS] = {5000, 1 << 20};
_Static_assert(5000 < SEND_LIMIT && (1 << 20) > SEND_LIMIT,
               "reactor 0's payload fits the send buffer, reactor 1's does not");

uint32_t __wrap_spdk_env_get_core_count(void);
uint32_t __wrap_spdk_env_get_first_core(void);
uint32_t __wrap_spdk_env_get_next_core(uint32_t prev);
uint32_t __wrap_spdk_env_get_current_core(void);

static _Thread_local uint32_t core = SPDK_ENV_LCORE_ID_ANY;
uint32_t __wrap_spdk_env_get_core_count(void) { return REACTORS; }
uint32_t __wrap_spdk_env_get_first_core(void) { return 0; }
uint32_t __wrap_spdk_env_get_next_core(uint32_t prev)
{
    return prev + 1 < REACTORS ? prev + 1 : UINT32_MAX;
}
uint32_t __wrap_spdk_env_get_current_core(void) { return core; }

static atomic_int listening, done, stop, released;
static atomic_uint accepted[REACTORS];
/* The peer's port of each reactor's written connection (0: not yet), and the
 * bytes the peer read from it (0: not yet). */
static atomic_uint written_port[REACTORS];
static _Atomic size_t delivered[REACTORS];

/* Until the peer read every payload no owner ends: the peer drives its Network
 * while it reads, and an ended owner's end of the link is gone. */
static int all_delivered(void)
{
    for (int i = 0; i < REACTORS; i++) {
        if (atomic_load(&delivered[i]) == 0) return 0;
    }
    return 1;
}

static uint8_t pattern(int index, size_t i)
{
    return (uint8_t)((i >> 8) * 7 + i + (size_t)index * 101);
}

/* A request of one iovec, as SPDK_SOCK_REQUEST_IOV lays it out. */
struct write_request {
    struct spdk_sock_request req;
    struct iovec iov;
};
_Static_assert(offsetof(struct write_request, iov) == sizeof(struct spdk_sock_request),
               "the iovec follows the request");

static void *watchdog(void *unused)
{
    (void)unused;
    sleep(WATCHDOG_SECONDS);
    static const char message[] = "spdk ntcp owners: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(1);
}

/* The owner of the calling thread runs (its index) or ended (-1, ENOTSUP). */
static int running_owner(void)
{
    errno = 0;
    return mux_getcpu_index();
}

static void listener_ready(void *arg, struct spdk_sock_group *group, struct spdk_sock *sock)
{
    (void)arg, (void)group, (void)sock; /* Accepted by the reactor's loop, as nvmf_tcp_accept. */
}

static void connection_ready(void *arg, struct spdk_sock_group *group, struct spdk_sock *sock)
{
    (void)arg, (void)group, (void)sock; /* The peer sends nothing. */
}

static void write_done(void *arg, int err)
{
    *(int *)arg = err;
}

/* Writes reactor `index`'s payload on `sock` through its sock group, as
 * nvmf's qpairs do, until the request completes and the peer read every
 * reactor's payload, then checks the owner's TX counts. No other write ran on
 * this owner, and one request of one iovec ends in the flush that takes its
 * last byte: every earlier flush took none (eagain) or part (left_queued). */
static void write_and_count(int index, struct spdk_sock_group *group, struct spdk_sock *sock)
{
    size_t size = payload_size[index];
    uint8_t *payload = malloc(size);
    CHECK(payload != NULL);
    for (size_t i = 0; i < size; i++) payload[i] = pattern(index, i);
    char saddr[INET_ADDRSTRLEN], caddr[INET_ADDRSTRLEN];
    uint16_t sport, cport;
    CHECK(spdk_sock_getaddr(sock, saddr, sizeof saddr, &sport, caddr, sizeof caddr, &cport) == 0);
    CHECK(spdk_sock_group_add_sock(group, sock, connection_ready, NULL) == 0);
    int status = 1;
    struct write_request w = {.req = {.cb_fn = write_done, .cb_arg = &status, .iovcnt = 1},
                              .iov = {.iov_base = payload, .iov_len = size}};
    spdk_sock_writev_async(sock, &w.req);
    atomic_store(&written_port[index], cport);
    while (status == 1 || !all_delivered()) {
        CHECK(spdk_sock_group_poll(group) >= 0);
    }
    CHECK(status == 0);
    struct utcp_owner_tx tx = utcp_owner_tx((unsigned)index);
    printf("SPDK utcp ntcp owner %d: wrote %zu bytes, peer read %zu: flushes %" PRIu64
           " eagain %" PRIu64 " left_queued %" PRIu64 " bytes %" PRIu64 "\n", index, size,
           atomic_load(&delivered[index]), tx.flushes, tx.eagain, tx.left_queued, tx.bytes);
    CHECK(tx.flushes > 0);
    CHECK(tx.bytes == size && atomic_load(&delivered[index]) == size);
    CHECK(tx.flushes == tx.eagain + tx.left_queued + 1);
    if (size > SEND_LIMIT) {
        CHECK(tx.left_queued > 0);
    } else {
        CHECK(tx.flushes == 1 && tx.eagain == 0 && tx.left_queued == 0);
    }
    CHECK(spdk_sock_group_remove_sock(group, sock) == 0);
    free(payload);
}

static void *reactor(void *arg)
{
    int index = (int)(intptr_t)arg, count = 0;
    struct spdk_sock *connections[CONNECTIONS];
    core = (uint32_t)index;
    struct spdk_sock_group *group = spdk_sock_group_create(NULL);
    CHECK(group != NULL);
    struct spdk_sock *listener = spdk_sock_listen(SERVER, PORT, "utcp");
    CHECK(listener != NULL);
    CHECK(spdk_sock_group_add_sock(group, listener, listener_ready, NULL) == 0);
    CHECK(running_owner() == index);
    atomic_fetch_add(&listening, 1);
    while (!atomic_load(&stop)) {
        CHECK(spdk_sock_group_poll(group) >= 0);
        struct spdk_sock *sock = spdk_sock_accept(listener);
        if (sock == NULL) {
            CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
            continue;
        }
        CHECK(count < CONNECTIONS);
        connections[count++] = sock;
        atomic_fetch_add(&accepted[index], 1);
    }
    CHECK(count >= EACH);
    write_and_count(index, group, connections[0]);
    if (index == 0) {
        /* lib/nvmf: the qpairs' sockets, then nvmf_tcp_poll_group_destroy's
         * listeners and sock group. */
        while (count > 0) CHECK(spdk_sock_close(&connections[--count]) == 0);
        CHECK(spdk_sock_group_remove_sock(group, listener) == 0);
        CHECK(spdk_sock_close(&listener) == 0);
        CHECK(running_owner() == index);
        CHECK(spdk_sock_group_close(&group) == 0);
        CHECK(running_owner() == -1 && errno == ENOTSUP);
    } else {
        CHECK(spdk_sock_group_remove_sock(group, listener) == 0);
        CHECK(spdk_sock_close(&listener) == 0);
        CHECK(spdk_sock_group_close(&group) == 0);
        while (count > 1) CHECK(spdk_sock_close(&connections[--count]) == 0);
        CHECK(running_owner() == index); /* One connection is still open. */
        CHECK(spdk_sock_close(&connections[0]) == 0);
        CHECK(running_owner() == -1 && errno == ENOTSUP);
    }
    printf("SPDK utcp ntcp owner %d: ended after %u connections\n", index,
           atomic_load(&accepted[index]));
    atomic_fetch_add(&done, 1);
    while (!atomic_load(&released)) usleep(1000);
    return NULL;
}

static int enough(void)
{
    for (int i = 0; i < REACTORS; i++) {
        if (atomic_load(&accepted[i]) < EACH) return 0;
    }
    return 1;
}

static unsigned total(void)
{
    unsigned sum = 0;
    for (int i = 0; i < REACTORS; i++) sum += atomic_load(&accepted[i]);
    return sum;
}

/* Reads reactor `index`'s payload from the peer's end of its connection,
 * checks it byte for byte and that nothing follows it. */
static void read_payload(int index, const int *fds, int count)
{
    unsigned port;
    while ((port = atomic_load(&written_port[index])) == 0) usleep(1000);
    int fd = -1;
    for (int i = 0; i < count && fd < 0; i++) {
        struct sockaddr_in local;
        socklen_t length = sizeof local;
        CHECK(ntcp_mux_getsockname(fds[i], (struct sockaddr *)&local, &length) == 0);
        if (ntohs(local.sin_port) == port) fd = fds[i];
    }
    CHECK(fd >= 0);
    size_t size = payload_size[index], got = 0;
    static uint8_t buffer[1 << 16];
    while (got < size) {
        size_t want = size - got < sizeof buffer ? size - got : sizeof buffer;
        ssize_t n = ntcp_mux_read(fd, buffer, want);
        CHECK(n > 0);
        for (ssize_t i = 0; i < n; i++) CHECK(buffer[i] == pattern(index, got + (size_t)i));
        got += (size_t)n;
    }
    CHECK(ntcp_mux_set_nonblocking(fd, 1) == 0);
    CHECK(ntcp_mux_read(fd, buffer, 1) == -EAGAIN);
    atomic_store(&delivered[index], got);
}

/* The link's peer: connects until each reactor accepted EACH, as an NVMe/TCP
 * host would, and ends its own owner once the reactors ended theirs. */
static void *peer(void *unused)
{
    (void)unused;
    int fds[CONNECTIONS], count = 0;
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    struct linger reset = {.l_onoff = 1, .l_linger = 0};
    CHECK(inet_pton(AF_INET, SERVER, &server.sin_addr) == 1);
    while (atomic_load(&listening) < REACTORS) usleep(1000);
    CHECK(ntcp_mux_thread_init(REACTORS) == 0);
    while (!enough()) {
        CHECK(count < CONNECTIONS);
        int fd = ntcp_mux_socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        CHECK(ntcp_mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset) == 0);
        CHECK(ntcp_mux_connect(fd, (struct sockaddr *)&server, sizeof server) == 0);
        fds[count++] = fd;
        while (total() < (unsigned)count) CHECK(ntcp_mux_sync() >= 0);
    }
    atomic_store(&stop, 1);
    for (int i = 0; i < REACTORS; i++) read_payload(i, fds, count);
    /* No drive from here: an ended owner's end of the link is gone (the
     * peer's next send fails its Network with -ENETDOWN). */
    while (atomic_load(&done) < REACTORS) usleep(1000);
    while (count > 0) CHECK(ntcp_mux_close(fds[--count]) == 0);
    CHECK(ntcp_mux_thread_fini() == 0);
    return NULL;
}

static unsigned occurrences(const char *text, const char *what)
{
    unsigned n = 0;
    for (const char *p = strstr(text, what); p; p = strstr(p + 1, what)) n++;
    return n;
}

int main(void)
{
    pthread_t threads[REACTORS + 2];
    char template[PATH_MAX], config[PATH_MAX], status[PATH_MAX];
    const char *tmp = getenv("TMPDIR");
    snprintf(template, sizeof template, "%s/spdk-ntcp-owners.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    CHECK(strlen(template) < sizeof template - 1);
    char *made = mkdtemp(template);
    CHECK(made != NULL);
    snprintf(config, sizeof config, "%s/ntcp.json", made);
    snprintf(status, sizeof status, "%s/status.json", made);
    FILE *f = fopen(config, "w");
    CHECK(f != NULL);
    fprintf(f, "{\"io\": \"loopback-pair\", \"address\": \"%s\", \"owners\": %d, "
            "\"peer\": \"198.18.0.2\", \"prefix_len\": 24, \"mtu\": 1500, "
            "\"max_connections\": %d, \"rmem_max\": %d, \"wmem_max\": %d, \"status\": \"%s\"}\n",
            SERVER, REACTORS, CONNECTIONS, WMEM_MAX, WMEM_MAX, status);
    CHECK(fclose(f) == 0);
    CHECK(setenv("NTCP_MUX_CONFIG", config, 1) == 0);

    CHECK(pthread_create(&threads[REACTORS + 1], NULL, watchdog, NULL) == 0);
    struct mux_initializer init = {.program = "spdk-ntcp-owners", .argc = 0, .argv = NULL};
    CHECK(mux_init(&init) == 0);
    CHECK(spdk_sock_set_default_impl("utcp") == 0);
    for (int i = 0; i < REACTORS; i++) {
        CHECK(pthread_create(&threads[i], NULL, reactor, (void *)(intptr_t)i) == 0);
    }
    CHECK(pthread_create(&threads[REACTORS], NULL, peer, NULL) == 0);
    CHECK(pthread_join(threads[REACTORS], NULL) == 0);
    while (atomic_load(&done) < REACTORS) usleep(1000);

    /* The reactor threads still run, their owners ended. */
    CHECK(utcp_owner_end_failures() == 0 && utcp_owners_left() == 0);
    CHECK(mux_fini() == 0);
    for (int i = 0; i < REACTORS; i++) CHECK(utcp_owner_accepted(i) == atomic_load(&accepted[i]));
    char text[1 << 16];
    f = fopen(status, "r");
    CHECK(f != NULL);
    size_t length = fread(text, 1, sizeof text - 1, f);
    CHECK(length > 0 && length < sizeof text - 1 && !ferror(f));
    fclose(f);
    text[length] = '\0';
    CHECK(occurrences(text, "\"state\": \"finished\"") == REACTORS + 1);
    CHECK(occurrences(text, "\"state\": ") == REACTORS + 1);
    atomic_store(&released, 1);
    for (int i = 0; i < REACTORS; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    unlink(config);
    unlink(status);
    rmdir(made);
    printf("SPDK utcp ntcp owners: %d reactors ended their owners, mux_fini 0: PASS\n", REACTORS);
    return 0;
}
