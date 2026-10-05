/* Unprivileged loopback test: registration, mux lifecycle, accept, epoll and I/O.
 * No NVMe device, hugepages, EAL or evalsync coordinator required. */
#define _GNU_SOURCE
#include "spdk/stdinc.h"
#include <pthread.h>
#include "spdk/sock.h"
#include "socket_mux.h"

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    exit(1); } } while (0)

struct receiver {
    struct spdk_sock *sock;
    int cpu;
    size_t received;
};

static void readable(void *arg, struct spdk_sock_group *group, struct spdk_sock *sock) {
    struct receiver *receiver = arg;
    char buf[4096];
    ssize_t bytes = spdk_sock_recv(sock, buf, sizeof(buf));
    if (bytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    CHECK(bytes > 0);
    for (ssize_t i = 0; i < bytes; i++) CHECK(buf[i] == "mux!"[(receiver->received + i) % 4]);
    receiver->received += bytes;
}

static void *receive_on_core(void *arg) {
    struct receiver *receiver = arg;
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(receiver->cpu, &cpus);
    CHECK(pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus) == 0);
    CHECK(sched_getcpu() == receiver->cpu);
    struct spdk_sock_group *group = spdk_sock_group_create(NULL);
    CHECK(group != NULL);
    struct spdk_sock_group *optimal = NULL;
    CHECK(spdk_sock_get_optimal_sock_group(receiver->sock, &optimal, group) == 0);
    CHECK(optimal == NULL); /* A hint must not defeat SPDK's round robin. */
    CHECK(spdk_sock_group_add_sock(group, receiver->sock, readable, receiver) == 0);
    for (int i = 0; i < 2000 && receiver->received < 4096; i++) {
        CHECK(spdk_sock_group_poll(group) >= 0);
        usleep(1000);
    }
    CHECK(receiver->received == 4096);
    CHECK(spdk_sock_get_optimal_sock_group(receiver->sock, &optimal, NULL) == 0);
    CHECK(optimal == group);
    CHECK(spdk_sock_group_remove_sock(group, receiver->sock) == 0);
    optimal = NULL;
    CHECK(spdk_sock_get_optimal_sock_group(receiver->sock, &optimal, group) == 0);
    CHECK(optimal == NULL);
    CHECK(spdk_sock_group_close(&group) == 0);
    return NULL;
}

static void unsupported_options(void) {
    CHECK(spdk_sock_listen("::1", 0, "utcp") == NULL);
    CHECK(errno == EAFNOSUPPORT);
    struct spdk_sock_impl_opts opts, original;
    size_t size = sizeof(opts);
    CHECK(spdk_sock_impl_get_opts("utcp", &original, &size) == 0);
    for (int feature = 0; feature < 3; feature++) {
        opts = original;
        if (feature == 0) opts.tls_version = 12;
        if (feature == 1) opts.enable_ktls = true;
        if (feature == 2) opts.enable_zerocopy_send_client = true;
        CHECK(spdk_sock_impl_set_opts("utcp", &opts, size) == -1);
        CHECK(errno == ENOTSUP);
        struct spdk_sock_opts socket_opts = {.opts_size = sizeof(socket_opts)};
        spdk_sock_get_default_opts(&socket_opts);
        socket_opts.impl_opts = &opts;
        socket_opts.impl_opts_size = size;
        CHECK(spdk_sock_listen_ext("127.0.0.1", 0, "utcp", &socket_opts) == NULL);
        CHECK(errno == ENOTSUP);
    }
    CHECK(spdk_sock_impl_get_opts("utcp", &opts, &size) == 0);
    CHECK(!opts.tls_version && !opts.enable_ktls && !opts.enable_zerocopy_send_client);
}

int main(void) {
    struct mux_initializer init = {.program = "spdk-mux-smoke", .argc = 0, .argv = NULL};
    CHECK(mux_init(&init) >= 0);
    CHECK(spdk_sock_set_default_impl("utcp") == 0);
    CHECK(strcmp(spdk_sock_get_default_impl(), "utcp") == 0);
    unsupported_options();
    struct spdk_sock *listener = spdk_sock_listen("127.0.0.1", 0, NULL);
    CHECK(listener != NULL);
    CHECK(strcmp(spdk_sock_get_impl_name(listener), "utcp") == 0);
    char addr[64];
    uint16_t port;
    CHECK(spdk_sock_getaddr(listener, addr, sizeof(addr), &port, NULL, 0, NULL) == 0);
    CHECK(port != 0);
    struct spdk_sock *client = spdk_sock_connect("127.0.0.1", port, NULL);
    CHECK(client != NULL);
    CHECK(strcmp(spdk_sock_get_impl_name(client), "utcp") == 0);
    struct spdk_sock *server = spdk_sock_accept(listener);
    CHECK(server != NULL);
    CHECK(strcmp(spdk_sock_get_impl_name(server), "utcp") == 0);
    cpu_set_t cpus;
    CHECK(sched_getaffinity(0, sizeof(cpus), &cpus) == 0);
    int cores[2], count = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && count < 2; cpu++) {
        if (CPU_ISSET(cpu, &cpus)) cores[count++] = cpu;
    }
    CHECK(count > 0);
    if (count == 1) puts("SKIP distinct-CPU mux handoff: only one allowed CPU");
    /* The accepted socket moves across two independently owned epoll groups. */
    for (int i = 0; i < 2; i++) {
        struct receiver receiver = {.sock = server, .cpu = cores[i % count]};
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, receive_on_core, &receiver) == 0);
        char payload[4096];
        for (size_t j = 0; j < sizeof(payload); j++) payload[j] = "mux!"[j % 4];
        size_t sent = 0;
        for (int attempt = 0; sent < sizeof(payload) && attempt < 2000; attempt++) {
            struct iovec iov = {.iov_base = payload + sent, .iov_len = sizeof(payload) - sent};
            ssize_t bytes = spdk_sock_writev(client, &iov, 1);
            if (bytes < 0) {
                CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
                usleep(1000);
            } else {
                CHECK(bytes > 0);
                sent += bytes;
            }
        }
        CHECK(sent == sizeof(payload));
        CHECK(pthread_join(thread, NULL) == 0);
    }
    CHECK(spdk_sock_close(&server) == 0);
    CHECK(spdk_sock_close(&client) == 0);
    CHECK(spdk_sock_close(&listener) == 0);
    /* Keep the upstream POSIX implementation available for config overrides. */
    CHECK(spdk_sock_set_default_impl("posix") == 0);
    CHECK(mux_fini() == 0);
    puts("SPDK utcp mux loopback: PASS");
    return 0;
}
