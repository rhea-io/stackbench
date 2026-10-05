/* Unprivileged loopback test: registration, mux lifecycle, accept, epoll and I/O.
 * No NVMe device, hugepages, EAL or evalsync coordinator required. */
#include "spdk/stdinc.h"
#include "spdk/sock.h"
#include "socket_mux.h"

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    exit(1); } } while (0)

static void readable(void *arg, struct spdk_sock_group *group, struct spdk_sock *sock) {
    char buf[4];
    CHECK(spdk_sock_recv(sock, buf, sizeof(buf)) == sizeof(buf));
    CHECK(memcmp(buf, "mux!", sizeof(buf)) == 0);
    *(bool *)arg = true;
}

int main(void) {
    struct mux_initializer init = {.program = "spdk-mux-smoke", .argc = 0, .argv = NULL};
    CHECK(mux_init(&init) >= 0);
    CHECK(spdk_sock_set_default_impl("utcp") == 0);
    CHECK(strcmp(spdk_sock_get_default_impl(), "utcp") == 0);
    struct spdk_sock *listener = spdk_sock_listen("127.0.0.1", 0, NULL);
    CHECK(listener != NULL);
    char addr[64];
    uint16_t port;
    CHECK(spdk_sock_getaddr(listener, addr, sizeof(addr), &port, NULL, 0, NULL) == 0);
    CHECK(port != 0);
    struct spdk_sock *client = spdk_sock_connect("127.0.0.1", port, NULL);
    CHECK(client != NULL);
    struct spdk_sock *server = spdk_sock_accept(listener);
    CHECK(server != NULL);
    struct spdk_sock_group *group = spdk_sock_group_create(NULL);
    CHECK(group != NULL);
    bool received = false;
    CHECK(spdk_sock_group_add_sock(group, server, readable, &received) == 0);
    struct iovec iov = {.iov_base = "mux!", .iov_len = 4};
    CHECK(spdk_sock_writev(client, &iov, 1) == 4);
    for (int i = 0; i < 1000 && !received; i++) {
        CHECK(spdk_sock_group_poll(group) >= 0);
        usleep(1000);
    }
    CHECK(received);
    CHECK(spdk_sock_group_remove_sock(group, server) == 0);
    CHECK(spdk_sock_group_close(&group) == 0);
    CHECK(spdk_sock_close(&server) == 0);
    CHECK(spdk_sock_close(&client) == 0);
    CHECK(spdk_sock_close(&listener) == 0);
    /* Keep the upstream POSIX implementation available for config overrides. */
    CHECK(spdk_sock_set_default_impl("posix") == 0);
    CHECK(mux_fini() == 0);
    puts("SPDK utcp mux loopback: PASS");
    return 0;
}
