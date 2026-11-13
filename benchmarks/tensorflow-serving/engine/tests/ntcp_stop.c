/* SIGTERM ends every ntcp owner and then ntcp: the owner core over ntcp's
 * in-process "loopback-pair" link (no NIC, no EAL). The link's owners are
 * the net's: N on the shared address 198.18.0.1 and the peer, owner N, on
 * 198.18.0.2 (ntcp runs exactly its configured owner threads, the peer one
 * of them). entry runs as TF Serving's main does: it listens on every owner,
 * connects round-robin to the peer's listener until each of the N owners has
 * a connection and the peer has accepted them, with a read pending on every
 * end, prints READY and never returns. The checker (engine.nix) then sends
 * SIGTERM and expects exit status 0, "mux_fini 0" below and every member of
 * the status file finished. mux_fini is wrapped (-Wl,--wrap=mux_fini) only
 * to print its result. */
#define _GNU_SOURCE
#include "tfs_owner.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    _exit(1); } } while (0)

#define PEER "198.18.0.2"
#define PORT 7070
#define MAX_OWNERS 16
#define CONNECTS 64       /* the most entry makes until every owner has one */
#define CONNECT_MS 2000

int __real_mux_fini(void);
int __wrap_mux_fini(void)
{
    int rc = __real_mux_fini();
    printf("ntcp-stop: mux_fini %d\n", rc);
    fflush(stdout);
    return rc;
}

static int entry(int argc, char **argv)
{
    CHECK(argc == 3);
    unsigned owners = (unsigned)atoi(argv[1]), peer = owners; /* the link's peer: owner N */
    CHECK(owners >= 2 && owners < MAX_OWNERS);
    struct tfs_net_config cfg;
    tfs_net_config_default(&cfg);
    cfg.owners = owners + 1;
    cfg.max_connections = cfg.owners * 128;
    cfg.stats_path = argv[2];
    struct tfs_net *net = NULL;
    CHECK(tfs_net_create(&net, &cfg) == 0);
    static char cookie;
    struct tfs_listener *l = NULL;
    CHECK(tfs_listener_create(net, &cookie, &l) == 0);
    /* Every owner binds; only the peer's address is connected to. */
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(tfs_listener_bind(l, (struct sockaddr *)&any, sizeof any) == PORT);
    CHECK(tfs_listener_start(l) == 0);

    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(inet_pton(AF_INET, PEER, &to.sin_addr) == 1);
    static char buffers[2 * CONNECTS][64];
    unsigned connected[MAX_OWNERS] = {0}, total = 0, accepted = 0, served = 0, reads = 0, made = 0,
             pending = 0;
    struct tfs_completion c[16];
    while (served < owners || accepted < total) {
        if (!pending && served < owners) {
            CHECK(made < CONNECTS);
            uint64_t id;
            CHECK(tfs_net_connect(net, (struct sockaddr *)&to, sizeof to, CONNECT_MS, NULL, &id) == 0);
            ++made;
            pending = 1;
        }
        int n = tfs_net_wait(net, c, 16, 10000);
        CHECK(n > 0);
        for (int i = 0; i < n; ++i) {
            if (c[i].type == TFS_CONNECT) {
                pending = 0;
                /* The peer's own connects to its address: whatever ntcp says. */
                unsigned owner = (unsigned)((c[i].connect_id - 1) % cfg.owners);
                if (owner == peer) {
                    if (c[i].result == 0) tfs_conn_close(c[i].conn);
                    continue;
                }
                CHECK(c[i].result == 0 && tfs_conn_owner(c[i].conn) == owner);
                if (!connected[owner]++) ++served;
                ++total;
            } else {
                CHECK(c[i].type == TFS_ACCEPT && c[i].result == 0 && c[i].cookie == &cookie);
                CHECK(tfs_conn_owner(c[i].conn) == peer);
                ++accepted;
            }
            CHECK(reads < 2 * CONNECTS);
            CHECK(tfs_conn_read(c[i].conn, buffers[reads], sizeof buffers[reads], NULL) == 0);
            ++reads;
        }
    }
    printf("READY owners=%u+peer connects=%u accepted_by_peer=%u connected:", owners, made, accepted);
    for (unsigned i = 0; i < owners; ++i) printf(" %u", connected[i]);
    printf("\n");
    fflush(stdout);
    for (;;) pause();
}

int main(int argc, char **argv)
{
    alarm(120);
    setvbuf(stdout, NULL, _IOLBF, 0);
    int rc = tfs_backend_run(argc, argv, entry);
    fprintf(stderr, "ntcp-stop: tfs_backend_run returned %d\n", rc);
    return 1;
}
