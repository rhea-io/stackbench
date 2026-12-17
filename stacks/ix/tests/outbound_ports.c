/*
 * SIMULATED test of the source ports IX gives outbound connections when two
 * IX CPUs share the flow groups. 512 flow groups are split between the CPUs
 * as init_fgs() splits them (group j to CPU index j % 2), and the real
 * tcp_api.c (alloc_port, free_port, bsys_tcp_connect, bsys_tcp_close and the
 * hint pools of tcp_api_init_cpu), lwIP TCP and the socket layer choose and
 * release the ports. The NIC's RSS steering is modelled by a reference
 * Toeplitz hash over a reply's wire bytes, checked against Microsoft's
 * published RSS verification values. Cases 5 to 7 open connections to
 * sim_dp.c's scripted peer on an in-memory network, whose segments reach the
 * flow group RSS steers them to, and close them through TIME_WAIT expiry or
 * the slow timer's LAST_ACK limit on a manual clock. Case 8 closes sockets
 * whose connect has not returned yet, next to a connection holding handle 0,
 * and fails such connects at each failure exit of bsys_tcp_connect(), which
 * the harness forces (sim_fail_connect_step, sim_fail_payload_allocs).
 * Case 9 closes listeners: one on CPU 0 with handshakes on several of its
 * flow groups next to CPU 1's, and one with more pending connections than a
 * socket-layer batch has room for. Case 10 empties pools tcp_api.c
 * allocates from, as an empty DPDK pool leaves the caller's pointer as it
 * was: a listen fails, an accept resets the peer, and a hint pool without
 * a chunk panics, naming the pool. The two CPUs take turns on one thread;
 * there is no NIC, EAL or real TCP peer, so this is not evidence of
 * behaviour on a NIC.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#include "../sockets/include/ix_socket.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <rte_thash.h>

#include <ix/cfg.h>
#include <ix/cpu.h>
#include <ix/dpdk.h>
#include <ix/ethfg.h>
#include <ix/ethqueue.h>
#include <ix/syscall.h>
#include <ix/timer.h>

#undef IP_MF
#undef IP_DF
#undef IP_RF
#undef IP_OFFMASK
#include <lwip/tcp.h>
#include <lwip/tcp_impl.h>

#include "sim.h"

_Static_assert(RET_CONNREFUSED == 10 && RET_ADDRNOTAVAIL == 11, "RET_ADDRNOTAVAIL must be appended");

int tcp_api_init_cpu(void);
void ix_loop();
void ix_flush(void);
extern __thread struct bsys_arr *karr; /* the socket layer's batch */
DECLARE_PERCPU(void *, usys_iomap);

#define NR_FGS ETH_MAX_NUM_FG
#define CPU1_ID 5 /* differs from its index, as CFG.cpu[] entries may */
#define PORT_FIRST 1025
#define PORT_LAST 65534
#define NR_PORTS (PORT_LAST - PORT_FIRST + 1)
#define CONNECTS 24 /* per CPU and destination */
#define HINT_PORT 7000
#define LISTEN_PORT 8080
#define HANDSHAKES0 6 /* case 9a: on as many of CPU 0's flow groups */
#define HANDSHAKES1 4 /* and of CPU 1's */
#define MAX_PENDINGS 96 /* case 9b */
#define IP(a, b, c, d) (((uint32_t) (a) << 24) | ((b) << 16) | ((c) << 8) | (d))

struct dest {
    uint32_t ip; /* host order */
    uint16_t port;
};

static const struct dest dests[] = {
    /* HAProxy's runtime harness: four upstream ports of one address. */
    { SIM_PEER_IP, 9001 },
    { SIM_PEER_IP, 9002 },
    { SIM_PEER_IP, 9080 },
    { SIM_PEER_IP, 9003 },
    { IP(10, 0, 0, 3), 80 },
    { IP(192, 168, 7, 9), 443 },
};
#define NR_DESTS (sizeof(dests) / sizeof(dests[0]))
static const struct dest hint = { SIM_PEER_IP, HINT_PORT };

/* The RSS key of Microsoft's verification suite. */
static const uint8_t ms_key[40] = {
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3,
    0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3,
    0x80, 0x30, 0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

static const char *current_case = "setup";
static unsigned char cpu1_percpu[1 << 20] __attribute__((aligned(4096)));
static void *cpu_block[2];
static const int cpu_ids[2] = { 0, CPU1_ID };
static struct eth_fg test_fgs[NR_FGS];
static unsigned char held[65536]; /* 1 + the CPU index holding the port */
static struct sim_allocs baseline;
/* CPU 1's outbound flow group, as init.c gives each CPU one. */
static struct eth_fg cpu1_outbound_fg;

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "SIMULATED %s: check failed at %s:%d: %s\n", current_case,  \
                    __FILE__, __LINE__, #cond);                                         \
            abort();                                                                    \
        }                                                                               \
    } while (0)

#define WAIT(cond)                                                                      \
    do {                                                                                \
        int wait_steps_ = 0;                                                            \
        while (!(cond)) {                                                               \
            CHECK(++wait_steps_ < 10000);                                               \
            ix_loop();                                                                  \
        }                                                                               \
    } while (0)

static void begin(const char *name)
{
    current_case = name;
}

static void pass(void)
{
    printf("SIMULATED %s: ok\n", current_case);
}

static void on_cpu(int nr)
{
    offset = cpu_block[nr];
    CHECK(percpu_get(cpu_nr) == (unsigned) nr && percpu_get(cpu_id) == cpu_ids[nr]);
}

/* Toeplitz over the wire bytes as a NIC hashes them: source address,
 * destination address, source port, destination port. */
static uint32_t nic_hash(uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport)
{
    const uint8_t in[12] = {
        src >> 24, src >> 16, src >> 8, src, dst >> 24, dst >> 16, dst >> 8, dst,
        sport >> 8, sport, dport >> 8, dport,
    };
    uint32_t hash = 0;
    uint32_t window = (uint32_t) ms_key[0] << 24 | ms_key[1] << 16 | ms_key[2] << 8 | ms_key[3];
    int i, b;

    for (i = 0; i < 12; i++) {
        for (b = 7; b >= 0; b--) {
            if (in[i] & (1 << b))
                hash ^= window;
            window = window << 1 | ((ms_key[i + 4] >> b) & 1);
        }
    }
    return hash;
}

/* The flow group eth_recv() steers a reply of IX's connection @port -> @d
 * to, and the CPU owning it. */
static int reply_fg(const struct dest *d, uint16_t port)
{
    return nic_hash(d->ip, SIM_IX_IP, d->port, port) % nr_flow_groups[0];
}

static int reply_cpu(const struct dest *d, uint16_t port)
{
    return fgs[reply_fg(d, port)]->cur_cpu;
}

static int local_ports(const struct dest *d, int nr)
{
    int port, n = 0;

    for (port = PORT_FIRST; port <= PORT_LAST; port++)
        n += reply_cpu(d, port) == cpu_ids[nr];
    return n;
}

static void check_released(void)
{
    struct sim_allocs now;

    sim_dp_allocs(&now);
    CHECK(now.tcp_pcb == baseline.tcp_pcb && now.tcp_seg == baseline.tcp_seg);
    CHECK(now.pbuf == baseline.pbuf && now.pbuf_payload == baseline.pbuf_payload);
    CHECK(now.api == baseline.api && now.id == baseline.id);
    CHECK(now.sockets == baseline.sockets);
}

static struct tcp_pcb *stub_pcb(const struct dest *d)
{
    static struct tcp_pcb pcb;

    memset(&pcb, 0, sizeof(pcb));
    pcb.remote_ip.addr = htonl(d->ip);
    pcb.remote_port = d->port;
    return &pcb;
}

static int take_port(const struct dest *d, int nr)
{
    struct ip_tuple id = { .src_ip = SIM_IX_IP, .dst_ip = d->ip, .dst_port = d->port };

    on_cpu(nr);
    if (alloc_port(&id))
        return -1;
    CHECK(id.src_port >= PORT_FIRST && id.src_port <= PORT_LAST && !held[id.src_port]);
    /* Never another CPU's port. */
    CHECK(reply_cpu(d, id.src_port) == cpu_ids[nr]);
    held[id.src_port] = 1 + nr;
    return id.src_port;
}

static void release_port(const struct dest *d, int port)
{
    CHECK(held[port]);
    on_cpu(held[port] - 1);
    free_port(port, stub_pcb(d));
    held[port] = 0;
}

/* IX's PCB of a new connection to @d on @fg: the one whose port is not held. */
static struct tcp_pcb *new_pcb(struct eth_fg *fg, const struct dest *d)
{
    struct hlist_node *cur, *n;

    hlist_for_each(&fg->active_buckets, cur) {
        struct tcp_hash_entry *he = hlist_entry(cur, struct tcp_hash_entry, hash_link);

        hlist_for_each(&he->pcbs, n) {
            struct tcp_pcb *pcb = hlist_entry(n, struct tcp_pcb, link);

            if (pcb->remote_ip.addr == htonl(d->ip) && pcb->remote_port == d->port &&
                !held[pcb->local_port])
                return pcb;
        }
    }
    return NULL;
}

static void case_rss_reference(void)
{
    static const struct {
        uint32_t src, dst;
        uint16_t sport, dport;
        uint32_t hash;
    } vectors[] = {
        { IP(66, 9, 149, 187), IP(161, 142, 100, 80), 2794, 1766, 0x51ccc178 },
        { IP(199, 92, 111, 2), IP(65, 69, 140, 83), 14230, 4739, 0xc626b0ea },
        { IP(24, 19, 198, 95), IP(12, 22, 207, 184), 12898, 38024, 0x5c2b394a },
        { IP(38, 27, 205, 30), IP(209, 142, 163, 6), 48228, 2217, 0xafc7327f },
        { IP(153, 39, 163, 191), IP(202, 188, 127, 2), 44251, 1303, 0x10e828a2 },
    };
    size_t i;

    begin("case 1 (reference NIC hash and tcp_api.c's software hash agree)");
    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        /* tcp_api.c's tuple: host-order words, the reply's source first. */
        struct rte_ipv4_tuple tuple = {
            .src_addr = vectors[i].src,
            .dst_addr = vectors[i].dst,
            .sport = vectors[i].sport,
            .dport = vectors[i].dport,
        };

        CHECK(nic_hash(vectors[i].src, vectors[i].dst, vectors[i].sport, vectors[i].dport) ==
              vectors[i].hash);
        CHECK(rte_softrss((uint32_t *) &tuple, RTE_THASH_V4_L4_LEN, dpdk_rss_key) ==
              vectors[i].hash);
    }
    pass();
}

struct conn {
    long handle;
    int nr;
    int port;
};

static long connect_on(int nr, const struct dest *d, unsigned long *hashes, int *port)
{
    struct ip_tuple id = { .dst_ip = d->ip, .dst_port = d->port };
    unsigned long before;
    struct tcp_pcb *pcb;
    long handle;
    int fg;

    on_cpu(nr);
    before = sim_rss_hashes();
    handle = bsys_tcp_connect(&id, 1000);
    *hashes = sim_rss_hashes() - before;
    CHECK(handle >= 0);

    /* The connection lives on a flow group of the calling CPU... */
    fg = (int) (handle >> 48);
    CHECK(fg < NR_FGS && fgs[fg]->cur_cpu == cpu_ids[nr]);
    pcb = new_pcb(fgs[fg], d);
    CHECK(pcb && pcb->state == SYN_SENT && pcb->local_ip.addr == htonl(SIM_IX_IP));
    CHECK(pcb->local_port >= PORT_FIRST && pcb->local_port <= PORT_LAST);
    /* ...and the NIC steers its replies to that very group. */
    CHECK(reply_fg(d, pcb->local_port) == fg);
    held[pcb->local_port] = 1 + nr;
    *port = pcb->local_port;
    return handle;
}

static void close_conn(struct conn *c)
{
    on_cpu(c->nr);
    CHECK(bsys_tcp_close(c->handle, 1) == RET_OK);
    held[c->port] = 0;
}

static void case_cpu_local_connects(void)
{
    static struct conn conns[2 * NR_DESTS * CONNECTS];
    unsigned long hashes, total = 0, most = 0;
    int nr, i, n = 0, connects = 0;
    size_t d;

    begin("case 2 (every connect on CPU c gets a port whose replies reach c's flow groups)");
    for (nr = 0; nr < 2; nr++) {
        for (d = 0; d < NR_DESTS; d++) {
            for (i = 0; i < CONNECTS; i++, n++) {
                conns[n].nr = nr;
                conns[n].handle = connect_on(nr, &dests[d], &hashes, &conns[n].port);
                /* Candidates hashed, beyond the flow-group pick of the port. */
                hashes--;
                total += hashes;
                if (hashes > most)
                    most = hashes;
                connects++;
            }
        }
    }
    printf("SIMULATED %s: %d connects, %.2f candidate hashes per connect on average, %lu at most\n",
           current_case, connects, (double) total / connects, most);
    /* About one candidate per CPU owning flow groups. */
    CHECK(total <= 4ul * connects);

    for (i = 0; i < n; i++)
        close_conn(&conns[i]);
    eth_process_recv(); /* drops the SYNs and RSTs nobody receives */
    check_released();
    pass();
}

static void case_exhaustion(void)
{
    static int ports0[65536], ports1[65536];
    const struct dest *d = &dests[0];
    struct sim_allocs before_allocs, after_allocs;
    struct ip_tuple id = { .src_ip = SIM_IX_IP, .dst_ip = d->ip, .dst_port = d->port };
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(d->ip),
        .sin_port = htons(d->port),
    };
    struct epoll_event ev = { .events = EPOLLOUT };
    int expect0 = local_ports(d, 0), expect1 = local_ports(d, 1);
    int n0 = 0, n1 = 0, port, ep, fd, err, i;
    socklen_t len = sizeof(err);
    unsigned long before;

    begin("case 3 (all of a CPU's ports taken: the connect fails, no other CPU's port is used)");
    CHECK(expect0 > 0 && expect1 > 0 && expect0 + expect1 == NR_PORTS);

    while ((port = take_port(d, 0)) > 0)
        ports0[n0++] = port;
    CHECK(n0 == expect0);
    /* The failing search is bounded: one hash per port of the range. */
    on_cpu(0);
    before = sim_rss_hashes();
    CHECK(alloc_port(&id) == -1);
    printf("SIMULATED %s: CPU 0 took its %d ports; a search without a free one hashed %lu "
           "candidates\n", current_case, n0, sim_rss_hashes() - before);
    CHECK(sim_rss_hashes() - before == NR_PORTS);

    /* bsys_tcp_connect() fails explicitly and keeps nothing. */
    sim_dp_allocs(&before_allocs);
    CHECK(bsys_tcp_connect(&id, 1000) == -RET_ADDRNOTAVAIL);
    sim_dp_allocs(&after_allocs);
    CHECK(!memcmp(&before_allocs, &after_allocs, sizeof(before_allocs)));

    /* Through the socket layer: SO_ERROR and EPOLLERR, or connect() itself. */
    ep = ix_epoll_create(8);
    CHECK(ep >= 0);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    ev.data.fd = fd;
    CHECK(ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS);
    ix_loop();
    memset(&ev, 0, sizeof(ev));
    CHECK(ix_epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.fd == fd && (ev.events & EPOLLERR));
    CHECK(ix_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == EADDRNOTAVAIL);
    CHECK(ix_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0);
    CHECK(ix_close(fd) == 0);
    fd = ix_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EADDRNOTAVAIL);
    CHECK(ix_close(fd) == 0);
    CHECK(ix_close(ep) == 0);

    /* CPU 1's ports were all left free, and only they are CPU 1's. */
    while ((port = take_port(d, 1)) > 0)
        ports1[n1++] = port;
    CHECK(n1 == expect1);

    /* A released port is reused, by its own CPU only. */
    release_port(d, ports1[n1 / 2]);
    CHECK(take_port(d, 0) == -1);
    CHECK(take_port(d, 1) == ports1[n1 / 2]);
    release_port(d, ports0[n0 / 2]);
    CHECK(take_port(d, 1) == -1);
    CHECK(take_port(d, 0) == ports0[n0 / 2]);

    for (i = 0; i < n0; i++)
        release_port(d, ports0[i]);
    for (i = 0; i < n1; i++)
        release_port(d, ports1[i]);
    /* Every port came back. */
    while ((port = take_port(d, 0)) > 0)
        ports0[n0++] = port;
    CHECK(n0 == 2 * expect0);
    for (i = expect0; i < n0; i++)
        release_port(d, ports0[i]);
    check_released();
    pass();
}

static void case_hint_target(void)
{
    static int ports[2][300];
    int nr, other, i, n, room, room2;
    unsigned long before;

    begin("case 4 (the hint target still uses its precomputed CPU-local ports)");
    for (nr = 0; nr < 2; nr++) {
        on_cpu(nr);
        /* More than one chunk of the hint pool. */
        for (i = 0; i < 300; i++) {
            int expect = sim_hint_next_port();

            CHECK(expect > 0);
            before = sim_rss_hashes();
            ports[nr][i] = take_port(&hint, nr);
            CHECK(ports[nr][i] == expect && sim_rss_hashes() == before);
        }
    }
    /* A released hint port goes back to the pool of the CPU it came from. */
    for (nr = 0; nr < 2; nr++) {
        other = 1 - nr;
        for (i = 0; i < 300; i++) {
            int port = ports[nr][i];

            on_cpu(nr);
            n = sim_hint_recycled(port, &room);
            release_port(&hint, port);
            on_cpu(nr);
            if (room > 1)
                CHECK(sim_hint_recycled(port, &room2) == n + 1);
            on_cpu(other);
            CHECK(sim_hint_recycled(port, &room2) == 0);
        }
    }
    check_released();
    pass();
}

static int is_state(const struct sim_peer *p, const char *state)
{
    return !strcmp(sim_pcb_state(p), state);
}

static int so_error(int fd)
{
    int err = -1;
    socklen_t len = sizeof(err);

    CHECK(ix_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0);
    return err;
}

/* Connects CPU 0's socket layer to the scripted peer @p listening at @d.
 * Returns the descriptor once established, or -1 with the connect's error
 * in @err. */
static int open_conn(struct sim_peer *p, const struct dest *d, int *err)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(d->ip),
        .sin_port = htons(d->port),
    };
    int fd;

    on_cpu(0);
    sim_peer_init(p, d->port);
    p->listen = SIM_PEER_ACCEPT;
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS);
    /* The connect's return reports a missing source port. */
    ix_loop();
    if ((*err = so_error(fd))) {
        CHECK(ix_close(fd) == 0);
        sim_peer_fini(p);
        return -1;
    }
    WAIT(p->established && is_state(p, "ESTABLISHED"));
    /* A port of CPU 0, whose replies reach the PCB's flow group. */
    CHECK(reply_cpu(d, p->ix_port) == cpu_ids[0]);
    return fd;
}

/* Takes every free port CPU 0 has for @d into @ports; returns how many. */
static int take_all(const struct dest *d, int *ports)
{
    int port, n = 0;

    while ((port = take_port(d, 0)) > 0)
        ports[n++] = port;
    return n;
}

static void release_all(const struct dest *d, const int *ports, int n)
{
    int i;

    for (i = 0; i < n; i++)
        release_port(d, ports[i]);
}

/* With every other port of CPU 0 taken, @port is the one it allocates. */
static void check_reallocated(const struct dest *d, int port, int *ports, int n)
{
    held[port] = 0;
    CHECK(take_port(d, 0) == port);
    CHECK(take_port(d, 0) == -1);
    release_port(d, port);
    release_all(d, ports, n);
}

static void case_time_wait_expiry(void)
{
    static int ports[65536];
    const struct dest *d = &dests[0];
    struct sim_peer p;
    struct eth_fg *fg;
    int fd, port, n, err;

    begin("case 5 (an outbound connection we close keeps its port through TIME_WAIT, then CPU 0 "
          "allocates the port again)");
    fd = open_conn(&p, d, &err);
    CHECK(fd >= 0);
    port = p.ix_port;
    held[port] = 1;
    /* Alone on its flow group: no active PCB there for tcp_slowtmr(). */
    fg = fgs[reply_fg(d, port)];
    CHECK(sim_fg_pcbs(fg) == 1);
    CHECK(ix_close(fd) == 0);
    WAIT(p.got_fin && is_state(&p, "FIN_WAIT_2"));
    sim_peer_fin(&p);
    WAIT(is_state(&p, "TIME_WAIT"));
    CHECK(sim_fg_pcbs(fg) == 1);
    /* TIME_WAIT holds the port: CPU 0 has every other one of its own. */
    n = take_all(d, ports);
    CHECK(n == local_ports(d, 0) - 1);
    sim_set_step_us(250 * 1000);
    WAIT(is_state(&p, "NONE"));
    sim_set_step_us(1000);
    CHECK(sim_fg_pcbs(fg) == 0);
    check_reallocated(d, port, ports, n);
    sim_peer_fini(&p);
    check_released();
    pass();
}

static void case_last_ack_removal(void)
{
    static int ports[65536];
    const struct dest *d = &dests[0];
    struct sim_peer q;
    struct eth_fg *fg;
    uint32_t fin_tick;
    int fd, port, n, err;

    begin("case 6 (an outbound connection the slow timer removes in LAST_ACK past 2*TCP_MSL: CPU "
          "0 allocates its port again)");
    fd = open_conn(&q, d, &err);
    CHECK(fd >= 0);
    port = q.ix_port;
    held[port] = 1;
    fg = fgs[reply_fg(d, port)];
    sim_peer_fin(&q);
    WAIT(is_state(&q, "CLOSE_WAIT"));
    fin_tick = fg->tcp_ticks;
    q.blackhole = 1;
    CHECK(ix_close(fd) == 0);
    WAIT(q.dropped == 1);
    CHECK(is_state(&q, "LAST_ACK"));
    n = take_all(d, ports);
    CHECK(n == local_ports(d, 0) - 1);
    sim_set_step_us(250 * 1000);
    WAIT(is_state(&q, "NONE"));
    sim_set_step_us(1000);
    /* At the LAST_ACK limit, in tcp_slowtmr() ticks from the peer's FIN,
     * with retransmissions left: tcp_slowtmr's removal, not the
     * retransmission timer's. */
    CHECK(fg->tcp_ticks - fin_tick >= sim_tcp_last_ack_ticks);
    CHECK(q.dropped > 1 && q.dropped < 1 + sim_tcp_maxrtx);
    check_reallocated(d, port, ports, n);
    sim_peer_fini(&q);
    check_released();
    pass();
}

static void case_churn(void)
{
    static int uses[65536];
    const struct dest *d = &dests[0];
    int ports = local_ports(d, 0), total = ports + 1024;
    int i, fd, err, reused = 0;
    struct sim_peer p;

    begin("case 7 (more connections than CPU 0 has ports for one destination, each ended by "
          "TIME_WAIT expiry or the LAST_ACK limit: no EADDRNOTAVAIL)");
    /* Four loops per connection: far more than 2*TCP_MSL pass before
     * CPU 0's ports are used up once. */
    sim_set_step_us(10 * 1000);
    for (i = 0; i < total; i++) {
        fd = open_conn(&p, d, &err);
        if (fd < 0) {
            fprintf(stderr, "SIMULATED %s: connect %d of %d failed: %s\n", current_case, i + 1,
                    total, strerror(err));
            abort();
        }
        reused += uses[p.ix_port]++ > 0;
        if (i % 2 == 0) {
            /* We close first: TIME_WAIT. */
            CHECK(ix_close(fd) == 0);
            WAIT(p.got_fin && is_state(&p, "FIN_WAIT_2"));
            sim_peer_fin(&p);
            WAIT(is_state(&p, "TIME_WAIT"));
            sim_peer_fini(&p);
        } else {
            /* The peer closes first and is then gone: our FIN is lost. */
            sim_peer_fin(&p);
            WAIT(is_state(&p, "CLOSE_WAIT"));
            sim_peer_fini(&p);
            CHECK(ix_close(fd) == 0);
            WAIT(is_state(&p, "LAST_ACK"));
        }
    }
    sim_set_step_us(250 * 1000);
    WAIT(sim_pcbs() == 0);
    sim_set_step_us(1000);
    printf("SIMULATED %s: %d connections over CPU 0's %d ports, %d of them on a port used "
           "before\n", current_case, total, ports, reused);
    CHECK(reused >= total - ports);
    check_released();
    pass();
}

static int same_allocs(const struct sim_allocs *a, const struct sim_allocs *b)
{
    return a->tcp_pcb == b->tcp_pcb && a->tcp_pcb_listen == b->tcp_pcb_listen &&
           a->tcp_seg == b->tcp_seg && a->pbuf == b->pbuf &&
           a->pbuf_payload == b->pbuf_payload && a->api == b->api && a->id == b->id &&
           a->sockets == b->sockets;
}

/* IX's PCB of its connection to @d from @port, or NULL. */
static struct tcp_pcb *conn_pcb(const struct dest *d, int port)
{
    struct eth_fg *fg = fgs[reply_fg(d, port)];
    struct hlist_node *cur, *n;

    hlist_for_each(&fg->active_buckets, cur) {
        struct tcp_hash_entry *he = hlist_entry(cur, struct tcp_hash_entry, hash_link);

        hlist_for_each(&he->pcbs, n) {
            struct tcp_pcb *pcb = hlist_entry(n, struct tcp_pcb, link);

            if (pcb->remote_ip.addr == htonl(d->ip) && pcb->remote_port == d->port &&
                pcb->local_port == port)
                return pcb;
        }
    }
    return NULL;
}

/* Case 8's connection holding API index 0 on flow group 0: handle 0, what a
 * close without a handle used to name. */
static const struct dest *const keeper_dest = &dests[1];
static struct sim_peer keeper;
static int keeper_fd;
static size_t keeper_rx;

/* The keeper is still open, still handle 0, and its descriptor still
 * carries data both ways. */
static void check_keeper(void)
{
    struct tcp_pcb *pcb = conn_pcb(keeper_dest, keeper.ix_port);
    char c = 0;

    on_cpu(0);
    CHECK(pcb && pcb->state == ESTABLISHED && sim_api_handle(pcb->callback_arg) == 0);
    CHECK(!keeper.got_rst && !keeper.got_fin);
    CHECK(ix_send(keeper_fd, "k", 1, 0) == 1);
    keeper_rx++;
    WAIT(keeper.rx_len == keeper_rx);
    sim_peer_send(&keeper, "K", 1);
    WAIT(ix_recv(keeper_fd, &c, 1, 0) == 1);
    CHECK(c == 'K');
    /* Leaves nothing in flight: the byte sent is acknowledged, the
     * receive's recv_done has run. */
    WAIT(karr->len == 0 && pcb->unacked == NULL);
}

/* socket(), SO_LINGER {1,0} if @linger, a non-blocking connect() to @d,
 * then close() with no loop in between. Until the connect returns no call
 * queues a command, as none has a native handle to name, and the descriptor
 * is not handed out again. */
static int connect_then_close(int ep, const struct dest *d, int linger)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(d->ip),
        .sin_port = htons(d->port),
    };
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP };
    unsigned long queued;
    int fd, other;

    on_cpu(0);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS);
    queued = karr->len;
    CHECK(queued > 0 && karr->descs[queued - 1].sysnr == KSYS_TCP_CONNECT);
    if (linger)
        CHECK(ix_setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    ev.data.fd = fd;
    CHECK(ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    CHECK(so_error(fd) == 0);
    CHECK(ix_send(fd, "x", 1, 0) == -1 && errno == ENOTCONN);
    CHECK(ix_shutdown(fd, SHUT_WR) == -1 && errno == ENOTCONN);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EALREADY);
    CHECK(ix_close(fd) == 0);
    CHECK(karr->len == queued);
    other = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(other >= 0 && other != fd);
    CHECK(ix_close(other) == 0);
    return fd;
}

enum { PENDING_ACCEPTED, PENDING_SILENT, PENDING_REFUSED, PENDING_NO_PORT, PENDING_LINGER };

/* A socket closed before its connect returned, as @mode answers that
 * connect: once the return names the connection, its close is issued, and
 * the descriptor, socket and port are released once. */
static void close_pending(int ep, int mode)
{
    static int ports[65536];
    const struct dest *d = &dests[0];
    struct sim_allocs before, after;
    struct epoll_event ev;
    struct sim_peer p;
    long objects, ports_held;
    int fd, n = 0, pcbs;

    on_cpu(0);
    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    ports_held = sim_ports_held();
    pcbs = sim_pcbs();
    if (mode == PENDING_NO_PORT) {
        /* Every port of CPU 0 for @d, but the keeper's if it is one. */
        n = take_all(d, ports);
        CHECK(n == local_ports(d, 0) - (reply_cpu(d, keeper.ix_port) == cpu_ids[0]));
    } else {
        sim_peer_init(&p, d->port);
        p.listen = mode == PENDING_REFUSED ? SIM_PEER_REFUSE : SIM_PEER_ACCEPT;
        p.blackhole = mode == PENDING_SILENT;
    }

    fd = connect_then_close(ep, d, mode == PENDING_LINGER);

    switch (mode) {
    case PENDING_ACCEPTED:
        /* The peer answers before the return is handled; the close sends
         * a FIN, and TIME_WAIT keeps the port until it expires. */
        WAIT(p.got_fin && sim_socket_allocs() == objects);
        CHECK(p.established && !p.got_rst && p.rx_len == 0);
        sim_peer_fin(&p);
        WAIT(is_state(&p, "TIME_WAIT"));
        CHECK(sim_ports_held() == ports_held + 1);
        sim_set_step_us(250 * 1000);
        WAIT(is_state(&p, "NONE"));
        sim_set_step_us(1000);
        break;
    case PENDING_SILENT:
        /* Closed in SYN_SENT: the PCB and its port go at once. */
        WAIT(p.dropped == 1 && sim_socket_allocs() == objects);
        CHECK(is_state(&p, "NONE") && !p.established);
        break;
    case PENDING_REFUSED:
        WAIT(p.refused == 1 && sim_socket_allocs() == objects);
        CHECK(is_state(&p, "NONE"));
        break;
    case PENDING_NO_PORT:
        /* No connection: the connect's return releases the descriptor. */
        ix_loop();
        CHECK(sim_socket_allocs() == objects);
        release_all(d, ports, n);
        break;
    case PENDING_LINGER:
        /* IX acknowledged the peer's SYN-ACK, then reset the connection. */
        WAIT(p.got_rst && sim_socket_allocs() == objects);
        CHECK(p.snd_una == p.iss + 1 && !p.got_fin && is_state(&p, "NONE"));
        break;
    }
    if (mode != PENDING_NO_PORT)
        sim_peer_fini(&p);

    CHECK(sim_pcbs() == pcbs && sim_ports_held() == ports_held);
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after));
    /* Nothing is left of it in the epoll, and its descriptor is free. */
    CHECK(ix_epoll_wait(ep, &ev, 1, 0) == 0);
    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == fd);
    CHECK(ix_close(fd) == 0);
    check_keeper();
}

/* bsys_tcp_connect()'s failure exits: sim.h's failing steps, then these. */
enum { EXIT_NO_PORT = SIM_CONNECT_STEPS, EXIT_SYN };

struct connect_exit {
    const char *name;
    int exit;
    long ret; /* the connect's return */
    int err;  /* SO_ERROR of a socket left open, or -1 for any error */
    int hint; /* also run against the hint target, with its own port pool */
};

/* The descriptor event @e names, or -1. */
static long event_cookie(const struct bsys_desc *e)
{
    switch (e->sysnr) {
    case USYS_TCP_CONNECTED:
    case USYS_TCP_RECV:
    case USYS_TCP_SENT:
    case USYS_TCP_DEAD:
        return (long) e->argb;
    default:
        return -1;
    }
}

/* No event of the last loop names @fd, and no command is queued whose
 * return could. */
static void check_quiet(int fd)
{
    struct bsys_arr *events = percpu_get(usys_arr);
    unsigned long i;

    for (i = 0; i < events->len; i++)
        CHECK(event_cookie(&events->descs[i]) != fd);
    CHECK(karr->len == 0);
}

/* socket() hands out @fd again after its connect failed. The next loops
 * leave that socket alone, in the epoll, and it then carries a connection. */
static void check_reused(int ep, int fd)
{
    const struct dest *d = &dests[0];
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(d->ip),
        .sin_port = htons(d->port),
    };
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP };
    struct sim_peer p;
    long objects = sim_socket_allocs();
    int i;

    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == fd);
    ev.data.fd = fd;
    CHECK(ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    for (i = 0; i < 3; i++) {
        ix_loop();
        check_quiet(fd);
    }
    CHECK(so_error(fd) == 0 && ix_epoll_wait(ep, &ev, 1, 0) == 0);

    sim_peer_init(&p, d->port);
    p.listen = SIM_PEER_ACCEPT;
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS);
    WAIT(p.established && is_state(&p, "ESTABLISHED"));
    CHECK(ix_epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.fd == fd && (ev.events & EPOLLOUT));
    CHECK(ix_send(fd, "r", 1, 0) == 1);
    WAIT(p.rx_len == 1);
    CHECK(p.rx[0] == 'r' && !p.got_rst);
    CHECK(ix_setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    CHECK(ix_close(fd) == 0);
    WAIT(p.got_rst && sim_socket_allocs() == objects);
    sim_peer_fini(&p);
}

/* A connect to @d made to fail at @x, its socket closed before the return
 * if @closed or left open: the return names the descriptor, nothing else
 * ever does, and the connect keeps nothing. */
static void fail_connect(int ep, const struct connect_exit *x, const struct dest *d, int closed)
{
    static int ports[65536];
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(d->ip),
        .sin_port = htons(d->port),
    };
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP };
    struct sim_allocs before, after;
    struct bsys_ret *r;
    long objects, ports_held;
    int fd, n = 0, pcbs, hint_port = -1, recycled = 0, room = 0, room2;

    on_cpu(0);
    CHECK(karr->len == 0);
    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    ports_held = sim_ports_held();
    pcbs = sim_pcbs();
    if (x->exit == EXIT_NO_PORT)
        n = take_all(d, ports);
    if (d == &hint) {
        hint_port = sim_hint_next_port();
        CHECK(hint_port > 0);
        recycled = sim_hint_recycled(hint_port, &room);
    }

    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    ev.data.fd = fd;
    CHECK(ix_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    CHECK(ix_connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1 && errno == EINPROGRESS);
    CHECK(karr->len == 1 && karr->descs[0].sysnr == KSYS_TCP_CONNECT);
    if (closed)
        CHECK(ix_close(fd) == 0);
    if (x->exit == EXIT_SYN)
        sim_fail_payload_allocs(1); /* the SYN's header pbuf */
    else if (x->exit != EXIT_NO_PORT)
        sim_fail_connect_step(x->exit);

    ix_loop();
    /* This connect met the failure... */
    CHECK(sim_failures_pending() == 0);
    check_quiet(fd);
    /* ...and its return, the only one of the loop, names the descriptor. */
    r = (struct bsys_ret *) &karr->descs[0];
    CHECK(r->sysnr == KSYS_TCP_CONNECT && r->cookie == (uint64_t) fd && r->ret == x->ret);
    if (closed) {
        CHECK(sim_socket_allocs() == objects);
    } else {
        CHECK(x->err < 0 ? so_error(fd) != 0 : so_error(fd) == x->err);
        memset(&ev, 0, sizeof(ev));
        CHECK(ix_epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.fd == fd && (ev.events & EPOLLERR));
        /* No connection: the close frees the socket at once. */
        CHECK(karr->len == 0 && ix_close(fd) == 0 && karr->len == 0);
        CHECK(sim_socket_allocs() == objects);
    }
    CHECK(ix_epoll_wait(ep, &ev, 1, 0) == 0);

    if (x->exit == EXIT_NO_PORT)
        release_all(d, ports, n);
    if (hint_port > 0) {
        /* The port is back in this CPU's hint pool; a chunk it fills is
         * queued for reuse. */
        n = sim_hint_recycled(hint_port, &room2);
        CHECK(room > 1 ? n == recycled + 1 : room2 > room);
    }
    CHECK(sim_pcbs() == pcbs && sim_ports_held() == ports_held);
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after));

    check_reused(ep, fd);
    CHECK(sim_pcbs() == pcbs && sim_ports_held() == ports_held);
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after));
    check_keeper();
}

static void case_close_while_connecting(void)
{
    static const struct {
        int mode;
        const char *name;
    } subcases[] = {
        { PENDING_ACCEPTED, "case 8a (socket, non-blocking connect, close before the connect "
                            "returns, the peer accepting: no guessed handle is closed, the "
                            "returned one gets a FIN, descriptor, socket and port are released "
                            "once; the connection holding handle 0 is untouched)" },
        { PENDING_SILENT, "case 8b (the same with the SYN unanswered: closed in SYN_SENT)" },
        { PENDING_REFUSED, "case 8c (the same with the connect refused)" },
        { PENDING_NO_PORT, "case 8d (the same with the connect failing with EADDRNOTAVAIL: "
                           "released at its return)" },
        { PENDING_LINGER, "case 8e (the same with SO_LINGER {1,0}: the returned handle is "
                          "reset)" },
    };
    static const struct connect_exit exits[] = {
        { "case 8f (bsys_tcp_connect without an ID tuple: closed before the return or left "
          "open, the failed return is all that names the descriptor, a socket reusing it is "
          "untouched, and every count is back)", SIM_CONNECT_ID, -RET_FAULT, -1, 0 },
        { "case 8g (the same with the caller's tuple faulting)", SIM_CONNECT_COPY, -RET_FAULT,
          -1, 0 },
        { "case 8h (the same without a source port)", EXIT_NO_PORT, -RET_ADDRNOTAVAIL,
          EADDRNOTAVAIL, 0 },
        { "case 8i (the same with tcp_new failing, also to the hint target: its port goes "
          "back to the hint pool)", SIM_CONNECT_TCP_NEW, -RET_NOMEM, ENOMEM, 1 },
        { "case 8j (the same without an API object)", SIM_CONNECT_API, -RET_NOMEM, ENOMEM, 1 },
        { "case 8k (the same with tcp_bind failing)", SIM_CONNECT_BIND, -RET_NOMEM, ENOMEM, 1 },
        { "case 8l (the same with tcp_connect's SYN not queued for want of a pbuf: no dead "
          "event)", EXIT_SYN, -RET_NOMEM, ENOMEM, 1 },
    };
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    struct sim_allocs keeper_allocs;
    int port, ep, err;
    size_t i;

    begin("case 8 (setup: a connection holding API index 0 on flow group 0)");
    on_cpu(0);
    CHECK(fgs[0]->cur_cpu == cpu_ids[0]);
    for (port = PORT_FIRST; port <= PORT_LAST; port++)
        if (!held[port] && reply_fg(keeper_dest, port) == 0)
            break;
    CHECK(port <= PORT_LAST);
    sim_port_cursor(port);
    sim_api_next(0);
    keeper_fd = open_conn(&keeper, keeper_dest, &err);
    CHECK(keeper_fd >= 0 && keeper.ix_port == port);
    held[port] = 1;
    keeper_rx = 0;
    check_keeper();
    ep = ix_epoll_create(8);
    CHECK(ep >= 0);
    sim_dp_allocs(&keeper_allocs);

    for (i = 0; i < sizeof(subcases) / sizeof(subcases[0]); i++) {
        begin(subcases[i].name);
        close_pending(ep, subcases[i].mode);
        pass();
    }
    for (i = 0; i < sizeof(exits) / sizeof(exits[0]); i++) {
        begin(exits[i].name);
        fail_connect(ep, &exits[i], &dests[0], 1);
        fail_connect(ep, &exits[i], &dests[0], 0);
        if (exits[i].hint) {
            fail_connect(ep, &exits[i], &hint, 1);
            fail_connect(ep, &exits[i], &hint, 0);
        }
        pass();
    }

    begin("case 8 (teardown)");
    CHECK(ix_close(ep) == 0);
    CHECK(ix_setsockopt(keeper_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    CHECK(ix_close(keeper_fd) == 0);
    WAIT(keeper.got_rst && sim_pcbs() == 0);
    held[port] = 0;
    sim_peer_fini(&keeper);
    check_released();
}

/* The flow group a peer's segment from @peer_port to LISTEN_PORT reaches. */
static int syn_fg(int peer_port)
{
    return nic_hash(SIM_PEER_IP, SIM_IX_IP, peer_port, LISTEN_PORT) % nr_flow_groups[0];
}

/* IX's PCB of the handshake from @peer_port to LISTEN_PORT, or NULL. */
static struct tcp_pcb *handshake_pcb(int peer_port)
{
    struct eth_fg *fg = fgs[syn_fg(peer_port)];
    struct hlist_node *cur, *n;

    hlist_for_each(&fg->active_buckets, cur) {
        struct tcp_hash_entry *he = hlist_entry(cur, struct tcp_hash_entry, hash_link);

        hlist_for_each(&he->pcbs, n) {
            struct tcp_pcb *pcb = hlist_entry(n, struct tcp_pcb, link);

            if (pcb->local_port == LISTEN_PORT && pcb->remote_port == peer_port)
                return pcb;
        }
    }
    return NULL;
}

/* @nr peer ports from @from on whose segments reach CPU index @cpu, on as
 * many flow groups if @distinct. Returns the port after the last. */
static int peer_ports(int cpu, int from, int nr, int distinct, int *ports)
{
    static unsigned char used[NR_FGS];
    int port, n = 0;

    memset(used, 0, sizeof(used));
    for (port = from; n < nr && port < 65536; port++) {
        int fg = syn_fg(port);

        if (fgs[fg]->cur_cpu != cpu_ids[cpu] || (distinct && used[fg]))
            continue;
        used[fg] = 1;
        ports[n++] = port;
    }
    CHECK(n == nr);
    return port;
}

static int all_dropped_once(const struct sim_peer *p, int n)
{
    int i;

    for (i = 0; i < n; i++)
        if (p[i].dropped != 1)
            return 0;
    return 1;
}

static int all_reset(const struct sim_peer *p, int n)
{
    int i;

    for (i = 0; i < n; i++)
        if (!p[i].got_rst)
            return 0;
    return 1;
}

/* PCBs on the flow groups of CPU index @cpu. */
static int cpu_pcbs(int cpu)
{
    int i, n = 0;

    for (i = 0; i < NR_FGS; i++)
        if (fgs[i]->cur_cpu == cpu_ids[cpu])
            n += sim_fg_pcbs(fgs[i]);
    return n;
}

static int listen_on_cpu0(int backlog)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(LISTEN_PORT),
    };
    int fd;

    on_cpu(0);
    fd = ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    CHECK(ix_bind(fd, (struct sockaddr *) &addr, sizeof(addr)) == 0);
    CHECK(ix_listen(fd, backlog) == 0);
    return fd;
}

static void case_listener_handshakes(void)
{
    static struct sim_peer p0[HANDSHAKES0], p1[HANDSHAKES1], q;
    int ports0[HANDSHAKES0 + 1], ports1[HANDSHAKES1];
    struct ip_tuple id = { .src_port = LISTEN_PORT };
    struct sim_allocs before, after;
    struct tcp_pcb *lent;
    void *own, *api0;
    long objects, l1;
    int fd, i, next;

    begin("case 9a (a listener on CPU 0 closed with handshakes in SYN_RCVD on several of its "
          "flow groups: each is reset; the close walks no flow group of CPU 1, whose "
          "handshakes are untouched, even one given CPU 0's listener as callback argument)");
    CHECK(sim_pcbs() == 0);
    next = peer_ports(1, 20000, HANDSHAKES1, 1, ports1);
    peer_ports(0, next, HANDSHAKES0 + 1, 1, ports0);

    /* CPU 1 listens on the same port natively; its handshakes stay in
     * SYN_RCVD, as CPU 1 does not run meanwhile. First its timer wheel
     * catches up with the clock that CPU 0's polls advanced, as if CPU 1
     * had run all along: a timer armed far beyond the wheel's position has
     * no bucket. */
    on_cpu(1);
    timer_run();
    l1 = bsys_tcp_listen(&id, 4242, 0);
    CHECK(l1 >= 0);
    for (i = 0; i < HANDSHAKES1; i++) {
        sim_peer_init(&p1[i], ports1[i]);
        p1[i].blackhole = 1;
        sim_peer_connect(&p1[i], LISTEN_PORT);
    }
    eth_process_recv();
    for (i = 0; i < HANDSHAKES1; i++)
        CHECK(is_state(&p1[i], "SYN_RCVD") && sim_fg_pcbs(fgs[syn_fg(ports1[i])]) == 1);
    CHECK(cpu_pcbs(1) == HANDSHAKES1);

    /* CPU 0's listener, its SYN-ACKs lost. */
    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    fd = listen_on_cpu0(64);
    for (i = 0; i < HANDSHAKES0; i++) {
        sim_peer_init(&p0[i], ports0[i]);
        p0[i].blackhole = 1;
        sim_peer_connect(&p0[i], LISTEN_PORT);
    }
    WAIT(all_dropped_once(p0, HANDSHAKES0));
    for (i = 0; i < HANDSHAKES0; i++)
        CHECK(is_state(&p0[i], "SYN_RCVD") && sim_fg_pcbs(fgs[syn_fg(ports0[i])]) == 1);
    CHECK(cpu_pcbs(0) == HANDSHAKES0 && cpu_pcbs(1) == HANDSHAKES1);

    /* One of CPU 1's handshakes takes CPU 0's listener as callback
     * argument, as only CPU 0's own handshakes have it: only by walking
     * CPU 1's flow groups could CPU 0's close reset it. */
    lent = handshake_pcb(ports1[0]);
    CHECK(lent && fgs[syn_fg(ports1[0])]->cur_cpu == cpu_ids[1]);
    own = lent->callback_arg;
    api0 = handshake_pcb(ports0[0])->callback_arg;
    CHECK(own && sim_api_handle(own) == l1 && sim_api_handle(api0) >= 0 && api0 != own);
    lent->callback_arg = api0;

    /* The peers now receive what IX sends. */
    for (i = 0; i < HANDSHAKES0; i++)
        p0[i].blackhole = 0;
    ix_flush();
    CHECK(ix_close(fd) == 0);
    ix_flush();
    CHECK(cpu_pcbs(0) == 0);
    /* CPU 0's listener is gone; the handshake lent its API object is not. */
    CHECK(sim_api_handle(api0) == -1);
    CHECK(handshake_pcb(ports1[0]) == lent && lent->state == SYN_RCVD && lent->callback_arg == api0);
    lent->callback_arg = own;
    for (i = 0; i < HANDSHAKES0; i++)
        CHECK(is_state(&p0[i], "NONE"));
    WAIT(all_reset(p0, HANDSHAKES0));
    for (i = 0; i < HANDSHAKES1; i++)
        CHECK(is_state(&p1[i], "SYN_RCVD") && sim_fg_pcbs(fgs[syn_fg(ports1[i])]) == 1);
    CHECK(cpu_pcbs(1) == HANDSHAKES1);
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after) && sim_socket_allocs() == objects);
    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == fd);
    CHECK(ix_close(fd) == 0);
    /* No listener is left on CPU 0: a new SYN to the port is reset. */
    sim_peer_init(&q, ports0[HANDSHAKES0]);
    sim_peer_connect(&q, LISTEN_PORT);
    WAIT(q.got_rst);
    CHECK(q.rcv_nxt == 0);
    sim_peer_fini(&q);

    /* CPU 1's listener close resets its handshakes, on its flow groups. */
    on_cpu(1);
    CHECK(bsys_tcp_close(l1, 0) == RET_OK);
    CHECK(cpu_pcbs(1) == 0);
    on_cpu(0);
    ix_loop(); /* the lost resets */
    for (i = 0; i < HANDSHAKES0; i++)
        sim_peer_fini(&p0[i]);
    for (i = 0; i < HANDSHAKES1; i++)
        sim_peer_fini(&p1[i]);
    check_released();
    pass();
}

static void case_listener_pendings(void)
{
    static struct sim_peer peers[MAX_PENDINGS];
    static int ports[MAX_PENDINGS];
    struct sim_allocs before, queued, closing, after;
    long objects, ports_held;
    int fd, i, n;

    begin("case 9b (a listener closed with more pending connections than a batch has room for: "
          "the resets flush mid-close, the listener's own close is queued last)");
    on_cpu(0);
    n = karr->max_len + 8;
    CHECK(n <= MAX_PENDINGS);
    peer_ports(0, 30000, n, 0, ports);
    sim_dp_allocs(&before);
    objects = sim_socket_allocs();
    ports_held = sim_ports_held();
    fd = listen_on_cpu0(2 * MAX_PENDINGS);
    for (i = 0; i < n; i++) {
        sim_peer_init(&peers[i], ports[i]);
        sim_peer_connect(&peers[i], LISTEN_PORT);
    }
    /* Each is established and queued for accept(): an entry and a tuple. */
    WAIT(sim_socket_allocs() == objects + 1 + 2 * n);
    for (i = 0; i < n; i++)
        CHECK(peers[i].established && is_state(&peers[i], "ESTABLISHED"));
    sim_dp_allocs(&queued);
    CHECK(queued.api == before.api + 1 + n && queued.id == before.id + n);

    ix_flush();
    CHECK(karr->len == 0);
    CHECK(ix_close(fd) == 0);
    /* A full batch of resets ran inside close... */
    sim_dp_allocs(&closing);
    CHECK(closing.api == queued.api - (long) karr->max_len);
    CHECK(closing.tcp_pcb == queued.tcp_pcb - (long) karr->max_len);
    /* ...then the other resets and, last, the listener's own close were
     * queued; the listener's socket waits for the return of that close. */
    CHECK(karr->len == (unsigned long) n - karr->max_len + 1);
    for (i = 0; i < (int) karr->len; i++)
        CHECK(karr->descs[i].sysnr == KSYS_TCP_CLOSE);
    CHECK(sim_socket_allocs() == objects + 1);
    ix_flush();
    CHECK(sim_socket_allocs() == objects);
    WAIT(all_reset(peers, n));
    CHECK(sim_pcbs() == 0 && sim_ports_held() == ports_held);
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after));
    CHECK(ix_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) == fd);
    CHECK(ix_close(fd) == 0);
    for (i = 0; i < n; i++)
        sim_peer_fini(&peers[i]);
    check_released();
    pass();
}

/* @fn, in a child, must die and print @expect. */
static void expect_panic(void (*fn)(void), const char *expect)
{
    char out[4096];
    size_t got = 0;
    ssize_t n;
    int fds[2], status;
    pid_t pid;

    CHECK(pipe(fds) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDERR_FILENO);
        fn();
        fprintf(stderr, "returned without a panic\n");
        _exit(0);
    }
    close(fds[1]);
    while (got < sizeof(out) - 1 && (n = read(fds[0], out + got, sizeof(out) - 1 - got)) > 0)
        got += n;
    out[got] = 0;
    close(fds[0]);
    CHECK(waitpid(pid, &status, 0) == pid);
    if ((WIFEXITED(status) && WEXITSTATUS(status) == 0) || !strstr(out, expect)) {
        fprintf(stderr, "SIMULATED %s: expected a panic with \"%s\"; the child printed:\n%s",
                current_case, expect, out);
        CHECK(0);
    }
}

/* Fills CPU 0's chunk of recycled hint ports with the hint pool empty, so
 * no chunk can take its place. */
static void recycle_into_empty_pool(void)
{
    int room, port;

    on_cpu(0);
    sim_hint_recycled(0, &room);
    CHECK(room > 0);
    while (room-- > 0) {
        port = take_port(&hint, 0);
        CHECK(port > 0);
        if (!room)
            sim_fail_hint_chunk_allocs(1);
        release_port(&hint, port);
    }
}

static void init_with_empty_pool(void)
{
    on_cpu(0);
    sim_fail_hint_chunk_allocs(1);
    tcp_api_init_cpu();
}

static void case_empty_pools(void)
{
    static struct sim_peer peers[3];
    static const int steps[2] = { SIM_CONNECT_API, SIM_CONNECT_ID };
    struct ip_tuple id = { .src_port = LISTEN_PORT };
    struct sim_allocs before, after;
    int ports[3], fd, i;
    long objects;

    begin("case 10a (bsys_tcp_listen() without an API object fails with RET_FAULT and "
          "returns its listen PCB)");
    on_cpu(0);
    sim_dp_allocs(&before);
    sim_fail_connect_step(SIM_CONNECT_API);
    CHECK(bsys_tcp_listen(&id, 4242, 0) == -RET_FAULT);
    CHECK(!sim_failures_pending());
    sim_dp_allocs(&after);
    CHECK(same_allocs(&before, &after));
    check_released();
    pass();

    begin("case 10b (a handshake completing without an API object, then without an ID "
          "tuple: each peer is reset, nothing is queued for accept() or kept, and the next "
          "handshake is accepted)");
    peer_ports(0, 40000, 3, 0, ports);
    fd = listen_on_cpu0(64);
    objects = sim_socket_allocs();
    sim_dp_allocs(&before);
    for (i = 0; i < 2; i++) {
        sim_peer_init(&peers[i], ports[i]);
        sim_fail_connect_step(steps[i]);
        sim_peer_connect(&peers[i], LISTEN_PORT);
        WAIT(peers[i].got_rst);
        CHECK(!sim_failures_pending() && is_state(&peers[i], "NONE"));
        CHECK(sim_socket_allocs() == objects);
        sim_dp_allocs(&after);
        CHECK(same_allocs(&before, &after));
    }
    sim_peer_init(&peers[2], ports[2]);
    sim_peer_connect(&peers[2], LISTEN_PORT);
    /* Established and queued for accept(): an entry and a tuple. */
    WAIT(sim_socket_allocs() == objects + 2);
    CHECK(peers[2].established && is_state(&peers[2], "ESTABLISHED"));
    ix_flush();
    CHECK(ix_close(fd) == 0);
    ix_flush();
    WAIT(peers[2].got_rst);
    for (i = 0; i < 3; i++)
        sim_peer_fini(&peers[i]);
    check_released();
    pass();

    begin("case 10c (a hint pool without a chunk for recycled ports, at startup or once one "
          "fills, panics naming the pool)");
    expect_panic(recycle_into_empty_pool, "tcp_port_hinter_pool_0: no free chunk");
    expect_panic(init_with_empty_pool, "no free chunk in the new tcp_port_hinter_pool_0");
    check_released();
    pass();
}

static void setup(void)
{
    struct bsys_arr *arr;
    int j, nr;

    sim_dp_init();
    sim_socket_init();

    /* CPU 0 is sim_dp_init()'s; CPU 1 gets its own .percpu block, which
     * needs .percpu laid out as offsets, as in production. */
    CHECK(offset != NULL);
    cpu_block[0] = offset;
    cpu_block[1] = cpu1_percpu;
    percpu_offsets[1] = cpu1_percpu;
    cpu_count = 2;
    cpus_active = 2;
    CFG.num_cpus = 2;
    CFG.cpu[0] = cpu_ids[0];
    CFG.cpu[1] = cpu_ids[1];

    offset = cpu1_percpu;
    percpu_get(cpu_id) = cpu_ids[1];
    percpu_get(cpu_nr) = 1;
    arr = calloc(1, sizeof(*arr) + 64 * sizeof(struct bsys_desc));
    CHECK(arr);
    arr->max_len = 64;
    percpu_get(usys_arr) = arr;
    percpu_get(usys_iomap) = arr;
    CHECK(timer_init_cpu() == 0);
    on_cpu(0);

    memcpy(dpdk_rss_key, ms_key, sizeof(ms_key));
    dpdk_rss_key_len = sizeof(ms_key);

    cpu1_outbound_fg.fg_id = ETH_MAX_TOTAL_FG + 1;
    cpu1_outbound_fg.cur_cpu = cpu_ids[1];
    tcp_init(&cpu1_outbound_fg);
    fgs[ETH_MAX_TOTAL_FG + 1] = &cpu1_outbound_fg;

    nr_flow_groups[0] = NR_FGS;
    for (j = 0; j < NR_FGS; j++) {
        test_fgs[j].fg_id = j;
        test_fgs[j].idx = j;
        /* init_fgs(): RETA entry j goes to CPU index j % num_cpus. */
        test_fgs[j].cur_cpu = CFG.cpu[j % CFG.num_cpus];
        fgs[j] = &test_fgs[j];
        tcp_init(&test_fgs[j]);
    }

    CFG.target_hint_addr.addr = hint.ip;
    CFG.target_hint_port = hint.port;
    for (nr = 0; nr < 2; nr++) {
        on_cpu(nr);
        CHECK(tcp_api_init_cpu() == 0);
    }
    on_cpu(0);
    sim_dp_allocs(&baseline);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("SIMULATED: IX outbound port test. Real tcp_api.c, lwIP TCP and socket layer; two "
           "IX CPUs taking turns on one thread, 512 flow groups, a reference Toeplitz hash "
           "for the NIC, a scripted peer and manual clock for cases 5 to 9; no NIC, EAL or "
           "real TCP peer.\n");

    setup();
    case_rss_reference();
    case_cpu_local_connects();
    case_exhaustion();
    case_hint_target();
    case_time_wait_expiry();
    case_last_ack_removal();
    case_churn();
    case_close_while_connecting();
    case_listener_handshakes();
    case_listener_pendings();
    case_empty_pools();
    printf("SIMULATED: all IX outbound port cases passed\n");
    return 0;
}
