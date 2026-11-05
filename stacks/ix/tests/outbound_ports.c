/*
 * SIMULATED test of the source ports IX gives outbound connections when two
 * IX CPUs share the flow groups. 512 flow groups are split between the CPUs
 * as init_fgs() splits them (group j to CPU index j % 2), and the real
 * tcp_api.c (alloc_port, free_port, bsys_tcp_connect, bsys_tcp_close and the
 * hint pools of tcp_api_init_cpu), lwIP TCP and the socket layer choose and
 * release the ports. The NIC's RSS steering is modelled by a reference
 * Toeplitz hash over a reply's wire bytes, checked against Microsoft's
 * published RSS verification values. The two CPUs take turns on one thread;
 * there is no NIC, EAL or TCP peer, so this is not evidence of behaviour on
 * a NIC.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
DECLARE_PERCPU(void *, usys_iomap);

#define NR_FGS ETH_MAX_NUM_FG
#define CPU1_ID 5 /* differs from its index, as CFG.cpu[] entries may */
#define PORT_FIRST 1025
#define PORT_LAST 65534
#define NR_PORTS (PORT_LAST - PORT_FIRST + 1)
#define CONNECTS 24 /* per CPU and destination */
#define HINT_PORT 7000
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

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "SIMULATED %s: check failed at %s:%d: %s\n", current_case,  \
                    __FILE__, __LINE__, #cond);                                         \
            abort();                                                                    \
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
                /* lwIP's tcp_to_idx() shifts the local port as an int, which
                 * UBSan rejects from port 32768 on; these stay far below. */
                CHECK(conns[n].port < 32768);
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
           "for the NIC; no NIC, EAL or TCP peer.\n");

    setup();
    case_rss_reference();
    case_cpu_local_connects();
    case_exhaustion();
    case_hint_target();
    printf("SIMULATED: all IX outbound port cases passed\n");
    return 0;
}
