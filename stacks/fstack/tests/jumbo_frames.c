/* Two live F-Stack engines exchange 128 KiB messages over a cable in shared
 * memory: no NIC, no hugepages, no privileges. The cable's ends are test
 * ethdevs that hold F-Stack to what a NIC's driver demands (mlx5's checks):
 * a receive buffer smaller than a frame needs RX scatter, a chained packet TX
 * multi-segment, a fast-freed one is single, and a frame over the MTU is lost.
 */
#define _GNU_SOURCE
#define ALLOW_INTERNAL_API /* DPDK's, of a driver outside its tree */
#include <errno.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include <bus_vdev_driver.h>
#include <ethdev_driver.h>
#include <ethdev_vdev.h>
#include <rte_eal.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <ff_api.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL %s:%d: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); fflush(NULL); _exit(1); } } while (0)

enum { SLOTS = 2048, FRAME = 9728, MESSAGE = 128 * 1024, ROUNDS = 64, PORT = 4420 };

struct direction {
    _Atomic uint32_t head, tail;
    uint32_t longest, full_size, segments, tso_packets;
    uint32_t length[SLOTS];
    uint8_t frame[SLOTS][FRAME];
};
struct end {
    uint64_t rx_offloads, tx_offloads;
    uint32_t data_room, rx_segments, lost, shortages, leaked, rx_ring, tx_ring, mbufs;
};
static struct cable {
    struct direction from[2];
    struct end end[2];
    _Atomic int finished;
} *cable;

static cpu_set_t allowed;
static int side; /* 0 the server, 1 the client */
static uint16_t device_max_mtu, device_max_ring;
static struct rte_ether_addr mac;
static struct rte_mempool *rx_pool;
static struct rte_eth_dev *port;

static int nic_start(struct rte_eth_dev *dev)
{
    dev->data->dev_link.link_status = RTE_ETH_LINK_UP;
    return 0;
}
static int nic_nothing(struct rte_eth_dev *dev) { (void)dev; return 0; }
static int nic_link(struct rte_eth_dev *dev, int wait) { (void)dev; (void)wait; return 0; }
static int nic_set_mtu(struct rte_eth_dev *dev, uint16_t mtu) { (void)dev; (void)mtu; return 0; }

static int nic_info(struct rte_eth_dev *dev, struct rte_eth_dev_info *info)
{
    (void)dev;
    info->max_mac_addrs = info->max_rx_queues = info->max_tx_queues = 1;
    info->min_mtu = RTE_ETHER_MIN_MTU;
    info->max_mtu = device_max_mtu;
    info->max_rx_pktlen = device_max_mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
    info->rx_offload_capa = info->rx_queue_offload_capa =
        RTE_ETH_RX_OFFLOAD_CHECKSUM | RTE_ETH_RX_OFFLOAD_SCATTER;
    info->tx_offload_capa = info->tx_queue_offload_capa =
        RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
        RTE_ETH_TX_OFFLOAD_TCP_TSO | RTE_ETH_TX_OFFLOAD_MULTI_SEGS | RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
    info->rx_desc_lim.nb_max = info->tx_desc_lim.nb_max = device_max_ring;
    return 0;
}

static int nic_rx_queue(struct rte_eth_dev *dev, uint16_t queue, uint16_t count, unsigned int socket,
                        const struct rte_eth_rxconf *conf, struct rte_mempool *pool)
{
    (void)socket;
    const uint64_t offloads = conf->offloads | dev->data->dev_conf.rxmode.offloads;
    uint32_t room = rte_pktmbuf_data_room_size(pool);
    uint32_t frame = dev->data->mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN;
    if (frame > room - RTE_PKTMBUF_HEADROOM && !(offloads & RTE_ETH_RX_OFFLOAD_SCATTER))
        return -ENOSPC;
    cable->end[side].data_room = room;
    cable->end[side].rx_ring = count;
    cable->end[side].mbufs = pool->size;
    cable->end[side].rx_offloads = offloads;
    rx_pool = pool;
    dev->data->rx_queues[queue] = cable;
    return 0;
}
static int nic_tx_queue(struct rte_eth_dev *dev, uint16_t queue, uint16_t count, unsigned int socket,
                        const struct rte_eth_txconf *conf)
{
    (void)socket;
    cable->end[side].tx_ring = count;
    cable->end[side].tx_offloads = conf->offloads | dev->data->dev_conf.txmode.offloads;
    dev->data->tx_queues[queue] = cable;
    return 0;
}

static void put_on_cable(const uint8_t *frame, uint32_t length)
{
    struct direction *out = &cable->from[side];
    CHECK(length <= (uint32_t)port->data->mtu + RTE_ETHER_HDR_LEN);
    uint32_t head = atomic_load_explicit(&out->head, memory_order_relaxed);
    if (head - atomic_load_explicit(&out->tail, memory_order_acquire) == SLOTS) {
        cable->end[side].lost++;
        return;
    }
    memcpy(out->frame[head % SLOTS], frame, length);
    out->length[head % SLOTS] = length;
    out->longest = RTE_MAX(out->longest, length);
    out->full_size += length == (uint32_t)port->data->mtu + RTE_ETHER_HDR_LEN;
    atomic_store_explicit(&out->head, head + 1, memory_order_release);
}

static uint16_t nic_tx(void *queue, struct rte_mbuf **packets, uint16_t count)
{
    (void)queue;
    static uint8_t packet[UINT16_MAX + RTE_ETHER_HDR_LEN], segment[FRAME];
    const uint64_t offloads = cable->end[side].tx_offloads;
    struct direction *out = &cable->from[side];
    for (uint16_t i = 0; i < count; i++) {
        struct rte_mbuf *m = packets[i];
        CHECK(m->nb_segs == 1 || (offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS));
        CHECK(m->nb_segs == 1 || !(offloads & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE));
        CHECK(m->pkt_len <= sizeof(packet));
        rte_mbuf_sanity_check(m, 1);
        out->segments = RTE_MAX(out->segments, m->nb_segs);
        const uint8_t *data = rte_pktmbuf_read(m, 0, m->pkt_len, packet);
        CHECK(data);
        if (data != packet)
            memcpy(packet, data, m->pkt_len);
        struct rte_ipv4_hdr *ip = (void *)(packet + RTE_ETHER_HDR_LEN);
        struct rte_tcp_hdr *tcp = (void *)(packet + RTE_ETHER_HDR_LEN + m->l3_len);
        const int l4 = (m->ol_flags & RTE_MBUF_F_TX_L4_MASK) == RTE_MBUF_F_TX_TCP_CKSUM;
        if (m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) {
            CHECK(offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO);
            out->tso_packets++;
            const uint32_t headers = m->l2_len + m->l3_len + m->l4_len;
            const uint32_t payload = m->pkt_len - headers;
            for (uint32_t at = 0; at < payload; at += m->tso_segsz) {
                const uint32_t n = RTE_MIN(payload - at, (uint32_t)m->tso_segsz);
                CHECK(headers + n <= sizeof(segment));
                memcpy(segment, packet, headers);
                memcpy(segment + headers, packet + headers + at, n);
                struct rte_ipv4_hdr *sip = (void *)(segment + m->l2_len);
                struct rte_tcp_hdr *stcp = (void *)(segment + m->l2_len + m->l3_len);
                sip->total_length = htons(headers - m->l2_len + n);
                stcp->sent_seq = htonl(ntohl(tcp->sent_seq) + at);
                if (at + n < payload)
                    stcp->tcp_flags &= ~(RTE_TCP_FIN_FLAG | RTE_TCP_PSH_FLAG);
                sip->hdr_checksum = stcp->cksum = 0;
                sip->hdr_checksum = rte_ipv4_cksum(sip);
                stcp->cksum = rte_ipv4_udptcp_cksum(sip, stcp);
                put_on_cable(segment, headers + n);
            }
        } else {
            if (m->ol_flags & RTE_MBUF_F_TX_IP_CKSUM) {
                ip->hdr_checksum = 0;
                ip->hdr_checksum = rte_ipv4_cksum(ip);
            }
            if (l4) {
                tcp->cksum = 0;
                tcp->cksum = rte_ipv4_udptcp_cksum(ip, tcp);
            }
            put_on_cable(packet, m->pkt_len);
        }
        rte_pktmbuf_free(m);
    }
    return count;
}

static uint16_t nic_rx(void *queue, struct rte_mbuf **packets, uint16_t count)
{
    (void)queue;
    struct direction *in = &cable->from[!side];
    uint16_t received = 0;
    while (received < count) {
        uint32_t tail = atomic_load_explicit(&in->tail, memory_order_relaxed);
        if (tail == atomic_load_explicit(&in->head, memory_order_acquire))
            break;
        const uint8_t *frame = in->frame[tail % SLOTS];
        const uint32_t length = in->length[tail % SLOTS];
        struct rte_mbuf *head = NULL, *last = NULL;
        if (length <= (uint32_t)port->data->mtu + RTE_ETHER_HDR_LEN) {
            head = last = rte_pktmbuf_alloc(rx_pool);
            CHECK(head);
            head->port = port->data->port_id;
            head->pkt_len = length;
            for (uint32_t at = 0;;) {
                /* As mlx5: headroom in the first buffer only. */
                if (last != head)
                    last->data_off = 0;
                last->data_len = RTE_MIN(length - at, (uint32_t)(last->buf_len - last->data_off));
                memcpy(rte_pktmbuf_mtod(last, void *), frame + at, last->data_len);
                at += last->data_len;
                if (at == length)
                    break;
                CHECK(cable->end[side].rx_offloads & RTE_ETH_RX_OFFLOAD_SCATTER);
                last = last->next = rte_pktmbuf_alloc(rx_pool);
                CHECK(last);
                head->nb_segs++;
            }
            const struct rte_ether_hdr *ether = (const void *)frame;
            const struct rte_ipv4_hdr *ip = (const void *)(ether + 1);
            if (ether->ether_type == htons(RTE_ETHER_TYPE_IPV4) && ip->next_proto_id == IPPROTO_TCP) {
                CHECK(rte_raw_cksum(ip, rte_ipv4_hdr_len(ip)) == 0xffff);
                CHECK(rte_ipv4_udptcp_cksum_verify(ip, (const uint8_t *)ip + rte_ipv4_hdr_len(ip)) == 0);
                head->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_L4_CKSUM_GOOD;
            }
            cable->end[side].rx_segments = RTE_MAX(cable->end[side].rx_segments, head->nb_segs);
            packets[received++] = head;
        } else {
            cable->end[side].lost++;
        }
        atomic_store_explicit(&in->tail, tail + 1, memory_order_release);
    }
    return received;
}

static const struct eth_dev_ops nic_ops = {
    .dev_configure = nic_nothing, .dev_start = nic_start, .dev_stop = nic_nothing, .dev_close = nic_nothing,
    .dev_infos_get = nic_info, .link_update = nic_link, .promiscuous_enable = nic_nothing,
    .mtu_set = nic_set_mtu, .rx_queue_setup = nic_rx_queue, .tx_queue_setup = nic_tx_queue,
};

static int nic_probe(struct rte_vdev_device *vdev)
{
    port = rte_eth_vdev_allocate(vdev, 0);
    CHECK(port);
    mac = (struct rte_ether_addr){{2, 0, 0, 0, 0, side + 1}};
    port->data->mac_addrs = &mac;
    port->data->dev_link = (struct rte_eth_link){
        .link_speed = RTE_ETH_SPEED_NUM_25G, .link_duplex = RTE_ETH_LINK_FULL_DUPLEX};
    port->dev_ops = &nic_ops;
    port->rx_pkt_burst = nic_rx;
    port->tx_pkt_burst = nic_tx;
    rte_eth_dev_probing_finish(port);
    return 0;
}
static int nic_remove(struct rte_vdev_device *vdev) { (void)vdev; return 0; }
static struct rte_vdev_driver nic_driver = {.probe = nic_probe, .remove = nic_remove};
RTE_PMD_REGISTER_VDEV(net_cable, nic_driver);

/* F-Stack's ini names no such device: EAL gets it here, and no PCI bus. */
int __real_rte_eal_init(int argc, char **argv);
int __wrap_rte_eal_init(int argc, char **argv)
{
    char *args[32];
    CHECK(argc < 28);
    memcpy(args, argv, argc * sizeof(*args));
    args[argc++] = "--no-pci";
    args[argc++] = "--no-shconf";
    args[argc++] = "--no-telemetry";
    args[argc++] = "--vdev=net_cable";
    args[argc] = NULL;
    return __real_rte_eal_init(argc, args);
}

/* A Nix build has no sysfs, where EAL finds the CPUs and VFIO: here the CPUs are
 * the process's own, and there is no VFIO. */
int __wrap_rte_vfio_enable(const char *module) { (void)module; return 0; }
int __wrap_eal_cpu_detected(unsigned cpu) { return cpu < CPU_SETSIZE && CPU_ISSET(cpu, &allowed); }
unsigned __wrap_eal_cpu_socket_id(unsigned cpu) { (void)cpu; return 0; }
unsigned __wrap_eal_cpu_core_id(unsigned cpu) { return cpu; }

/* F-Stack's own mbuf for a received packet's further segment: now and then there
 * is none, and F-Stack must drop the packet, each segment freed once. */
void *__real_ff_mbuf_get(void *previous, void *segment, void *data, uint16_t length);
void *__wrap_ff_mbuf_get(void *previous, void *segment, void *data, uint16_t length)
{
    static unsigned calls;
    if (++calls % 997 == 0) {
        cable->end[side].shortages++;
        return NULL;
    }
    return __real_ff_mbuf_get(previous, segment, data, length);
}

static uint8_t content(int from, uint64_t at)
{
    return (uint8_t)((at + 1) * UINT64_C(0x9e3779b97f4a7c15) >> 56) ^ (from ? 0xa5 : 0);
}
static void step(void) { CHECK(ff_run_once() == 0); }

static void send_message(int fd, int round)
{
    static uint8_t message[MESSAGE];
    for (int i = 0; i < MESSAGE; i++)
        message[i] = content(side, (uint64_t)round * MESSAGE + i);
    for (int done = 0; done < MESSAGE;) {
        ssize_t n = ff_write(fd, message + done, MESSAGE - done);
        CHECK(n > 0 || (n < 0 && (errno == EAGAIN || errno == ENOTCONN)));
        done += n > 0 ? n : 0;
        step();
    }
}
static void receive_message(int fd, int round)
{
    static uint8_t message[MESSAGE];
    for (int done = 0; done < MESSAGE;) {
        ssize_t n = ff_read(fd, message + done, MESSAGE - done);
        CHECK(n > 0 || (n < 0 && errno == EAGAIN));
        done += n > 0 ? n : 0;
        step();
    }
    for (int i = 0; i < MESSAGE; i++)
        CHECK(message[i] == content(!side, (uint64_t)round * MESSAGE + i));
}

/* One engine's process; a refused configuration exits in ff_init_single. */
static void engine(int cpu, const char *dpdk, const char *section)
{
    char filename[32], mask[CPU_SETSIZE / 4 + 1];
    int file = memfd_create("fstack.ini", 0);
    CHECK(file >= 0);
    snprintf(filename, sizeof(filename), "/proc/self/fd/%d", file);
    memset(mask, '0', sizeof(mask));
    mask[0] = "1248"[cpu % 4];
    mask[cpu / 4 + 1] = 0;
    dprintf(file, "[dpdk]\nlcore_mask=%s\nno_huge=1\nmemory=512\nport_list=0\npkt_tx_delay=0\n%s"
            "[port0]\naddr=192.0.2.%d\nnetmask=255.255.255.0\nbroadcast=192.0.2.255\ngateway=192.0.2.%d\n%s",
            mask, dpdk, side + 1, 2 - side, section);
    char *args[] = {"fstack", "--conf", filename, "--proc-type=primary", "--proc-id=0", NULL};
    CHECK(ff_init_single(5, args) == 0);

    int fd = ff_socket(AF_INET, SOCK_STREAM, 0), on = 1;
    CHECK(fd >= 0 && ff_ioctl(fd, FIONBIO, &on) == 0);
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(inet_pton(AF_INET, "192.0.2.1", &server.sin_addr) == 1);
    if (side == 0) {
        CHECK(ff_bind(fd, (void *)&server, sizeof(server)) == 0 && ff_listen(fd, 1) == 0);
        int accepted;
        while ((accepted = ff_accept(fd, NULL, NULL)) < 0) {
            CHECK(errno == EAGAIN);
            step();
        }
        CHECK(ff_ioctl(accepted, FIONBIO, &on) == 0);
        fd = accepted;
    } else {
        CHECK(ff_connect(fd, (void *)&server, sizeof(server)) == 0 || errno == EINPROGRESS);
    }
    for (int round = 0; round < ROUNDS; round++) {
        if (side == 0) {
            receive_message(fd, round);
            send_message(fd, round);
        } else {
            send_message(fd, round);
            receive_message(fd, round);
        }
    }
    /* A last acknowledgement may still sit in F-Stack's transmit table. */
    for (int i = 0; i < 1000000 && (i < 1000 || rte_mempool_in_use_count(rx_pool)); i++)
        step();
    cable->end[side].leaked = rte_mempool_in_use_count(rx_pool);
    atomic_fetch_add(&cable->finished, 1);
    while (atomic_load(&cable->finished) < 2)
        step();
    exit(0);
}

/* Runs an engine with its output kept in <log>. */
static pid_t start(int which, int cpu, const char *dpdk, const char *section, int log)
{
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(dup2(log, STDOUT_FILENO) >= 0 && dup2(log, STDERR_FILENO) >= 0);
        alarm(120);
        side = which;
        engine(cpu, dpdk, section);
    }
    return child;
}
static char *text(int log)
{
    off_t size = lseek(log, 0, SEEK_END);
    char *out = calloc(1, size + 1);
    CHECK(size >= 0 && out && pread(log, out, size, 0) == size);
    return out;
}

#define TX_CHECKSUMS (RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM)
#define MTU(n) "mtu=" #n "\n"
static const struct {
    const char *name, *dpdk, *section;
    uint32_t mtu, data_room;
    uint64_t rx_offloads, tx_offloads;
    uint32_t tx_segments, rx_segments; /* the most of one packet, 0: several */
    uint32_t mbufs;
} runs[] = {
    {"default", "", "", 1500, RTE_MBUF_DEFAULT_BUF_SIZE,
     RTE_ETH_RX_OFFLOAD_CHECKSUM, TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE, 1, 1, 16384},
    {"nb_mbuf", "nb_mbuf=65536\n", "", 1500, RTE_MBUF_DEFAULT_BUF_SIZE,
     RTE_ETH_RX_OFFLOAD_CHECKSUM, TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE, 1, 1, 65536},
    {"large", "mtu_enable=1\n", MTU(9000), 9000, 9216,
     RTE_ETH_RX_OFFLOAD_CHECKSUM, TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE, 1, 1, 16384},
    {"large, TSO", "mtu_enable=1\ntso=1\n", MTU(9000), 9000, 9216,
     RTE_ETH_RX_OFFLOAD_CHECKSUM, TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_TCP_TSO | RTE_ETH_TX_OFFLOAD_MULTI_SEGS, 0, 1, 16384},
    {"scatter", "mtu_enable=1\nmbuf_mode=scatter\n", MTU(9000), 9000, RTE_MBUF_DEFAULT_BUF_SIZE,
     RTE_ETH_RX_OFFLOAD_CHECKSUM | RTE_ETH_RX_OFFLOAD_SCATTER, TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_MULTI_SEGS, 5, 5, 16384},
    {"scatter, TSO", "mtu_enable=1\nmbuf_mode=scatter\ntso=1\n", MTU(9000), 9000, RTE_MBUF_DEFAULT_BUF_SIZE,
     RTE_ETH_RX_OFFLOAD_CHECKSUM | RTE_ETH_RX_OFFLOAD_SCATTER,
     TX_CHECKSUMS | RTE_ETH_TX_OFFLOAD_TCP_TSO | RTE_ETH_TX_OFFLOAD_MULTI_SEGS, 0, 5, 16384},
};
static const struct {
    const char *dpdk, *section, *message;
    uint16_t device_max_mtu, device_max_ring;
} refusals[] = {
    {"", MTU(9000), "port0 mtu 9000 requires mtu_enable=1", 9000},
    {"", MTU(1400), "port0 mtu 1400 requires mtu_enable=1", 9000},
    {"mtu_enable=1\n", MTU(9001), "port0 mtu 9001 exceeds max_mtu 9000", 9216},
    {"mtu_enable=1\n", MTU(9000x), "failed on line", 9000},
    {"mtu_enable=1\nmbuf_mode=huge\n", "", "failed on line", 9000},
    {"mtu_enable=1\nmax_mtu=65535\n", "", "max_mtu 65535 is too large for mbuf_mode=large", 9000},
    {"mtu_enable=1\n", MTU(9000), "port 0: mtu 9000 (frame 9018) is out of the device's range", 1500},
    {"nb_mbuf=10559\n", "", "nb_mbuf 10559 is below the 10560 mbufs that the rings, bursts and caches need", 9000},
    {"nb_mbuf=0\n", "", "failed on line", 9000},
    {"nb_mbuf=393216x\n", "", "failed on line", 9000},
    {"", "", "port 0: the device takes rings of 512 RX and 512 TX descriptors, not of 1024 and 1024", 9000, 512},
};

int main(void)
{
    cable = mmap(NULL, sizeof(*cable), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(cable != MAP_FAILED);
    CHECK(sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
    int cpus[2] = {-1, -1};
    for (int i = 0; i < CPU_SETSIZE; i++)
        if (CPU_ISSET(i, &allowed))
            cpus[cpus[0] >= 0] = i;
    if (cpus[1] < 0)
        cpus[1] = cpus[0];

    for (size_t i = 0; i < RTE_DIM(runs); i++) {
        memset(cable, 0, sizeof(*cable));
        device_max_mtu = 9000;
        device_max_ring = 4096;
        int log[2], status, failed = 0;
        pid_t child[2];
        for (int e = 0; e < 2; e++) {
            CHECK((log[e] = memfd_create("log", 0)) >= 0);
            child[e] = start(e, cpus[e], runs[i].dpdk, runs[i].section, log[e]);
        }
        for (int e = 0; e < 2; e++) {
            CHECK(waitpid(child[e], &status, 0) == child[e]);
            failed |= status;
        }
        if (failed) {
            for (int e = 0; e < 2; e++)
                fprintf(stderr, "%s: %s\n%s\n", runs[i].name, e ? "client" : "server", text(log[e]));
            CHECK(!failed);
        }
        for (int e = 0; e < 2; e++) {
            const struct direction *out = &cable->from[e];
            const struct end *end = &cable->end[e];
            printf("%s, %s: %u frames, %u of %u bytes, longest %u, %u TSO packets, up to %u segments sent and "
                   "%u received, data room %u, RX offloads %#lx, TX offloads %#lx, %u lost, %u mbuf shortages, %u mbufs in use at the end\n",
                   runs[i].name, e ? "client" : "server", atomic_load(&out->head), out->full_size,
                   runs[i].mtu + RTE_ETHER_HDR_LEN, out->longest, out->tso_packets, out->segments,
                   end->rx_segments, end->data_room, end->rx_offloads, end->tx_offloads, end->lost, end->shortages,
                   end->leaked);
            fflush(stdout);
            const int tso = !!(runs[i].tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO);
            CHECK(out->longest == runs[i].mtu + RTE_ETHER_HDR_LEN && out->full_size >= ROUNDS);
            CHECK(end->data_room == runs[i].data_room);
            CHECK(end->rx_offloads == runs[i].rx_offloads && end->tx_offloads == runs[i].tx_offloads);
            CHECK(runs[i].tx_segments ? out->segments == runs[i].tx_segments : out->segments > 1);
            CHECK(end->rx_segments == runs[i].rx_segments);
            CHECK(!!out->tso_packets == tso && end->lost == 0);
            CHECK(!!end->shortages == (end->rx_segments > 1) && end->leaked == 0);
            CHECK(end->rx_ring == 1024 && end->tx_ring == 1024 && end->mbufs == runs[i].mbufs);
            char line[80];
            snprintf(line, sizeof(line), "Port 0 RX ring 1024, TX ring 1024, mbuf pool %u\n", runs[i].mbufs);
            CHECK(strstr(text(log[e]), line));
            close(log[e]);
        }
    }
    for (size_t i = 0; i < RTE_DIM(refusals); i++) {
        device_max_mtu = refusals[i].device_max_mtu;
        device_max_ring = refusals[i].device_max_ring ? refusals[i].device_max_ring : 4096;
        int log = memfd_create("log", 0), status;
        CHECK(log >= 0);
        pid_t child = start(0, cpus[0], refusals[i].dpdk, refusals[i].section, log);
        CHECK(waitpid(child, &status, 0) == child);
        char *said = text(log);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 1 || !strstr(said, refusals[i].message)) {
            fprintf(stderr, "status %#x, expected \"%s\":\n%s\n", status, refusals[i].message, said);
            return 1;
        }
        printf("refused: %s\n", refusals[i].message);
        free(said);
        close(log);
    }
    puts("PASS: 128 KiB both ways between two F-Stack engines at MTU 1500 and 9000");
    return 0;
}
