/*
 * SIMULATED pool configuration test, with AddressSanitizer. Real: dp/core/
 * cfg.c (cfg_init() with libconfig on a file as tests/stacks/native.py writes
 * it) and dp/core/dpdk.c (dpdk_init(), dpdk_check_queues()). Simulated: EAL,
 * the port and the memory, whose requests are recorded.
 *
 * Case 1: without the pools' settings, everything is as before they existed:
 * 94208 packet buffers of 9216 bytes in 828 MiB and a port MTU of 9018, at MTU
 * 1500 and 9000, 262144 pbufs and tcp_segs, 131072 sock_bufs. Case 2: SPDK's at
 * MTU 1500: 376832 buffers of 2048 bytes in 736 MiB, a port MTU of 1518, whose
 * frame fits a buffer behind its headroom. Case 3: packet_buffers at MTU 9000
 * keeps buffers of 9216 bytes, and a zone above 2 GiB keeps its length. Case 4:
 * a pool the packet buffers can outrun, or that is no positive integer, is
 * refused, naming it; the smallest ones are taken. Case 5: memory without room
 * for the packet buffers, a ring of another size and LRO end IX; a driver that
 * does not report its rings does not.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <rte_config.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_mempool.h>
#include <rte_memzone.h>
#undef __packed
#undef __aligned

/* What dpdk_init() asked for. */
static struct {
	size_t zone_len;
	unsigned zone_flags, n, room, elt_size;
	size_t ext_len;
	uint32_t port_mtu;
	uint64_t rx_offloads;
} asked;
static int no_memory, queue_ret;
static struct rte_eth_rxq_info rxq;
static struct rte_eth_txq_info txq;

static int sim_eal_init(int argc, char **argv)
{
	return 0;
}

static int sim_info_get(uint16_t port, struct rte_eth_dev_info *info)
{
	memset(info, 0, sizeof(*info));
	info->driver_name = "sim";
	info->rx_offload_capa = info->tx_offload_capa = info->flow_type_rss_offloads = ~0ull;
	return 0;
}

static int sim_configure(uint16_t port, uint16_t rx, uint16_t tx, const struct rte_eth_conf *conf)
{
	asked.port_mtu = conf->rxmode.mtu;
	asked.rx_offloads = conf->rxmode.offloads;
	return 0;
}

static char object; /* never dereferenced */

static const struct rte_memzone *sim_zone(const char *name, size_t len, int socket, unsigned flags, unsigned align)
{
	static struct rte_memzone zone;

	asked.zone_len = len;
	asked.zone_flags = flags;
	if (no_memory) {
		rte_errno = ENOMEM;
		return NULL;
	}
	zone.addr = &object;
	zone.len = len;
	return &zone;
}

static struct rte_mempool *sim_extbuf(const char *name, unsigned n, unsigned cache, uint16_t priv, uint16_t room,
				      int socket, const struct rte_pktmbuf_extmem *ext, unsigned ext_num)
{
	asked.n = n;
	asked.room = room;
	asked.elt_size = ext->elt_size;
	asked.ext_len = ext->buf_len;
	return (struct rte_mempool *) &object;
}

static int sim_rxq(uint16_t port, uint16_t queue, struct rte_eth_rxq_info *info)
{
	*info = rxq;
	return queue_ret;
}

static int sim_txq(uint16_t port, uint16_t queue, struct rte_eth_txq_info *info)
{
	*info = txq;
	return queue_ret;
}

#define rte_eal_init sim_eal_init
#define rte_eth_dev_count_avail() 1
#define rte_eth_dev_info_get sim_info_get
#define rte_eth_macaddr_get(port, mac) 0
#define rte_eth_dev_configure sim_configure
#define rte_mempool_create(...) ((struct rte_mempool *) &object)
#define rte_mbuf_dyn_rx_timestamp_register(offset, flag) 0
#define rte_memzone_reserve_aligned sim_zone
#define rte_pktmbuf_pool_create_extbuf sim_extbuf
#define rte_eth_rx_queue_info_get sim_rxq
#define rte_eth_tx_queue_info_get sim_txq
#undef RTE_ETH_FOREACH_DEV
#define RTE_ETH_FOREACH_DEV(port) for (port = 0; port < 1; port++)
#include "../dp/core/dpdk.c"

int cpu_count = 4;
int eth_dev_count;
unsigned int eth_rx_max_batch;
struct rte_mempool *runners_mempool;
int max_loglevel = LOG_WARN;
__thread bool log_is_early_boot;

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > LOG_ERR)
		return;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

int net_cfg(void)
{
	return 0;
}

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		if (!(cond)) {                                              \
			fprintf(stderr, "%s:%d: FAILED %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__);                       \
			fprintf(stderr, "\n");                              \
			exit(1);                                            \
		}                                                           \
	} while (0)

#define SPDK "packet_buffers=376832\npbufs=638976\ntcp_segs=507904\nsock_bufs=376832\n"

/* cfg_init() on an ix.cfg at @mtu with the lines @pools. */
static int configure(int mtu, const char *pools)
{
	char path[] = "/tmp/ix-cfg-XXXXXX";
	char *argv[] = { "ix", "--config", path };
	int fd = mkstemp(path), parsed, ret;
	FILE *f = fdopen(fd, "w");

	CHECK(f, "no file");
	fprintf(f, "host_addr=\"10.10.1.2/24\"\ngateway_addr=\"10.10.1.3\"\nport=4420\ndevices=\"0000:03:00.1,dv_flow_en=1\"\n"
		"cpu=[1]\nbatch=64\nloader_path=\"/lib64/ld-linux-x86-64.so.2\"\nsend_buffer=33554432\n"
		"recv_buffer=33555180\nmtu=%d\nrx_descriptor=1024\ntx_descriptor=1024\nmaximum_flow=64\n%s", mtu, pools);
	fclose(f);
	memset(&CFG, 0, sizeof(CFG));
	ret = cfg_init(3, argv, &parsed);
	unlink(path);
	return ret;
}

static void run_init(int mtu)
{
	memset(&asked, 0, sizeof(asked));
	CHECK(dpdk_init() == 0, "dpdk_init()");
	CHECK(asked.zone_flags & RTE_MEMZONE_IOVA_CONTIG, "a zone that need not be contiguous");
	CHECK(asked.n == (unsigned) CFG.packet_buffers && asked.room == asked.elt_size &&
	      asked.room == (unsigned) CFG.packet_buffer_size && asked.ext_len / asked.elt_size >= asked.n,
	      "%u buffers of %u in %zu bytes", asked.n, asked.room, asked.ext_len);
	/* What mlx5 needs to receive a frame in one buffer (mlx5_rxq_new()). */
	CHECK(asked.port_mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + RTE_PKTMBUF_HEADROOM <= asked.room &&
	      asked.port_mtu >= (unsigned) mtu, "frames of MTU %u in buffers of %u", asked.port_mtu, asked.room);
	CHECK(!(asked.rx_offloads & (RTE_ETH_RX_OFFLOAD_TCP_LRO | RTE_ETH_RX_OFFLOAD_SCATTER)), "offloads %lx",
	      asked.rx_offloads);
}

/* Runs @fn in a child and returns whether it died after printing @expect. */
static int dies(void (*fn)(void), const char *expect)
{
	char out[4096];
	size_t got = 0;
	ssize_t n;
	int fds[2], status;
	pid_t pid;

	CHECK(pipe(fds) == 0 && (pid = fork()) >= 0, "fork");
	if (pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDERR_FILENO);
		fn();
		_exit(0);
	}
	close(fds[1]);
	while (got < sizeof(out) - 1 && (n = read(fds[0], out + got, sizeof(out) - 1 - got)) > 0)
		got += n;
	out[got] = 0;
	close(fds[0]);
	CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
	return !(WIFEXITED(status) && WEXITSTATUS(status) == 0) && strstr(out, expect);
}

static void init_without_memory(void)
{
	no_memory = 1;
	dpdk_init();
}

static void check_queues(void)
{
	dpdk_check_queues(0, 0, 0);
}

static void refused(int mtu, const char *pools, const char *expect)
{
	char out[1024] = "";
	int saved = dup(STDERR_FILENO), fds[2], ret;

	CHECK(pipe(fds) == 0, "pipe");
	dup2(fds[1], STDERR_FILENO);
	ret = configure(mtu, pools);
	dup2(saved, STDERR_FILENO);
	close(fds[1]);
	CHECK(read(fds[0], out, sizeof(out) - 1) >= 0, "read");
	close(fds[0]);
	close(saved);
	CHECK(ret == -EINVAL && strstr(out, expect), "%s: returned %d, printed: %s", pools, ret, out);
}

int main(void)
{
	static const int mtus[] = { 1500, 9000 };
	unsigned i;

	setvbuf(stdout, NULL, _IONBF, 0);
	for (i = 0; i < 2; i++) {
		CHECK(configure(mtus[i], "") == 0, "refused");
		run_init(mtus[i]);
		CHECK(asked.n == 94208 && asked.room == 9216 && asked.zone_len == 828ul << 20 && asked.port_mtu == 9018,
		      "MTU %d: %u buffers of %u bytes in %zu, port MTU %u", mtus[i], asked.n, asked.room, asked.zone_len,
		      asked.port_mtu);
		CHECK(!CFG.packet_buffers_given && CFG.pbufs == 262144 && CFG.tcp_segs == 262144 && CFG.sock_bufs == 131072,
		      "%d pbufs, %d tcp_segs, %d sock_bufs", CFG.pbufs, CFG.tcp_segs, CFG.sock_bufs);
	}
	printf("SIMULATED case 1 (no pool configured: %u buffers of %u bytes in %zu MiB, port MTU %u, as before): ok\n",
	       asked.n, asked.room, asked.zone_len >> 20, asked.port_mtu);

	CHECK(configure(1500, SPDK) == 0, "refused");
	run_init(1500);
	CHECK(asked.n == 376832 && asked.room == 2048 && asked.zone_len == 736ul << 20 && asked.port_mtu == 1518,
	      "%u buffers of %u bytes in %zu, port MTU %u", asked.n, asked.room, asked.zone_len, asked.port_mtu);
	CHECK(CFG.packet_buffers_given && CFG.pbufs == 638976 && CFG.tcp_segs == 507904 && CFG.sock_bufs == 376832,
	      "%d pbufs, %d tcp_segs, %d sock_bufs", CFG.pbufs, CFG.tcp_segs, CFG.sock_bufs);
	printf("SIMULATED case 2 (SPDK's at MTU 1500: %u buffers of %u bytes in %zu MiB, port MTU %u): ok\n", asked.n,
	       asked.room, asked.zone_len >> 20, asked.port_mtu);

	CHECK(configure(9000, SPDK) == 0, "refused");
	run_init(9000);
	CHECK(asked.room == 9216 && asked.port_mtu == 9018 && asked.zone_len == 3312ul << 20, "%u bytes, port MTU %u, %zu",
	      asked.room, asked.port_mtu, asked.zone_len);
	printf("SIMULATED case 3 (at MTU 9000: buffers of %u bytes, %zu MiB): ok\n", asked.room, asked.zone_len >> 20);

	refused(1500, "packet_buffers=376832\n", "pbufs 262144 is below the 393216 that 376832 packet_buffers need");
	refused(1500, "packet_buffers=376832\npbufs=393215\n", "pbufs 393215 is below the 393216 ");
	refused(1500, "packet_buffers=376832\npbufs=393216\ntcp_segs=385023\n", "tcp_segs 385023 is below the 385024 ");
	refused(1500, "packet_buffers=376832\npbufs=393216\ntcp_segs=385024\nsock_bufs=376831\n",
		"sock_bufs 376831 is below the 376832 ");
	refused(1500, "sock_bufs=94207\n", "sock_bufs 94207 is below the 94208 ");
	refused(1500, "packet_buffers=0\n", "packet_buffers is not a positive integer");
	refused(1500, "sock_bufs=-1\n", "sock_bufs is not a positive integer");
	refused(1500, "pbufs=\"many\"\n", "pbufs is not a positive integer");
	refused(1500, "tcp_segs=4294967296L\n", "tcp_segs is not a positive integer");
	CHECK(configure(1500, "packet_buffers=376832\npbufs=393216\ntcp_segs=385024\nsock_bufs=376832\n") == 0,
	      "the smallest pools are refused");
	printf("SIMULATED case 4 (pools the packet buffers can outrun are refused, the smallest are not): ok\n");

	CHECK(dies(init_without_memory, "dpdk: no 771751936 contiguous bytes for 376832 packet buffers of 2048 bytes"),
	      "no memory");
	rxq.nb_desc = txq.nb_desc = 1024;
	check_queues();
	rxq.nb_desc = 512;
	CHECK(dies(check_queues, "device 0 has rings of 512 RX and 1024 TX descriptors, not 1024 and 1024"), "RX ring");
	rxq.nb_desc = 1024;
	txq.nb_desc = 4096;
	CHECK(dies(check_queues, "device 0 has rings of 1024 RX and 4096 TX descriptors"), "TX ring");
	txq.nb_desc = 1024;
	rxq.conf.offloads = RTE_ETH_RX_OFFLOAD_TCP_LRO;
	CHECK(dies(check_queues, "device 0 merges received segments (LRO)"), "LRO");
	queue_ret = -EINVAL;
	CHECK(dies(check_queues, "device 0: no ring information"), "no information");
	queue_ret = -ENOTSUP;
	check_queues();
	printf("SIMULATED case 5 (no contiguous memory, other rings or LRO end IX): ok\n");

	printf("SIMULATED: all IX pool configuration cases passed\n");
	return 0;
}
