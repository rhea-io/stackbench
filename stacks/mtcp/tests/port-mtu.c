#define _GNU_SOURCE
#include <assert.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compile the production DPDK module into this test and run its port setup,
 * dpdk_load_module(), against stubs of the EAL and ethdev calls it makes:
 * no EAL, NIC or peer is started. The stubs record the rte_eth_conf the
 * module configures the port with, and turn rte_exit() into a return.
 */
#ifndef MTCP_DPDK_MODULE_SOURCE
#define MTCP_DPDK_MODULE_SOURCE "../mtcp/dpdk_module.c"
#endif
#include MTCP_DPDK_MODULE_SOURCE

struct mtcp_config CONFIG;
int num_devices_attached;
int devices_attached[MAX_DEVICES];
RTE_DEFINE_PER_LCORE(int, _rte_errno);

#define LCORES 2

static int configured;
static struct rte_eth_conf configured_conf;
static char exit_message[256];
static jmp_buf exit_jump;

static void stub_delay(unsigned int us) { (void)us; }
void (*rte_delay_us)(unsigned int) = stub_delay;

void rte_exit(int exit_code, const char *format, ...)
{
	va_list ap;

	assert(exit_code == EXIT_FAILURE);
	va_start(ap, format);
	vsnprintf(exit_message, sizeof(exit_message), format, ap);
	va_end(ap);
	longjmp(exit_jump, 1);
}

int rte_lcore_is_enabled(unsigned int lcore_id) { return lcore_id < LCORES; }
int rte_lcore_index(int lcore_id) { return lcore_id; }
unsigned int rte_socket_id(void) { return 0; }
unsigned int rte_get_next_lcore(unsigned int i, int skip_main, int wrap)
{
	(void)skip_main;
	assert(!wrap);
	i = i + 1;
	return i < LCORES ? i : RTE_MAX_LCORE;
}

/* A pool as rte_pktmbuf_pool_init() leaves it without an opaque argument
 * (lib/mbuf/rte_mbuf.c): data room = element size - sizeof(struct rte_mbuf). */
struct rte_mempool *rte_mempool_create(const char *name, unsigned n,
		unsigned elt_size, unsigned cache_size, unsigned private_data_size,
		rte_mempool_ctor_t *mp_init, void *mp_init_arg,
		rte_mempool_obj_cb_t *obj_init, void *obj_init_arg,
		int socket_id, unsigned flags)
{
	struct rte_mempool *mp;
	struct rte_pktmbuf_pool_private *priv;

	(void)name; (void)n; (void)cache_size; (void)mp_init; (void)mp_init_arg;
	(void)obj_init; (void)obj_init_arg; (void)socket_id; (void)flags;
	assert(private_data_size >= sizeof(*priv));
	mp = calloc(1, sizeof(*mp) + private_data_size);
	assert(mp);
	mp->elt_size = elt_size;
	mp->private_data_size = private_data_size;
	priv = rte_mempool_get_priv(mp);
	priv->mbuf_data_room_size = elt_size - sizeof(struct rte_mbuf);
	return mp;
}

/* Passed to rte_mempool_create() only; the stub above doesn't call them. */
void rte_pktmbuf_pool_init(struct rte_mempool *mp, void *opaque_arg)
{ (void)mp; (void)opaque_arg; abort(); }
void rte_pktmbuf_init(struct rte_mempool *mp, void *opaque_arg, void *m, unsigned i)
{ (void)mp; (void)opaque_arg; (void)m; (void)i; abort(); }
/* Only a secondary process looks its pools up; CONFIG.multi_process is 0. */
struct rte_mempool *rte_mempool_lookup(const char *name) { (void)name; abort(); }

/* mlx5's limits (drivers/net/mlx5/mlx5_ethdev.c mlx5_dev_infos_get): a
 * 65536-byte max_rx_pktlen and no max_mtu, left at ethdev's UINT16_MAX. */
int rte_eth_dev_info_get(uint16_t port_id, struct rte_eth_dev_info *info)
{
	assert(port_id == 0);
	memset(info, 0, sizeof(*info));
	info->driver_name = "stub";
	info->max_rx_pktlen = 65536;
	info->max_mtu = UINT16_MAX;
	info->rx_offload_capa = ~0ULL;
	info->tx_offload_capa = ~0ULL;
	info->flow_type_rss_offloads = ~0ULL;
	return 0;
}
int rte_eth_dev_configure(uint16_t port_id, uint16_t nb_rx_q, uint16_t nb_tx_q,
		const struct rte_eth_conf *conf)
{
	assert(port_id == 0 && nb_rx_q == LCORES && nb_tx_q == LCORES);
	configured++;
	configured_conf = *conf;
	return 0;
}
int rte_eth_dev_socket_id(uint16_t port_id) { (void)port_id; return 0; }
int rte_eth_rx_queue_setup(uint16_t port_id, uint16_t rx_queue_id,
		uint16_t nb_rx_desc, unsigned int socket_id,
		const struct rte_eth_rxconf *rx_conf, struct rte_mempool *mb_pool)
{
	(void)port_id; (void)nb_rx_desc; (void)socket_id; (void)rx_conf;
	assert(rx_queue_id < LCORES && mb_pool);
	return 0;
}
int rte_eth_tx_queue_setup(uint16_t port_id, uint16_t tx_queue_id,
		uint16_t nb_tx_desc, unsigned int socket_id,
		const struct rte_eth_txconf *tx_conf)
{
	(void)port_id; (void)nb_tx_desc; (void)socket_id; (void)tx_conf;
	assert(tx_queue_id < LCORES);
	return 0;
}
int rte_eth_dev_start(uint16_t port_id) { (void)port_id; return 0; }
int rte_eth_promiscuous_enable(uint16_t port_id) { (void)port_id; return 0; }
int rte_eth_dev_flow_ctrl_get(uint16_t port_id, struct rte_eth_fc_conf *fc_conf)
{ (void)port_id; (void)fc_conf; return 0; }
int rte_eth_dev_flow_ctrl_set(uint16_t port_id, struct rte_eth_fc_conf *fc_conf)
{ (void)port_id; (void)fc_conf; return 0; }
int rte_eth_link_get_nowait(uint16_t port_id, struct rte_eth_link *link)
{
	(void)port_id;
	link->link_status = RTE_ETH_LINK_UP;
	link->link_speed = RTE_ETH_SPEED_NUM_100G;
	link->link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
	return 0;
}

/* Port setup at the configured mtu: 1 with the rxmode.mtu it configured
 * in *mtu, 0 with rte_exit()'s message in exit_message. */
static int load(int mtu, uint32_t *configured_mtu)
{
	int i, loaded;

	memset(&CONFIG, 0, sizeof(CONFIG));
	CONFIG.num_cores = LCORES;
	CONFIG.rx_descriptor = 1024;
	CONFIG.tx_descriptor = 1024;
	CONFIG.mtu = mtu;
	num_devices_attached = 1;
	devices_attached[0] = 0;
	configured = 0;
	exit_message[0] = '\0';
	loaded = !setjmp(exit_jump);
	if (loaded) {
		dpdk_load_module();
		assert(configured == 1);
		*configured_mtu = configured_conf.rxmode.mtu;
	}
	for (i = 0; i < MAX_CPUS; i++) {
		free(pktmbuf_pool[i]);
		pktmbuf_pool[i] = NULL;
	}
	return loaded;
}

static void expect_mtu(int mtu)
{
	uint32_t configured_mtu = 0;

	if (!load(mtu, &configured_mtu)) {
		fprintf(stderr, "mtu %d: refused: %s", mtu, exit_message);
		exit(1);
	}
	if (configured_mtu != (uint32_t)mtu) {
		fprintf(stderr, "mtu %d: port configured with rxmode.mtu %u\n",
			mtu, configured_mtu);
		exit(1);
	}
}

static void expect_refusal(int mtu, const char *message)
{
	uint32_t configured_mtu = 0;

	if (load(mtu, &configured_mtu)) {
		fprintf(stderr, "mtu %d: port configured with rxmode.mtu %u, "
			"expected a refusal\n", mtu, configured_mtu);
		exit(1);
	}
	if (strcmp(exit_message, message) != 0) {
		fprintf(stderr, "mtu %d: refused with \"%s\", expected \"%s\"\n",
			mtu, exit_message, message);
		exit(1);
	}
}

int main(void)
{
	/* The frame data an mbuf of the module's pools holds: BUF_SIZE. */
	const int room = BUF_SIZE;

	/* Upstream's 1518-byte frames at mtu 1500 (RTE_ETHER_MAX_LEN), 9018
	 * at 9000: rxmode.mtu is the configured mtu, the frame mtu + 18. */
	expect_mtu(1500);
	expect_mtu(9000);
	assert(RTE_ETHER_MTU + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN == RTE_ETHER_MAX_LEN);

	/* The largest frame the mbufs hold is accepted; one byte more is not. */
	expect_mtu(room - (RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN));
	{
		char message[256];
		int mtu = room - (RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN) + 1;

		snprintf(message, sizeof(message), "mtu %d needs %d-byte frames on port 0, "
			 "but the mbufs hold %d bytes of frame data\n", mtu, room + 1, room);
		expect_refusal(mtu, message);
	}
	expect_refusal(0, "mtu 0 is not a positive MTU\n");

	printf("port-mtu: rxmode.mtu follows mtu 1500 and 9000; frames above %d bytes refused\n",
	       room);
	return 0;
}
